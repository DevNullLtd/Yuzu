/**
 * test_schedule_routes.cpp — route-handler coverage for the 4-route
 * Schedules API (#2542 PR-8), driven in-process through TestRouteSink (no
 * httplib acceptor, #438), mirroring test_custom_properties_routes.cpp's /
 * test_result_set_routes.cpp's Harness shape.
 *
 * Split into two Harnesses:
 *   - `MockHarness` (no Postgres needed): registration shape + gate-pinning
 *     — which (type, op) pair(s) each route passes to `perm_fn`, IN ORDER,
 *     including POST create's double-gate (Schedule:Write AND
 *     Execution:Execute — H-01, #1806) and POST enable's CONDITIONAL second
 *     gate (Execution:Execute iff the parsed body requests enabled=true) —
 *     plus the null-`schedule_engine` 503 degrade on every route, unaudited.
 *   - `ScheduleRouteHarness` (real `RbacStore` + real `AuthRoutes` + real
 *     `ScheduleEngine`, all Postgres-backed, `[pg]`): `perm_fn` and
 *     `resolve_session_fn` are wired to the REAL `AuthRoutes` (not a bool
 *     mock) so the H-01/M-01/guardian-confinement-2298 assertions below
 *     exercise the actual RBAC engine end-to-end — a stubbed perm_fn could
 *     pass regardless of what `require_permission` actually enforces.
 *     `audit_fn` stays a local recording mock (matches every other #2542
 *     module's convention; the real `AuthRoutes` in this harness is built
 *     with `audit_store=nullptr`, so `audit_log` itself is a silent no-op —
 *     recording locally is the only way to assert on audit rows here).
 *     Covers the create-route's original H-01 gate-ordering pin (a
 *     principal with Schedule:Write but WITHOUT Execution:Execute is denied
 *     403 and creates NO row, and the symmetric case), the PR1.5a typed
 *     `parameters` round-trip/validation, a genuine happy-path success case
 *     for EVERY one of the 4 routes (GET list, POST create, DELETE,
 *     POST enable — including both the enable=true and enable=false
 *     directions), the pre-existing audit asymmetry (GET unaudited; POST
 *     create/DELETE/POST enable audit only their own success outcome), and
 *     the service-scoped-token 403 this module's PG-backed coverage has
 *     pinned since PR #1806 (guardian-confinement-2298) — now produced by
 *     `require_permission`'s own service-scope branch alone (see
 *     schedule_routes.hpp's "SERVICE-SCOPED TOKEN NOTE").
 *
 * PRE-EXISTING PARTIAL EXTRACTION FOLDED IN: this file used to drive
 * `handle_create_schedule` (a standalone `AuthRoutes&`-taking free function,
 * PR #1806's interim H-01 extraction) via direct calls, not TestRouteSink.
 * #2542 PR-8 folded that function's logic into
 * `register_schedule_routes`'s POST handler (see schedule_routes.hpp); every
 * assertion the old direct-call TEST_CASEs made is preserved below, now
 * driven through the sink instead.
 */

#include "schedule_routes.hpp"
#include "test_route_sink.hpp"

#include "auth_routes.hpp"
#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg — PR 4.1 PG port
#include "oidc_provider.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp" // PgConn / PgResult for the drop-table fault seam
#include "rbac_store.hpp"
#include "schedule_engine.hpp"
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp>

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <httplib.h>
#include <nlohmann/json.hpp>

#include <ctime>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
};

// ── MockHarness: no Postgres needed — registration shape + gate pinning ────

/// All providers mocked, mirroring test_custom_properties_routes.cpp's
/// Harness shape. `schedule_engine` defaults to null — every case that must
/// NOT need Postgres leaves it null and relies on the route returning
/// (403/503) before it would be dereferenced.
///
/// Declaration order: `sink` LAST (CLAUDE.md / test_route_sink.hpp
/// convention) — its registered handlers capture `this` and hold pointers
/// into this struct's other members, so those members must outlive it.
struct MockHarness {
    ScheduleEngine* schedule_engine{nullptr};

    /// "Type:Op" pairs perm_fn denies; everything else is allowed. Empty ==
    /// every gate passes.
    std::set<std::string> denied_perms;
    std::vector<std::pair<std::string, std::string>> perm_calls;

    std::optional<auth::Session> session_to_return;

    bool audit_succeeds{true};
    std::vector<AuditRow> audits;

    /// Definition lookup for the secret-reference check (ADR-3011). Empty = unwired.
    schedule::DefinitionLookupFn lookup;

    yuzu::server::test::TestRouteSink sink;

    void wire() {
        schedule::Deps deps;
        deps.schedule_engine = schedule_engine;
        deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) {
            perm_calls.push_back({type, op});
            if (denied_perms.contains(type + ":" + op)) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return false;
            }
            return true;
        };
        deps.resolve_session_fn = [this](const httplib::Request&) { return session_to_return; };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& ti,
                               const std::string& d) -> bool {
            audits.push_back({a, r, tt, ti, d});
            return audit_succeeds;
        };
        deps.secret_ref_lookup_fn = lookup;
        schedule::register_schedule_routes(sink, deps);
    }
};

} // namespace

// ── Registration shape ────────────────────────────────────────────────────

TEST_CASE("schedule_routes: registers exactly 4 routes", "[server][routes][schedule_routes]") {
    MockHarness h;
    h.wire();
    CHECK(h.sink.route_count() == 4);
}

// ── Gate pinning (no Postgres needed — every case below returns before a
//    null schedule_engine would be dereferenced) ────────────────────────────

TEST_CASE("schedule_routes: GET /api/schedules gates on Schedule:Read",
          "[server][routes][schedule_routes]") {
    MockHarness h;
    h.wire();

    auto r = h.sink.Get("/api/schedules");
    REQUIRE(r);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Read"});
}

TEST_CASE("schedule_routes: POST /api/schedules gates on Schedule:Write THEN "
          "Execution:Execute, in that order (H-01, #1806)",
          "[server][routes][schedule_routes]") {
    {
        // Schedule:Write denied -> short-circuits before Execution:Execute
        // is ever checked.
        MockHarness h;
        h.denied_perms = {"Schedule:Write"};
        h.wire();
        auto r = h.sink.Post("/api/schedules", "{}");
        REQUIRE(r);
        CHECK(r->status == 403);
        REQUIRE(h.perm_calls.size() == 1);
        CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Write"});
    }
    {
        // Schedule:Write allowed, Execution:Execute denied -> both gates
        // are reached, in order, and the second one wins the 403.
        MockHarness h;
        h.denied_perms = {"Execution:Execute"};
        h.wire();
        auto r = h.sink.Post("/api/schedules", "{}");
        REQUIRE(r);
        CHECK(r->status == 403);
        REQUIRE(h.perm_calls.size() == 2);
        CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Write"});
        CHECK(h.perm_calls[1] == std::pair<std::string, std::string>{"Execution", "Execute"});
    }
}

TEST_CASE("schedule_routes: DELETE /api/schedules/:id gates on Schedule:Delete",
          "[server][routes][schedule_routes]") {
    MockHarness h;
    h.wire();

    auto r = h.sink.Delete("/api/schedules/sched-1");
    REQUIRE(r);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Delete"});
}

TEST_CASE("schedule_routes: POST /api/schedules/:id/enable — with a null schedule_engine, "
          "ONLY Schedule:Write is ever checked, regardless of the requested enabled value "
          "(the null-engine 503 sits BEFORE the body is parsed / the conditional "
          "Execution:Execute gate — see schedule_routes.cpp's handler ordering)",
          "[server][routes][schedule_routes]") {
    MockHarness h; // schedule_engine stays null -> a 503 after the single gate proves no crash
    h.wire();

    auto r_disable = h.sink.dispatch("POST", "/api/schedules/sched-1/enable",
                                     R"({"enabled":false})");
    REQUIRE(r_disable);
    CHECK(r_disable->status == 503);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Write"});

    h.perm_calls.clear();
    auto r_enable = h.sink.dispatch("POST", "/api/schedules/sched-1/enable",
                                    R"({"enabled":true})");
    REQUIRE(r_enable);
    CHECK(r_enable->status == 503); // same 503, same single gate -- Execution:Execute never reached
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Schedule", "Write"});
}

// The conditional Execution:Execute gate (H-01) genuinely firing only when
// enabled=true, and NOT when enabled=false, needs a real (non-null, non-mockable)
// ScheduleEngine to observe past the null-engine check above -- see the
// `[pg]`-tagged "POST /api/schedules/:id/enable" happy-path cases below,
// which dispatch both directions through a real engine and pin the gate
// difference end-to-end.

TEST_CASE("schedule_routes: a null schedule_engine answers 503 on every route without "
          "crashing or auditing",
          "[server][routes][schedule_routes]") {
    MockHarness h;
    h.wire();

    auto r1 = h.sink.Get("/api/schedules");
    REQUIRE(r1);
    CHECK(r1->status == 503);

    auto r2 = h.sink.Post("/api/schedules", "{}");
    REQUIRE(r2);
    CHECK(r2->status == 503);

    auto r3 = h.sink.Delete("/api/schedules/sched-1");
    REQUIRE(r3);
    CHECK(r3->status == 503);

    // enabled=false: only Schedule:Write is checked; still hits the same
    // null-engine 503 as every other route.
    auto r4 = h.sink.dispatch("POST", "/api/schedules/sched-1/enable", R"({"enabled":false})");
    REQUIRE(r4);
    CHECK(r4->status == 503);

    CHECK(h.audits.empty()); // every 503 branch returns before any audit call
}

// ── PG-backed: real RbacStore + real AuthRoutes + real ScheduleEngine ──────

namespace {

// Shares the "rbacstore" key with test_rbac_store.cpp's own template
// (identical setup, replay-verified — docs/postgres-store-playbook.md
// step 7). ScheduleRouteHarness needs a REAL RbacStore (not just an open
// one) — the H-01/M-01/guardian-confinement assertions below exercise
// create_role/set_permission/assign_role for real.
yuzu::test::PgTestTemplate schedule_rbac_tpl{
    "rbacstore", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        yuzu::server::RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac template: store failed to migrate/seed");
    }};

/// Real AuthRoutes + real RbacStore + real ScheduleEngine, wired through
/// `schedule::Deps` and dispatched via `sink` — `perm_fn`/`resolve_session_fn`
/// forward to the real `AuthRoutes` (so the permission-gate/session-identity
/// assertions below have genuine end-to-end coverage — no stubbed perm_fn
/// that could pass regardless of what schedule_routes.cpp actually wires up
/// to `require_permission`), while `audit_fn` stays a local recording mock
/// (this harness's `AuthRoutes` is built with `audit_store=nullptr`, so
/// `audit_log` itself is a silent success no-op — recording locally is the
/// only way to observe audit rows here, matching every other #2542 module's
/// convention).
struct ScheduleRouteHarness {
    yuzu::MetricsRegistry metrics; // declared first: outlives the registered handlers
    Config cfg{};
    auth::AuthManager auth_mgr{};
    // rbac_db/rbac_pool must outlive rbac (declaration order = destruction
    // order); std::optional so the PG SKIP-if-no-DSN check can run before
    // any of them are constructed (RbacStore is neither movable nor
    // copyable, so they can't be built as locals and moved in).
    std::optional<yuzu::test::PostgresTestDb> rbac_db;
    std::optional<yuzu::server::pg::PgPool> rbac_pool;
    std::optional<RbacStore> rbac;
    // ADR-0065 (migration-programme PR 5, 1/3): ScheduleEngine now migrated
    // to Postgres. Built on the SAME rbac_pool below (ADR-0008's
    // schema-per-store-on-one-connection model), not a second ephemeral
    // database — same pattern as `analytics` just below.
    std::unique_ptr<ScheduleEngine> schedule_engine;
    yuzu::test::TempDir tmp;
    // ApiTokenStore ported to Postgres (PR 4.1) — SKIPs the current
    // TEST_CASE when YUZU_TEST_POSTGRES_DSN is unset, FAILs when set but
    // broken. Needed by the service-scoped-token deny tests below: a
    // service-scoped session only exists via a REAL Bearer token
    // (AuthRoutes::resolve_session's Bearer path calls through
    // api_token_store_ — there is no injectable AuthFn stub on this class).
    yuzu::test::ApiTokenStorePg api_tokens;
    std::unique_ptr<AnalyticsEventStore> analytics;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> auth_routes;

    std::vector<AuditRow> audits;

    /// What the definition lookup answers (ADR-3011). Default: the definition exists and its
    /// (plugin, action) is not in the catalogue, so no secret-reference field exists.
    schedule::ScheduleDefinitionLookup lookup_result{
        schedule::ScheduleDefinitionLookup::Result::kFound, std::nullopt};
    int lookup_calls{0};

    yuzu::server::test::TestRouteSink sink; // LAST — see file header.

    explicit ScheduleRouteHarness(bool wire_lookup = true) {
        // Manual equivalent of YUZU_REQUIRE_PG_DB_TPL (test_helpers.hpp) —
        // the macro declares a local, non-movable PostgresTestDb, so it
        // can't be used directly to populate a data member; emplace()
        // constructs rbac_db/rbac_pool/rbac in place instead.
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        rbac_db.emplace(schedule_rbac_tpl);
        INFO("[ScheduleRouteHarness rbac fixture] status (blank == came up OK): "
             << rbac_db->error());
        REQUIRE(rbac_db->available());
        rbac_pool.emplace(
            yuzu::server::pg::PgPool::Options{.conninfo = rbac_db->dsn(), .size = 4});
        REQUIRE(rbac_pool->valid());
        rbac.emplace(*rbac_pool);
        REQUIRE(rbac->is_open());

        schedule_engine = std::make_unique<ScheduleEngine>(*rbac_pool);
        REQUIRE(schedule_engine->is_open());
        rbac->set_rbac_enabled(true);

        // TempDir only computes a unique path; it does not create the
        // directory (see test_helpers.hpp), so create it before any store
        // tries to open a file underneath it.
        std::filesystem::create_directories(tmp.path);

        // AnalyticsEventStore ported to Postgres (ADR-0049): schema-per-store
        // on the same shared pool as rbac above (ADR-0008's production
        // model) rather than a second ephemeral database.
        analytics = std::make_unique<AnalyticsEventStore>(*rbac_pool);
        REQUIRE(analytics->is_open());

        auth_routes = std::make_unique<AuthRoutes>(
            cfg, auth_mgr, &*rbac, api_tokens.get(),
            /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr,
            /*tag_store=*/nullptr, analytics.get(), oidc_mu, oidc_provider);

        schedule::Deps deps;
        deps.perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& type, const std::string& op) {
            return auth_routes->require_permission(req, res, type, op);
        };
        deps.resolve_session_fn = [this](const httplib::Request& req) {
            return auth_routes->resolve_session(req);
        };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a,
                               const std::string& r, const std::string& tt,
                               const std::string& ti, const std::string& d) -> bool {
            audits.push_back({a, r, tt, ti, d});
            return true;
        };
        deps.schedule_engine = schedule_engine.get();
        if (wire_lookup)
            deps.secret_ref_lookup_fn = [this](const std::string&) {
                ++lookup_calls;
                return lookup_result;
            };
        deps.metrics = &metrics;
        schedule::register_schedule_routes(sink, deps);
    }

    /// Create a user, a role granting exactly `perms`
    /// ({securable_type, operation} pairs), assign the role, and return the
    /// Cookie header for a valid session for that user.
    std::unordered_map<std::string, std::string>
    session_headers_for(const std::string& username, const std::string& role_name,
                        const std::vector<std::pair<std::string, std::string>>& perms) {
        REQUIRE(auth_mgr.upsert_user(username, username + "-password1", auth::Role::user));
        REQUIRE(rbac->create_role({.name = role_name}).has_value());
        for (const auto& [type, op] : perms) {
            REQUIRE(rbac->set_permission({.role_name = role_name,
                                         .securable_type = type,
                                         .operation = op,
                                         .effect = "allow"})
                        .has_value());
        }
        REQUIRE(rbac->assign_role({.principal_type = "user",
                                   .principal_id = username,
                                   .role_name = role_name})
                    .has_value());

        auto cookie = auth_mgr.authenticate(username, username + "-password1");
        REQUIRE(cookie.has_value());
        return {{"Cookie", "yuzu_session=" + *cookie}};
    }

    /// Same role/permission setup as session_headers_for, but authenticates
    /// via a REAL service-scoped API token (Bearer) instead of a cookie — no
    /// auth_mgr user needed, since AuthRoutes::resolve_session's Bearer path
    /// never touches auth_mgr_. `principal_id` is `username`, matching
    /// production (ApiToken::principal_id, api_token_store.hpp:160), so this
    /// reproduces the exact sub-pattern the interim deny used to close: a
    /// token whose session shares its creating principal's username with an
    /// ordinary session for that same user.
    std::unordered_map<std::string, std::string>
    service_scoped_headers_for(const std::string& username, const std::string& role_name,
                               const std::vector<std::pair<std::string, std::string>>& perms,
                               const std::string& scope_service) {
        REQUIRE(rbac->create_role({.name = role_name}).has_value());
        for (const auto& [type, op] : perms) {
            REQUIRE(rbac->set_permission({.role_name = role_name,
                                         .securable_type = type,
                                         .operation = op,
                                         .effect = "allow"})
                        .has_value());
        }
        REQUIRE(rbac->assign_role({.principal_type = "user",
                                   .principal_id = username,
                                   .role_name = role_name})
                    .has_value());

        // Service-scoped tokens must carry an expiration (api_token_store.cpp
        // validate_human_mint) — an hour out is plenty for a single test run.
        auto expires_at = static_cast<int64_t>(std::time(nullptr)) + 3600;
        auto raw =
            api_tokens->create_token("svc-token", username, expires_at, scope_service);
        REQUIRE(raw.has_value());
        return {{"Authorization", "Bearer " + *raw}};
    }
};

} // namespace

// ── H-01 (#1806): create-route gate ordering ────────────────────────────────

TEST_CASE("POST /api/schedules: Schedule:Write alone is rejected without Execution:Execute (H-01)",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers =
        h.session_headers_for("sched-writer", "ScheduleOnly", {{"Schedule", "Write"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.schedule_engine->query_schedules().empty());
}

TEST_CASE("POST /api/schedules: Execution:Execute alone is rejected without Schedule:Write",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers =
        h.session_headers_for("exec-only", "ExecuteOnly", {{"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.schedule_engine->query_schedules().empty());
}

TEST_CASE("POST /api/schedules: Schedule:Write + Execution:Execute together create the schedule",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status != 403);
    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].name == "nightly-scan");
    CHECK(scheds[0].created_by == "sched-op");

    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body.value("id", "") == scheds[0].id);

    // Success is audited; body/param-validation 400s are not. A store-level failure writes a
    // `failure` row (pinned by the store-failure case below).
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.create");
    CHECK(h.audits[0].result == "success");
}

// ── PR1.5a: typed schedule parameters ───────────────────────────────────────

TEST_CASE("POST /api/schedules: parameters round-trip to the stored canonical form",
          "[server][routes][schedule_routes][params][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch(
        "POST", "/api/schedules",
        R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily",)"
        R"("parameters":{"zeta":"1","alpha":2}})",
        "application/json", headers);
    REQUIRE(res);
    CHECK(res->status != 400);
    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    // Canonical: sorted keys, regardless of the caller's JSON key order.
    CHECK(scheds[0].parameter_values == R"({"alpha":2,"zeta":"1"})");
}

TEST_CASE("POST /api/schedules: invalid parameters are rejected with 400 and create no row",
          "[server][routes][schedule_routes][params][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch(
        "POST", "/api/schedules",
        R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily",)"
        R"("parameters":{"nested":{"a":1}}})",
        "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.schedule_engine->query_schedules().empty());
    CHECK(h.audits.empty()); // body/param-validation 400s are unaudited
}

// json-dump-depth-guard fix (#2437-class): nlohmann::json::dump() is
// unboundedly recursive. This body is an otherwise-VALID request (name,
// definition_id, frequency_type all present) with "parameters" nested past
// the depth limit - the exact field this handler calls .dump() on
// (params_raw = j["parameters"].dump()). Both status AND message are
// asserted deliberately: validate_and_canonicalize_schedule_params has its
// OWN, entirely independent scalar-value check downstream that ALSO 400s a
// non-scalar "deep" field regardless of nesting depth ("parameter values
// must be a string, number, or boolean") - so status alone cannot tell this
// guard apart from that unrelated check. Only the specific depth-guard
// message proves THIS check fired first, before params_raw was ever built.
// depth 40 is trivially safe to build/dump directly in this test process;
// the real attack depth this guard exists for is many orders of magnitude
// higher (~100,000 levels).
TEST_CASE("POST /api/schedules: a parameters value nested past the depth limit is "
          "rejected, no row created",
          "[server][routes][schedule_routes][params][rest][pg][security][depth]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    const std::string deep_array = std::string(40, '[') + std::string(40, ']');
    const std::string body =
        R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily",)"
        R"("parameters":{"deep":)" + deep_array + "}}";
    auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 400);
    auto j = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"].get<std::string>().find("nests too deeply") != std::string::npos);
    CHECK(h.schedule_engine->query_schedules().empty());
    CHECK(h.audits.empty());
}

TEST_CASE("POST /api/schedules: an omitted parameters field defaults to the canonical empty "
          "object",
          "[server][routes][schedule_routes][params][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status != 400);
    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].parameter_values == "{}");
}

// ── GET /api/schedules: happy path ──────────────────────────────────────────

TEST_CASE("GET /api/schedules: happy path lists the seeded schedules, unaudited",
          "[server][routes][schedule_routes][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.created_by = "seed-user";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers = h.session_headers_for("reader", "ScheduleReader", {{"Schedule", "Read"}});
    auto res = h.sink.Get("/api/schedules", headers);
    REQUIRE(res);
    CHECK(res->status == 200);

    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["schedules"].size() == 1);
    CHECK(body["schedules"][0]["id"] == *created);
    CHECK(body["schedules"][0]["name"] == "nightly-scan");
    CHECK(body["schedules"][0]["definition_id"] == "def-1");
    CHECK(body["schedules"][0]["frequency_type"] == "daily");
    CHECK(h.audits.empty()); // GET is unaudited
}

// ── DELETE /api/schedules/:id: happy path + owner scoping (M-01) ───────────

TEST_CASE("DELETE /api/schedules/:id: happy path deletes an owned schedule and audits success",
          "[server][routes][schedule_routes][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.created_by = "sched-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers =
        h.session_headers_for("sched-owner", "ScheduleDeleter", {{"Schedule", "Delete"}});
    auto res = h.sink.dispatch("DELETE", "/api/schedules/" + *created, "", "application/json",
                               headers);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["deleted"] == true);
    CHECK(h.schedule_engine->query_schedules().empty());

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.delete");
    CHECK(h.audits[0].result == "success");
    CHECK(h.audits[0].target_id == *created);
}

TEST_CASE("DELETE /api/schedules/:id: a non-owner's Schedule:Delete grant does NOT delete "
          "another principal's schedule (M-01), and the no-op is unaudited",
          "[server][routes][schedule_routes][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.created_by = "original-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers =
        h.session_headers_for("other-user", "ScheduleDeleter2", {{"Schedule", "Delete"}});
    auto res = h.sink.dispatch("DELETE", "/api/schedules/" + *created, "", "application/json",
                               headers);
    REQUIRE(res);
    CHECK(res->status == 200); // route itself never 403s here -- delete_schedule just no-ops
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["deleted"] == false);
    REQUIRE(h.schedule_engine->query_schedules().size() == 1); // still there
    CHECK(h.audits.empty()); // no-op delete is unaudited
}

// ── POST /api/schedules/:id/enable: happy path both directions (H-01/M-01) ──

TEST_CASE("POST /api/schedules/:id/enable: enabling (true) requires Execution:Execute too "
          "and audits success",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.enabled = false;
    sched.created_by = "sched-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers = h.session_headers_for("sched-owner", "ScheduleEnabler",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    auto res = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                               R"({"enabled":true})", "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["enabled"] == true);

    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].enabled == true);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.enable");
    CHECK(h.audits[0].result == "success");
}

TEST_CASE("POST /api/schedules/:id/enable: enabling (true) WITHOUT Execution:Execute is "
          "denied 403 and the schedule stays disabled (H-01)",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.enabled = false;
    sched.created_by = "sched-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers =
        h.session_headers_for("sched-owner", "ScheduleWriteOnly", {{"Schedule", "Write"}});
    auto res = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                               R"({"enabled":true})", "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 403);

    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].enabled == false); // unchanged
    CHECK(h.audits.empty());
}

TEST_CASE("POST /api/schedules/:id/enable: disabling (false) needs ONLY Schedule:Write — "
          "the kill switch stays reachable without Execution:Execute — and audits success",
          "[server][routes][schedule_routes][h01][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.enabled = true;
    sched.created_by = "sched-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers =
        h.session_headers_for("sched-owner", "ScheduleWriteOnly2", {{"Schedule", "Write"}});
    auto res = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                               R"({"enabled":false})", "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["enabled"] == false);

    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].enabled == false);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.disable");
    CHECK(h.audits[0].result == "success");
}

TEST_CASE("POST /api/schedules/:id/enable: a non-owner's Schedule:Write grant does NOT "
          "enable/disable another principal's schedule (M-01 parity with DELETE), and the "
          "no-op is unaudited",
          "[server][routes][schedule_routes][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.enabled = false;
    sched.created_by = "original-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    auto headers = h.session_headers_for(
        "other-user", "ScheduleEnabler2", {{"Schedule", "Write"}, {"Execution", "Execute"}});
    auto res = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                               R"({"enabled":true})", "application/json", headers);
    REQUIRE(res);
    // A schedule the caller does not own answers exactly like an absent one: 404, never the
    // requested state.
    CHECK(res->status == 404);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("enabled"));
    CHECK(body["error"]["code"] == 404);

    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].enabled == false); // still disabled -- the non-owner's request was a no-op
    CHECK(h.audits.empty()); // no-op enable is unaudited, matching DELETE's M-01 shape
}

namespace {

/// Seeds one schedule owned by `owner` and returns its id.
std::string seed_owned_schedule(ScheduleRouteHarness& h, const std::string& owner, bool enabled) {
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.enabled = enabled;
    sched.created_by = owner;
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());
    return *created;
}

/// Drops the schedules table on a second connection so every later store call fails.
void drop_schedules_table(ScheduleRouteHarness& h) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.rbac_db->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult d{
        PQexec(conn.get(), "DROP TABLE schedule_engine.schedules CASCADE")};
    REQUIRE(d.ok());
}

} // namespace

TEST_CASE("POST /api/schedules/:id/enable: an unknown id answers 404 in both directions, "
          "never 200 with the requested state, and writes no audit row",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-owner", "ScheduleEnabler3",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    for (const char* body : {R"({"enabled":true})", R"({"enabled":false})"}) {
        INFO(body);
        auto res = h.sink.dispatch("POST", "/api/schedules/no-such-schedule/enable", body,
                                   "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 404);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("enabled"));
        CHECK(parsed["error"]["code"] == 404);
    }
    CHECK(h.audits.empty());
}

TEST_CASE("POST /api/schedules/:id/enable: a store failure answers 503 with one failure row "
          "and no success row, in both directions",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);
    auto headers = h.session_headers_for("sched-owner", "ScheduleEnabler4",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    drop_schedules_table(h);

    const struct {
        const char* body;
        const char* action;
    } cases[] = {{R"({"enabled":false})", "schedule.disable"},
                 {R"({"enabled":true})", "schedule.enable"}};
    for (const auto& c : cases) {
        INFO(c.body);
        h.audits.clear();
        auto res = h.sink.dispatch("POST", "/api/schedules/" + id + "/enable", c.body,
                                   "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 503);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("enabled"));
        CHECK(parsed["error"]["code"] == 503);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == c.action);
        CHECK(h.audits[0].result == "failure");
        CHECK(h.audits[0].target_id == id);
        CHECK(h.audits[0].detail == "store_error");
    }
}

TEST_CASE("DELETE /api/schedules/:id: an unknown id keeps its 200 deleted:false answer, "
          "unaudited, and a store failure answers 503 with one failure row and no success row",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);
    auto headers =
        h.session_headers_for("sched-owner", "ScheduleDeleter3", {{"Schedule", "Delete"}});

    auto missing = h.sink.dispatch("DELETE", "/api/schedules/no-such-schedule", "",
                                   "application/json", headers);
    REQUIRE(missing);
    CHECK(missing->status == 200);
    auto missing_body = json::parse(missing->body, nullptr, false);
    REQUIRE_FALSE(missing_body.is_discarded());
    CHECK(missing_body["deleted"] == false);
    CHECK(h.audits.empty());

    drop_schedules_table(h);
    auto res = h.sink.dispatch("DELETE", "/api/schedules/" + id, "", "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("deleted"));
    CHECK(body["error"]["code"] == 503);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.delete");
    CHECK(h.audits[0].result == "failure");
    CHECK(h.audits[0].target_id == id);
    CHECK(h.audits[0].detail == "store_error");
}

TEST_CASE("POST /api/schedules: a store failure answers 503 with one failure row and no "
          "success row; a request-validation failure stays 400",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute2",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    drop_schedules_table(h);

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 503);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK_FALSE(body.contains("id"));
    CHECK(body["error"]["code"] == 503);

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.create");
    CHECK(h.audits[0].result == "failure");
    CHECK(h.audits[0].detail == "store_error");

    // The engine's own validation text still answers 400 and writes no row.
    h.audits.clear();
    auto bad = h.sink.dispatch("POST", "/api/schedules",
                               R"({"definition_id":"def-1","frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(bad);
    CHECK(bad->status == 400);
    CHECK(h.audits.empty());
}

TEST_CASE("schedule routes: a NUL or control byte in the path id answers 400 with one denied "
          "row, and nothing changes",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);
    auto headers = h.session_headers_for(
        "sched-owner", "ScheduleAll",
        {{"Schedule", "Write"}, {"Schedule", "Delete"}, {"Execution", "Execute"}});

    for (const std::string& bad : {std::string("a\0b", 3), std::string("a\tb"),
                                  std::string("a\x1b" "b")}) {
        INFO("id length " << bad.size());
        const struct {
            const char* method;
            std::string path;
            std::string body;
            const char* action;
        } cases[] = {
            {"POST", "/api/schedules/" + bad + "/enable", R"({"enabled":false})",
             "schedule.disable"},
            {"POST", "/api/schedules/" + bad + "/enable", R"({"enabled":true})",
             "schedule.enable"},
            {"DELETE", "/api/schedules/" + bad, "", "schedule.delete"},
        };
        for (const auto& c : cases) {
            INFO(c.action);
            h.audits.clear();
            auto res = h.sink.dispatch(c.method, c.path, c.body, "application/json", headers);
            REQUIRE(res);
            CHECK(res->status == 400);
            auto parsed = json::parse(res->body, nullptr, false);
            REQUIRE_FALSE(parsed.is_discarded());
            CHECK(parsed["error"]["code"] == 400);

            REQUIRE(h.audits.size() == 1);
            CHECK(h.audits[0].action == c.action);
            CHECK(h.audits[0].result == "denied");
            CHECK(h.audits[0].target_id.empty());
            CHECK(h.audits[0].detail == "invalid_schedule_id");
        }
    }

    // The seeded schedule is untouched.
    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].id == id);
    CHECK(scheds[0].enabled == true);
}

namespace {

/// Runs one SQL statement on a second connection (fault-injection seam for the tests below).
void exec_sql(ScheduleRouteHarness& h, const char* sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.rbac_db->dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql)};
    REQUIRE(r.ok());
}

/// A trigger on `schedule_engine.schedules` that raises for the given event ("UPDATE" or
/// "DELETE"), so the write fails while the owned row stays readable.
void block_schedule_writes(ScheduleRouteHarness& h, const char* event) {
    exec_sql(h, "CREATE FUNCTION schedule_engine.yuzu_test_block() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'write blocked'; END $$");
    const std::string trg = std::string("CREATE TRIGGER yuzu_test_block BEFORE ") + event +
                            " ON schedule_engine.schedules FOR EACH ROW EXECUTE FUNCTION "
                            "schedule_engine.yuzu_test_block()";
    exec_sql(h, trg.c_str());
}

/// Seeds `n` schedules owned by `owner`; returns the id of the last one.
std::string seed_many_schedules(ScheduleRouteHarness& h, const std::string& owner, int n) {
    std::string last;
    for (int i = 0; i < n; ++i) {
        InstructionSchedule sched;
        sched.name = "bulk-" + std::to_string(i);
        sched.definition_id = "def-1";
        sched.frequency_type = "daily";
        sched.created_by = owner;
        auto created = h.schedule_engine->create_schedule(sched);
        REQUIRE(created.has_value());
        last = *created;
    }
    return last;
}

} // namespace

TEST_CASE("schedule engine: owned_schedule_exists_checked answers Exists, Absent and Unreadable "
          "by point read",
          "[server][schedule_engine][pg][validation]") {
    ScheduleRouteHarness h;
    const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);

    CHECK(h.schedule_engine->owned_schedule_exists_checked(id, "sched-owner") ==
          OwnedScheduleLookup::Exists);
    CHECK(h.schedule_engine->owned_schedule_exists_checked(id, "someone-else") ==
          OwnedScheduleLookup::Absent);
    CHECK(h.schedule_engine->owned_schedule_exists_checked("no-such-schedule", "sched-owner") ==
          OwnedScheduleLookup::Absent);

    drop_schedules_table(h);
    CHECK(h.schedule_engine->owned_schedule_exists_checked(id, "sched-owner") ==
          OwnedScheduleLookup::Unreadable);
}

TEST_CASE("schedule routes: with more than 100 schedules an unknown id still answers 404 on "
          "enable/disable and 200 deleted:false on delete, with no audit row; a store failure "
          "still answers 503",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    const auto last = seed_many_schedules(h, "sched-owner", 101);
    REQUIRE(h.schedule_engine->query_schedules_checked().value().truncated);
    auto headers = h.session_headers_for(
        "sched-owner", "ScheduleBulk",
        {{"Schedule", "Write"}, {"Schedule", "Delete"}, {"Execution", "Execute"}});

    for (const char* body : {R"({"enabled":true})", R"({"enabled":false})"}) {
        INFO(body);
        auto res = h.sink.dispatch("POST", "/api/schedules/no-such-schedule/enable", body,
                                   "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 404);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("enabled"));
    }
    auto missing = h.sink.dispatch("DELETE", "/api/schedules/no-such-schedule", "",
                                   "application/json", headers);
    REQUIRE(missing);
    CHECK(missing->status == 200);
    auto missing_body = json::parse(missing->body, nullptr, false);
    REQUIRE_FALSE(missing_body.is_discarded());
    CHECK(missing_body["deleted"] == false);
    CHECK(h.audits.empty());

    // A schedule beyond the listing cap is still deletable.
    auto owned = h.sink.dispatch("DELETE", "/api/schedules/" + last, "", "application/json",
                                 headers);
    REQUIRE(owned);
    CHECK(owned->status == 200);
    CHECK(json::parse(owned->body)["deleted"] == true);
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "success");

    // A store failure is still a 503 with one failure row and no success row.
    h.audits.clear();
    drop_schedules_table(h);
    auto failed = h.sink.dispatch("POST", "/api/schedules/" + last + "/enable",
                                  R"({"enabled":false})", "application/json", headers);
    REQUIRE(failed);
    CHECK(failed->status == 503);
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.disable");
    CHECK(h.audits[0].result == "failure");
    CHECK(h.audits[0].detail == "store_error");
}

TEST_CASE("schedule routes: a write that fails on an owned, readable row answers 503 with one "
          "failure row and no success row, and the row is unchanged",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    SECTION("enable") {
        ScheduleRouteHarness h;
        const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/false);
        auto headers = h.session_headers_for("sched-owner", "ScheduleEnabler5",
                                             {{"Schedule", "Write"}, {"Execution", "Execute"}});
        block_schedule_writes(h, "UPDATE");

        auto res = h.sink.dispatch("POST", "/api/schedules/" + id + "/enable",
                                   R"({"enabled":true})", "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 503);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("enabled"));
        CHECK(parsed["error"]["code"] == 503);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "schedule.enable");
        CHECK(h.audits[0].result == "failure");
        CHECK(h.audits[0].target_id == id);
        CHECK(h.audits[0].detail == "store_error");

        auto scheds = h.schedule_engine->query_schedules();
        REQUIRE(scheds.size() == 1);
        CHECK(scheds[0].enabled == false);
    }
    SECTION("delete") {
        ScheduleRouteHarness h;
        const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);
        auto headers =
            h.session_headers_for("sched-owner", "ScheduleDeleter4", {{"Schedule", "Delete"}});
        block_schedule_writes(h, "DELETE");

        auto res = h.sink.dispatch("DELETE", "/api/schedules/" + id, "", "application/json",
                                   headers);
        REQUIRE(res);
        CHECK(res->status == 503);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("deleted"));
        CHECK(parsed["error"]["code"] == 503);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "schedule.delete");
        CHECK(h.audits[0].result == "failure");
        CHECK(h.audits[0].target_id == id);
        CHECK(h.audits[0].detail == "store_error");

        CHECK(h.schedule_engine->query_schedules().size() == 1);
    }
}

TEST_CASE("schedule routes: the 503 answers carry the shared retry_after_ms hint",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    const auto id = seed_owned_schedule(h, "sched-owner", /*enabled=*/true);
    auto headers = h.session_headers_for(
        "sched-owner", "ScheduleRetry",
        {{"Schedule", "Write"}, {"Schedule", "Delete"}, {"Execution", "Execute"}});
    drop_schedules_table(h);

    auto del = h.sink.dispatch("DELETE", "/api/schedules/" + id, "", "application/json", headers);
    REQUIRE(del);
    REQUIRE(del->status == 503);
    CHECK(json::parse(del->body)["error"]["retry_after_ms"] == 5000);

    auto create = h.sink.dispatch("POST", "/api/schedules",
                                  R"({"name":"nightly-scan","definition_id":"def-1",)"
                                  R"("frequency_type":"daily"})",
                                  "application/json", headers);
    REQUIRE(create);
    REQUIRE(create->status == 503);
    CHECK(json::parse(create->body)["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("POST /api/schedules: a NUL byte in name or scope_expression answers 400 with one "
          "denied row, stores nothing and writes no failure row",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute3",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    for (const char* body :
         {R"({"name":"a\u0000b","definition_id":"def-1","frequency_type":"daily"})",
          R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily",)"
          R"("scope_expression":"tag:a\u0000b"})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        CHECK_FALSE(parsed.contains("id"));

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "schedule.create");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id.empty());
        CHECK(h.audits[0].detail == "field_contains_nul");
    }
    CHECK(h.schedule_engine->query_schedules().empty());
}

TEST_CASE("POST /api/schedules: invalid UTF-8 in a text field answers 400 with no failure row "
          "and stores nothing",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute4",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    const std::string body = std::string(R"({"name":"a)") + "\xff" +
                             R"(b","definition_id":"def-1","frequency_type":"daily"})";
    auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 400);
    // The error body is serialisable and carries a text, never the offending byte.
    auto parsed = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(parsed.is_discarded());
    CHECK_FALSE(parsed.contains("id"));
    REQUIRE(parsed.contains("error"));
    CHECK(parsed["error"].is_string());
    for (const auto& a : h.audits)
        CHECK(a.result != "failure");
    CHECK(h.schedule_engine->query_schedules().empty());
}

TEST_CASE("POST /api/schedules: a body that is not valid JSON answers 400 with a fixed error "
          "text, writes no audit row and stores nothing",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute7",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    const std::string invalid_utf8 = std::string(R"({"name":"a)") + "\xff" + R"(b"})";
    for (const std::string& body : {std::string(R"({"name":)"), std::string("not json"),
                                    invalid_utf8}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto parsed = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(parsed.is_discarded());
        REQUIRE(parsed.contains("error"));
        CHECK(parsed["error"] == "invalid JSON in request body");
        CHECK(h.audits.empty());
    }
    CHECK(h.schedule_engine->query_schedules().empty());
}

namespace {

/// A BEFORE INSERT trigger on `schedule_engine.schedules` that raises with the given SQLSTATE
/// ("23514" check_violation, "22003" numeric_value_out_of_range, "P0001" plain RAISE), so the
/// insert is refused by the store with a controlled error class.
void refuse_schedule_inserts(ScheduleRouteHarness& h, const std::string& sqlstate) {
    exec_sql(h, "CREATE FUNCTION schedule_engine.yuzu_test_refuse() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'insert refused' "
                "USING ERRCODE = TG_ARGV[0]; END $$");
    const std::string trg = "CREATE TRIGGER yuzu_test_refuse BEFORE INSERT ON "
                            "schedule_engine.schedules FOR EACH ROW EXECUTE FUNCTION "
                            "schedule_engine.yuzu_test_refuse('" +
                            sqlstate + "')";
    exec_sql(h, trg.c_str());
}

} // namespace

TEST_CASE("POST /api/schedules: a value the store refuses (SQLSTATE class 22 or 23) answers "
          "400 with one denied invalid_field_value row; any other store error stays 503 with a "
          "failure row",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    const std::string sqlstate = GENERATE(as<std::string>{}, "23514", "22003", "P0001");
    INFO(sqlstate);
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute8",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    refuse_schedule_inserts(h, sqlstate);

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               R"({"name":"nightly-scan","definition_id":"def-1",)"
                               R"("frequency_type":"daily"})",
                               "application/json", headers);
    REQUIRE(res);
    auto parsed = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(parsed.is_discarded());
    CHECK_FALSE(parsed.contains("id"));

    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.create");
    CHECK(h.audits[0].target_id.empty());
    if (sqlstate == "P0001") {
        CHECK(res->status == 503);
        CHECK(h.audits[0].result == "failure");
        CHECK(h.audits[0].detail == "store_error");
    } else {
        CHECK(res->status == 400);
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail == "invalid_field_value");
    }
    CHECK(h.schedule_engine->query_schedules().empty());
}

namespace {

/// A DEFERRED constraint trigger that raises when the transaction commits: the INSERT itself
/// succeeds and then the COMMIT fails. It is the nearest controllable stand-in for a commit whose
/// answer never arrived: in both cases the caller learns only that the transaction did not report
/// success after its statement had run.
void fail_schedule_commits(ScheduleRouteHarness& h) {
    exec_sql(h, "CREATE FUNCTION schedule_engine.yuzu_test_fail_commit() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'commit refused' "
                "USING ERRCODE = 'P0001'; END $$");
    exec_sql(h, "CREATE CONSTRAINT TRIGGER yuzu_test_fail_commit AFTER INSERT ON "
                "schedule_engine.schedules DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
                "EXECUTE FUNCTION schedule_engine.yuzu_test_fail_commit()");
}

} // namespace

TEST_CASE("POST /api/schedules: a fault after the insert ran answers 503 with an unknown "
          "outcome and no retry hint; a fault before any write keeps the hint",
          "[server][routes][schedule_routes][rest][pg][validation]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute9",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    const std::string body = R"({"name":"nightly-scan","definition_id":"def-1",)"
                             R"("frequency_type":"daily"})";

    // The statement ran and the commit failed: the write may or may not have landed, so the
    // answer must not tell the client to retry.
    fail_schedule_commits(h);
    auto unknown = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
    REQUIRE(unknown);
    CHECK(unknown->status == 503);
    auto parsed = json::parse(unknown->body, nullptr, false);
    REQUIRE_FALSE(parsed.is_discarded());
    CHECK_FALSE(parsed.contains("id"));
    REQUIRE(parsed.contains("error"));
    CHECK(parsed["error"]["code"] == 503);
    CHECK(parsed["error"]["outcome"] == "unknown");
    CHECK_FALSE(parsed["error"].contains("retry_after_ms"));
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].action == "schedule.create");
    CHECK(h.audits[0].result == "failure");
    CHECK(h.audits[0].target_id.empty());
    CHECK(h.audits[0].detail == "outcome_unknown");

    // Control: with the table gone no write was attempted, a retry is safe, and the hint stays.
    h.audits.clear();
    exec_sql(h, "DROP TRIGGER yuzu_test_fail_commit ON schedule_engine.schedules");
    drop_schedules_table(h);
    auto before_write =
        h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
    REQUIRE(before_write);
    CHECK(before_write->status == 503);
    auto control = json::parse(before_write->body, nullptr, false);
    REQUIRE_FALSE(control.is_discarded());
    CHECK(control["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(control["error"].contains("outcome"));
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].detail == "store_error");
}

TEST_CASE("schedule engine: create_schedule reports an unknown outcome when the transaction "
          "fails after the insert ran",
          "[server][schedule_engine][pg][validation]") {
    ScheduleRouteHarness h;
    InstructionSchedule clean;
    clean.name = "nightly-scan";
    clean.definition_id = "def-1";
    clean.frequency_type = "daily";

    fail_schedule_commits(h);
    auto unknown = h.schedule_engine->create_schedule(clean);
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error() == kScheduleCreateOutcomeUnknownError);
    CHECK(unknown.error() != kScheduleCreateInsertFailedError);
    CHECK(h.schedule_engine->query_schedules().empty());
}

TEST_CASE("schedule engine: create_schedule tells a refused field value from a store failure",
          "[server][schedule_engine][pg][validation]") {
    ScheduleRouteHarness h;

    InstructionSchedule nul_name;
    nul_name.name = std::string("a\0b", 3);
    nul_name.definition_id = "def-1";
    nul_name.frequency_type = "daily";
    auto nul = h.schedule_engine->create_schedule(nul_name);
    REQUIRE_FALSE(nul.has_value());
    CHECK(nul.error() == kScheduleCreateValueRefusedError);

    InstructionSchedule bad_utf8 = nul_name;
    bad_utf8.name = "a\xff" "b";
    auto utf8 = h.schedule_engine->create_schedule(bad_utf8);
    REQUIRE_FALSE(utf8.has_value());
    CHECK(utf8.error() == kScheduleCreateValueRefusedError);
    CHECK(h.schedule_engine->query_schedules().empty());

    // An integrity violation (class 23) is a refusal of the request's values too; an error of
    // any other class is a store failure.
    InstructionSchedule clean = nul_name;
    clean.name = "nightly-scan";
    refuse_schedule_inserts(h, "23514");
    auto integrity = h.schedule_engine->create_schedule(clean);
    REQUIRE_FALSE(integrity.has_value());
    CHECK(integrity.error() == kScheduleCreateValueRefusedError);
    exec_sql(h, "DROP TRIGGER yuzu_test_refuse ON schedule_engine.schedules");
    exec_sql(h, "CREATE TRIGGER yuzu_test_refuse BEFORE INSERT ON schedule_engine.schedules "
                "FOR EACH ROW EXECUTE FUNCTION schedule_engine.yuzu_test_refuse('P0001')");
    auto other = h.schedule_engine->create_schedule(clean);
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error() == kScheduleCreateInsertFailedError);
    exec_sql(h, "DROP TRIGGER yuzu_test_refuse ON schedule_engine.schedules");

    // With the table gone the same clean request fails as a store failure, not a refusal.
    drop_schedules_table(h);
    auto failed = h.schedule_engine->create_schedule(clean);
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error() == kScheduleCreateInsertFailedError);
}

// ── Interim service-scoped-token deny (guardian-confinement-2298) ─────────
//
// A created/enabled schedule fires unattended through ScheduleRunner with NO
// per-fire confinement (exec_visible=std::nullopt) — worse than a one-shot
// mutating read. Bundled: DELETE/enable are also username-owner-scoped
// (ApiToken::principal_id), so a service-scoped token sharing its creating
// principal's username could otherwise arm recurring fleet-wide dispatch or
// destroy another principal's schedule. See schedule_routes.hpp's
// "SERVICE-SCOPED TOKEN NOTE" — there is no explicit deny call left in any
// of the 4 routes; every 403 below is produced by require_permission's own
// service-scope branch alone (kServiceScopeGlobalSafe is compile-time-empty
// for every securable type).

TEST_CASE("schedule routes: a service-scoped token is denied on all 4 routes even holding "
          "otherwise-sufficient grants",
          "[server][routes][schedule_routes][guardian-confinement][rest][pg]") {
    ScheduleRouteHarness h;
    InstructionSchedule sched;
    sched.name = "nightly-scan";
    sched.definition_id = "def-1";
    sched.frequency_type = "daily";
    sched.created_by = "svc-owner";
    auto created = h.schedule_engine->create_schedule(sched);
    REQUIRE(created.has_value());

    // ITServiceOwner-shaped grant: the role alone would pass every gate
    // below, same as production.
    auto headers = h.service_scoped_headers_for(
        "svc-owner", "ServiceScheduleAll",
        {{"Schedule", "Read"}, {"Schedule", "Write"}, {"Schedule", "Delete"},
         {"Execution", "Execute"}},
        "printers");

    auto get = h.sink.Get("/api/schedules", headers);
    REQUIRE(get);
    CHECK(get->status == 403);

    auto post = h.sink.dispatch("POST", "/api/schedules",
                                R"({"name":"x","definition_id":"def-1",)"
                                R"("frequency_type":"daily"})",
                                "application/json", headers);
    REQUIRE(post);
    CHECK(post->status == 403);

    auto del = h.sink.dispatch("DELETE", "/api/schedules/" + *created, "", "application/json",
                               headers);
    REQUIRE(del);
    CHECK(del->status == 403);

    auto enable = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                                  R"({"enabled":true})", "application/json", headers);
    REQUIRE(enable);
    CHECK(enable->status == 403);

    // #3378: the specific, concerning direction — even DISABLE (the
    // documented "always reachable" kill switch) is denied for a
    // service-scoped token, because Schedule:Write is gated unconditionally
    // before the body is parsed, so the enable route never distinguishes
    // enabled=true from enabled=false for this token class. Pre-existing,
    // not introduced or fixed by this extraction; see #3378.
    auto disable = h.sink.dispatch("POST", "/api/schedules/" + *created + "/enable",
                                   R"({"enabled":false})", "application/json", headers);
    REQUIRE(disable);
    CHECK(disable->status == 403);

    // Nothing above actually mutated the fleet-wide row.
    auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(scheds[0].id == *created);

    // Gate 8 (#2298 PR 3 hardening round, supersedes the prior GC-7 fix this
    // test pinned): `.permission` is omitted entirely, not renamed to the
    // "correct" grant — kServiceScopeGlobalSafe is compile-time-empty, so no
    // grant, correctly-named or not, actually admits a service-scoped caller
    // here (routed-concern MUST clause 5).
    auto post_body = json::parse(post->body, nullptr, false);
    REQUIRE_FALSE(post_body.is_discarded());
    CHECK_FALSE(post_body["error"].contains("permission"));
}

// deny_service_scoped_schedule and its direct unit-test block used to sit
// here — retired together (#3290 Phase 2 bucket 1a): the function's only
// four call sites (the interim handle_create_schedule extraction, and three
// inline server.cpp schedule routes) all fired after their route's own
// require_permission gate, which guardian-confinement-2298 PR 3 ("the
// flip") made provably dead — a service-scoped session can never reach any
// of them. The route-level regression test above still proves the
// observable 403 behavior is unchanged; it's produced by require_permission
// directly instead of this retired helper.

// guardian-confinement-2298 hardening sweep: extract_json_string only
// matches a JSON *string*, so a real JSON boolean {"enabled":false} — the
// standards-compliant encoding every JSON client library produces for a
// boolean field — used to silently fall through to the "absent" default
// (true), inverting the request and defeating the disable-always-reachable
// kill switch (H-01). Pure function, no harness needed.
TEST_CASE("parse_schedule_enabled: accepts real JSON booleans and the integers 0 and 1",
          "[server][routes][schedule_routes][guardian-confinement]") {
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":true})") == true);
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":false})") == false); // the inversion bug
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":1})") == true);
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":0})") == false); // used to ARM it
    // The exact strings keep the kill switch reachable for clients that send text.
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":"false"})") == false);
    CHECK(schedule::parse_schedule_enabled(R"({"enabled":"true"})") == true);
    CHECK(schedule::parse_schedule_enabled(R"({})") == true);  // missing key -> default
    CHECK(schedule::parse_schedule_enabled("") == true);       // no body -> default
    // A whitespace-only body is blank too (like the rotate and enrollment readers), not a 400.
    for (const char* blank : {"\n", "  ", " \t\r\n"}) {
        INFO("blank body of " << std::string(blank).size() << " bytes");
        CHECK(schedule::parse_schedule_enabled(blank) == true);
    }
    // Everything else is refused (#4644), never inferred as "arm": any other string (case variants
    // included), other numbers, null, containers, and a truncated or non-object document.
    for (const char* bad :
         {R"({"enabled":"True"})", R"({"enabled":"FALSE"})", R"({"enabled":"0"})",
          R"({"enabled":""})", R"({"enabled":null})", R"({"enabled":2})", R"({"enabled":-1})",
          R"({"enabled":1.0})", R"({"enabled":5.5})", R"({"enabled":1e3})",
          R"({"enabled":4294967297})", R"({"enabled":9223372036854775808})",
          R"({"enabled":18446744073709551615})", R"({"enabled":[]})", R"({"enabled":{}})",
          R"({"enabled":fals)", "not json", "[]", "5", "null", R"("x")"}) {
        INFO(bad);
        CHECK_FALSE(schedule::parse_schedule_enabled(bad).has_value());
    }
}

// #4644: a schedule's numeric fields were read with `body.value(k, int)`, a plain static_cast, so
// 4294967297 minutes became an EVERY-MINUTE schedule that fires unattended against the fleet, 5.5
// became 5, and a string or null threw nlohmann's text back. Each is now a strict JSON integer in
// its documented range, and a 400 creates nothing.
TEST_CASE("POST /api/schedules: interval_minutes, day_of_week and day_of_month are strict "
          "integers in range; a bad value creates nothing (#4644)",
          "[server][routes][schedule_routes][numeric_params][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    struct Field {
        const char* key;
        const char* frequency;
        std::vector<std::string> extra_bad; ///< range violations specific to the field
    };
    const std::vector<Field> fields = {
        // 35791394 = floor(INT32_MAX / 60) is the largest value the advance SQL can multiply by 60.
        {"interval_minutes", "interval", {"0", "35791395", "2147483647", "2147483648"}},
        {"day_of_week", "weekly", {"7", "2147483648"}},
        {"day_of_month", "monthly", {"0", "29", "2147483648"}},
    };
    const std::vector<std::string> common_bad = {
        "4294967297",           "9223372036854775808", "18446744073709551615",
        "-1",                   "1e3",                 "5.5",
        "\"7\"",                "\"\"",                 "null",
        "true",                 "[]",                  "{}"};

    for (const auto& f : fields) {
        std::vector<std::string> bad = common_bad;
        bad.insert(bad.end(), f.extra_bad.begin(), f.extra_bad.end());
        for (const auto& v : bad) {
            const std::string body = std::string(R"({"name":"s","definition_id":"def-1",)") +
                                     "\"frequency_type\":\"" + f.frequency + "\",\"" + f.key +
                                     "\":" + v + "}";
            INFO(body);
            auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(res->body.find(f.key) != std::string::npos); // names the offending key
            CHECK(h.schedule_engine->query_schedules().empty());
        }
        // A truncated body is refused too.
        const std::string truncated = std::string(R"({"name":"s","definition_id":"def-1",)") +
                                      "\"frequency_type\":\"" + f.frequency + "\",\"" + f.key +
                                      "\":6";
        auto res = h.sink.dispatch("POST", "/api/schedules", truncated, "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.schedule_engine->query_schedules().empty());
    }
    CHECK(h.audits.empty()); // every refusal is pre-store and unaudited, like the other 400s

    // The documented values still create, including the boundaries.
    const std::vector<std::string> ok_bodies = {
        R"({"name":"a","definition_id":"d","frequency_type":"interval","interval_minutes":1})",
        R"({"name":"b","definition_id":"d","frequency_type":"interval","interval_minutes":35791394})",
        R"({"name":"c","definition_id":"d","frequency_type":"weekly","day_of_week":0})",
        R"({"name":"d","definition_id":"d","frequency_type":"weekly","day_of_week":6})",
        R"({"name":"e","definition_id":"d","frequency_type":"monthly","day_of_month":1})",
        R"({"name":"f","definition_id":"d","frequency_type":"monthly","day_of_month":28})",
        R"({"name":"g","definition_id":"d","frequency_type":"daily"})"};
    for (const auto& body : ok_bodies) {
        INFO(body);
        auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 200);
    }
    auto scheds = h.schedule_engine->query_schedules();
    CHECK(scheds.size() == ok_bodies.size());
    for (const auto& sc : scheds) {
        if (sc.name == "b")
            CHECK(sc.interval_minutes == 35791394);
        if (sc.name == "d")
            CHECK(sc.day_of_week == 6);
        if (sc.name == "f")
            CHECK(sc.day_of_month == 28);
    }
}

// #4644: `{"enabled":0}` (or any number, "no", null) used to ARM the schedule, since only the
// exact string "false" disarmed it. A refused value now changes nothing in either direction.
TEST_CASE("POST /api/schedules/:id/enable: enabled must be a boolean or the integer 0 or 1; a "
          "refused value arms and changes nothing (#4644)",
          "[server][routes][schedule_routes][numeric_params][rest][pg]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-owner", "ScheduleEnabler",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    const auto make = [&h](bool enabled) {
        InstructionSchedule sched;
        sched.name = "nightly-scan";
        sched.definition_id = "def-1";
        sched.frequency_type = "daily";
        sched.enabled = enabled;
        sched.created_by = "sched-owner";
        auto created = h.schedule_engine->create_schedule(sched);
        REQUIRE(created.has_value());
        return *created;
    };
    const auto state = [&h](const std::string& id) {
        for (const auto& sc : h.schedule_engine->query_schedules())
            if (sc.id == id)
                return sc.enabled;
        FAIL("schedule vanished");
        return false;
    };

    const std::vector<std::string> bad = {
        R"({"enabled":"True"})", R"({"enabled":"FALSE"})", R"({"enabled":"0"})",
        R"({"enabled":"no"})",   R"({"enabled":""})",      R"({"enabled":null})",
        R"({"enabled":2})",      R"({"enabled":-1})",      R"({"enabled":1.0})",
        R"({"enabled":5.5})",    R"({"enabled":1e3})",     R"({"enabled":4294967297})",
        R"({"enabled":9223372036854775808})", R"({"enabled":18446744073709551615})",
        R"({"enabled":[]})",     R"({"enabled":{}})",      R"({"enabled":tru)",
        "not json",              "[]",                     "5"};

    // Armed schedule must stay armed, disarmed must stay disarmed, whatever the refused value.
    const auto armed = make(true);
    const auto disarmed = make(false);
    for (const auto& body : bad) {
        INFO(body);
        for (const auto& id : {armed, disarmed}) {
            auto res = h.sink.dispatch("POST", "/api/schedules/" + id + "/enable", body,
                                       "application/json", headers);
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        CHECK(state(armed) == true);
        CHECK(state(disarmed) == false);
    }
    CHECK(h.audits.empty()); // no enable/disable audit row for a refused request

    // The accepted encodings, both directions.
    const struct {
        const char* body;
        bool want;
    } good[] = {{R"({"enabled":false})", false}, {R"({"enabled":true})", true},
                {R"({"enabled":0})", false},     {R"({"enabled":1})", true},
                {R"({"enabled":"false"})", false}, {R"({"enabled":"true"})", true}};
    for (const auto& g : good) {
        INFO(g.body);
        auto res = h.sink.dispatch("POST", "/api/schedules/" + armed + "/enable", g.body,
                                   "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(state(armed) == g.want);
    }

    // A whitespace-only body is blank (the bare enable action), like the rotate and enrollment
    // readers, not a 400.
    for (const char* blank : {"", "\n", "  "}) {
        auto res = h.sink.dispatch("POST", "/api/schedules/" + disarmed + "/enable", blank,
                                   "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(state(disarmed) == true);
        (void)h.sink.dispatch("POST", "/api/schedules/" + disarmed + "/enable",
                              R"({"enabled":false})", "application/json", headers);
        CHECK(state(disarmed) == false);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Wiring tripwire: every case above proves register_schedule_routes' OWN
// handlers are correct, but nothing above reads server.cpp — a future edit
// that drops the production `register_schedule_routes(...)` call at
// server.cpp's registration site would leave every case above green while
// the real server 404s all 4 routes. Mirrors
// test_custom_properties_routes.cpp's tripwire (adversarial review finding,
// #4078 tracks generalizing this pattern across the campaign).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("schedule_routes: wiring -- server.cpp still calls register_schedule_routes",
          "[server][routes][schedule_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    CHECK(src.find("register_schedule_routes(") != std::string::npos);
}

// sg10 / UP-1: a parameters key the agent would truncate is a 400 with ONE denied row and the counter,
// nothing is stored.
TEST_CASE("POST /api/schedules: a parameters key with a NUL or control byte answers 400, is audited "
          "and counted, and stores nothing (sg10)",
          "[server][routes][schedule_routes][rest][pg][validation][sg10]") {
    ScheduleRouteHarness h;
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute5",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});
    for (const char* body :
         {R"({"name":"s","definition_id":"def-1","frequency_type":"daily","parameters":{"targets\u0000x":"h"}})",
          R"({"name":"s","definition_id":"def-1","frequency_type":"daily","parameters":{"a\u0007b":"h"}})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.dispatch("POST", "/api/schedules", body, "application/json", headers);
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "schedule.create");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].detail == "reason=param_key_invalid");
    }
    CHECK(h.metrics
              .counter("yuzu_server_dispatch_target_rejected_total",
                       {{"route", "schedule"}, {"reason", "param_key_invalid"}})
              .value() == 2.0);
    CHECK(h.schedule_engine->query_schedules().empty());
}

// The persistence-layer backstop: a direct create_schedule (not through the route) refuses the same.
TEST_CASE("ScheduleEngine::create_schedule: a parameter_values key with a NUL or control byte is refused "
          "(sg10 backstop)",
          "[server][schedule_routes][pg][sg10]") {
    ScheduleRouteHarness h;
    InstructionSchedule s;
    s.name = "bad";
    s.definition_id = "def-1";
    s.frequency_type = "daily";
    s.created_by = "tester";
    for (const char* raw : {R"({"targets\u0000x":"h"})", R"({"a\u0007b":"h"})", R"({"k":"v\u0000w"})"}) {
        s.parameter_values = raw;
        auto r = h.schedule_engine->create_schedule(s);
        CHECK_FALSE(r.has_value());
    }
    CHECK(h.schedule_engine->query_schedules().empty());
}

// ── A literal typed into a secret-reference field is stored nowhere (ADR-3011) ──────────────

namespace {

constexpr CommandCapability kScheduleSecretRow{
    .plugin = "certificates",
    .action = "scan",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Security",
    .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Medium,
    .system_reserved = false,
    .execute_gate = ExecuteGate::AdminOrApproval,
    .param_escalation_key = "keystore_secret_ref",
    .param_escalation_securable = "PluginSecret",
    .secret_param = "keystore_secret_ref",
};
constexpr CommandCapability kScheduleOrdinaryRow{
    .plugin = "os_info",
    .action = "os_version",
    .dispatch_class = DispatchClass::ReadOnly,
    .mutability = Mutability::None,
    .securable = "Inventory",
    .operation = authz::Operation::Read,
    .risk_tier = authz::RiskTier::Low,
    .system_reserved = false,
    .execute_gate = ExecuteGate::None,
};

using Lookup = schedule::ScheduleDefinitionLookup;
using Verdict = schedule::ScheduleReferenceDecision::Verdict;

schedule::DefinitionLookupFn answers(Lookup result) {
    return [result](const std::string&) { return result; };
}

constexpr const char* kScheduleLiteral = "Hunter2 Sentinel-LITERAL";

std::string schedule_body_with(const std::string& parameters_json) {
    return R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily","parameters":)" +
           parameters_json + "}";
}

} // namespace

TEST_CASE("decide_schedule_reference: every outcome of the decision",
          "[server][schedule_routes][dispatch_secrets]") {
    const std::string bad = R"({"keystore_secret_ref":"Has Space"})";
    const std::string good = R"({"keystore_secret_ref":"it_ks"})";
    const Lookup secret{Lookup::Result::kFound, kScheduleSecretRow};
    const Lookup ordinary{Lookup::Result::kFound, kScheduleOrdinaryRow};
    const Lookup uncatalogued{Lookup::Result::kFound, std::nullopt};
    const Lookup absent{Lookup::Result::kAbsent, std::nullopt};
    const Lookup fault{Lookup::Result::kStoreFault, std::nullopt};

    SECTION("a malformed reference is refused with the dispatch's own reason") {
        const auto d = schedule::decide_schedule_reference(bad, "def-1", answers(secret));
        CHECK(d.verdict == Verdict::kRefused);
        REQUIRE(d.denial);
        CHECK(d.denial->reason == detail::DispatchDenialReason::SecretNotConfigured);
        CHECK(d.plugin == "certificates");
        CHECK(d.action == "scan");
    }
    SECTION("a well-formed reference passes") {
        CHECK(schedule::decide_schedule_reference(good, "def-1", answers(secret)).verdict ==
              Verdict::kAdmit);
    }
    SECTION("a row with no secret_param, or a pair outside the catalogue, passes whatever the "
            "value is") {
        CHECK(schedule::decide_schedule_reference(bad, "def-1", answers(ordinary)).verdict ==
              Verdict::kAdmit);
        CHECK(schedule::decide_schedule_reference(bad, "def-1", answers(uncatalogued)).verdict ==
              Verdict::kAdmit);
    }
    SECTION("empty parameters pass whatever the lookup says, and the lookup is not asked") {
        int calls = 0;
        const schedule::DefinitionLookupFn counting = [&](const std::string&) {
            ++calls;
            return fault;
        };
        for (const char* empty : {"", "{}"})
            CHECK(schedule::decide_schedule_reference(empty, "def-1", counting).verdict ==
                  Verdict::kAdmit);
        CHECK(calls == 0);
    }
    SECTION("an absent definition with parameters is refused, with no denial") {
        const auto d = schedule::decide_schedule_reference(good, "def-1", answers(absent));
        CHECK(d.verdict == Verdict::kRefused);
        CHECK_FALSE(d.denial);
    }
    SECTION("a store fault, undecodable parameters and an unwired lookup are unavailable") {
        CHECK(schedule::decide_schedule_reference(good, "def-1", answers(fault)).verdict ==
              Verdict::kUnavailable);
        CHECK(schedule::decide_schedule_reference("[1,2", "def-1", answers(secret)).verdict ==
              Verdict::kUnavailable);
        CHECK(schedule::decide_schedule_reference("[1]", "def-1", answers(secret)).verdict ==
              Verdict::kUnavailable);
        CHECK(schedule::decide_schedule_reference(good, "def-1", {}).verdict ==
              Verdict::kUnavailable);
        CHECK(schedule::decide_schedule_reference("{}", "def-1", {}).verdict ==
              Verdict::kUnavailable);
    }
}

TEST_CASE("POST /api/schedules: a malformed secret reference is refused 400 and stored nowhere",
          "[server][routes][schedule_routes][dispatch_secrets][rest][pg]") {
    ScheduleRouteHarness h;
    h.lookup_result = {Lookup::Result::kFound, kScheduleSecretRow};
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch(
        "POST", "/api/schedules",
        schedule_body_with(std::string(R"({"keystore_secret_ref":")") + kScheduleLiteral + R"("})"),
        "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(json::parse(res->body)["reason"] == "secret_not_configured");
    CHECK(h.schedule_engine->query_schedules().empty()); // create_schedule never ran
    CHECK(res->body.find("Hunter2") == std::string::npos);
    CHECK(res->body.find("Sentinel-LITERAL") == std::string::npos);
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "denied");
    CHECK(h.audits[0].detail == "reason=secret_not_configured");
    for (const auto& a : h.audits) {
        CHECK(a.detail.find("Hunter2") == std::string::npos);
        CHECK(a.target_id.find("Hunter2") == std::string::npos);
    }
}

TEST_CASE("POST /api/schedules: a well-formed secret reference is stored, and the stored blob holds "
          "the reference only",
          "[server][routes][schedule_routes][dispatch_secrets][rest][pg]") {
    ScheduleRouteHarness h;
    h.lookup_result = {Lookup::Result::kFound, kScheduleSecretRow};
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               schedule_body_with(R"({"keystore_secret_ref":"it_ks"})"),
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto scheds = h.schedule_engine->query_schedules();
    REQUIRE(scheds.size() == 1);
    CHECK(json::parse(scheds[0].parameter_values) == json{{"keystore_secret_ref", "it_ks"}});
    CHECK(h.lookup_calls == 1);
}

TEST_CASE("POST /api/schedules: an absent definition is 400 with parameters and accepted without",
          "[server][routes][schedule_routes][dispatch_secrets][rest][pg]") {
    ScheduleRouteHarness h;
    h.lookup_result = {Lookup::Result::kAbsent, std::nullopt};
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto refused = h.sink.dispatch("POST", "/api/schedules",
                                   schedule_body_with(R"({"keystore_secret_ref":"it_ks"})"),
                                   "application/json", headers);
    REQUIRE(refused);
    CHECK(refused->status == 400);
    CHECK(json::parse(refused->body)["reason"] == "definition_unknown");
    CHECK(h.schedule_engine->query_schedules().empty());
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "denied");
    CHECK(h.audits[0].detail == "reason=definition_unknown");

    auto accepted = h.sink.dispatch("POST", "/api/schedules", schedule_body_with("{}"),
                                    "application/json", headers);
    REQUIRE(accepted);
    CHECK(accepted->status == 200);
    CHECK(h.schedule_engine->query_schedules().size() == 1);
}

TEST_CASE("POST /api/schedules: a definition store fault is 503 and stores nothing",
          "[server][routes][schedule_routes][dispatch_secrets][rest][pg]") {
    ScheduleRouteHarness h;
    h.lookup_result = {Lookup::Result::kStoreFault, std::nullopt};
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               schedule_body_with(R"({"keystore_secret_ref":"it_ks"})"),
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.schedule_engine->query_schedules().empty());
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "failure");
    CHECK(h.audits[0].detail == "reason=parameters_unchecked");
}

TEST_CASE("POST /api/schedules: an unwired definition lookup is 503 and stores nothing",
          "[server][routes][schedule_routes][dispatch_secrets][rest][pg]") {
    ScheduleRouteHarness h(/*wire_lookup=*/false);
    auto headers = h.session_headers_for("sched-op", "ScheduleAndExecute",
                                         {{"Schedule", "Write"}, {"Execution", "Execute"}});

    auto res = h.sink.dispatch("POST", "/api/schedules",
                               schedule_body_with(R"({"keystore_secret_ref":"it_ks"})"),
                               "application/json", headers);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.schedule_engine->query_schedules().empty());
}

// #7815: the create route resolves the caller again after its gates; when that yields nothing it
// creates no schedule, so none exists with an empty `created_by`.
TEST_CASE("POST /api/schedules creates nothing when the caller no longer resolves",
          "[server][routes][schedule_routes][7815][rest][pg]") {
    ScheduleRouteHarness h;
    MockHarness gates_pass; // gates admit; the session look-up yields nothing
    gates_pass.schedule_engine = h.schedule_engine.get();
    // Wired, so the parameter check before the caller look-up admits an empty body.
    gates_pass.lookup = [](const std::string&) {
        return schedule::ScheduleDefinitionLookup{
            schedule::ScheduleDefinitionLookup::Result::kAbsent, std::nullopt};
    };
    gates_pass.wire();

    auto res = gates_pass.sink.Post(
        "/api/schedules",
        R"({"name":"nightly-scan","definition_id":"def-1","frequency_type":"daily"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("unable to resolve caller identity") != std::string::npos);
    CHECK(h.schedule_engine->query_schedules().empty());
}
