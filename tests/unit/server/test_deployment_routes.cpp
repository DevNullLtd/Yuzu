/**
 * test_deployment_routes.cpp — SEC-2/SEC-3 confinement-gap class coverage for
 * DeploymentRoutes. DeploymentRoutes previously had no route-handler test
 * coverage at all (only DeploymentRunStore/deployment_engine had unit tests).
 *
 * GET /fragments/auto/deploy, GET /fragments/auto/deploy/result, and POST
 * /fragments/auto/deploy/delete all scope by session->username alone —
 * ApiToken::principal_id ("the username... who created it") means a
 * service-scoped token shares its creating principal's username, so a token
 * scoped to e.g. one IT service could otherwise read/advance/delete a
 * fleet-wide deployment its own principal created interactively. Denied the
 * same way as the sibling PreflightRoutes fix in this branch.
 *
 * POST /fragments/auto/deploy/run (the mutating create+first-dispatch route)
 * had no deny at all until external review (PR #3156) caught it - this file
 * previously left it deliberately uncovered pending a review of the
 * guarded-transition contract; that review found the missing deny, not a
 * conflict with it, so it is now fixed and covered below alongside its
 * siblings.
 */

#include "deployment_routes.hpp"
#include "four_eyes_automation.hpp" // four-eyes P2: the automation refusal metric
#include "deployment_run_store.hpp"
#include "preflight_run_store.hpp"
#include "pg/pg_pool.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;

namespace {

yuzu::test::PgTestTemplate deprun_routes_tpl{"deprun", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    DeploymentRunStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("deprun template: store failed to migrate");
}};

yuzu::test::PgTestTemplate preflight_routes_tpl{"preflight", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    PreflightRunStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("preflight template: store failed to migrate");
}};

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

PreflightRunRow make_run(const std::string& id, const std::string& owner, std::int64_t created) {
    PreflightRunRow r;
    r.run_id = id;
    r.execution_id = "preflight-" + id;
    r.created_by = owner;
    r.name = "test " + id;
    r.scope_label = "all visible devices";
    r.config_json = R"({"app_name":"","min_gib":20})";
    r.window_seconds = 300;
    r.created_at_ms = created;
    r.deadline_at_ms = created + 300000;
    r.status = "running";
    return r;
}

DeploymentRow make_dep(const std::string& id, const std::string& run_id, const std::string& owner,
                       std::int64_t created) {
    DeploymentRow d;
    d.deployment_id = id;
    d.source_run_id = run_id;
    d.created_by = owner;
    d.name = "test " + id;
    d.artifact_url = "https://repo.lan/pkg.msi";
    d.artifact_filename = "pkg.msi";
    d.artifact_sha256 = std::string(64, 'a');
    d.exec_args = "/qn";
    d.status = "running";
    d.created_at_ms = created;
    return d;
}

preflight::PreflightTarget tgt(const std::string& aid) { return {aid, "host-" + aid, "windows"}; }

} // namespace

// SEC-2/SEC-3 confinement-gap class (found via Gate 6 hardening re-check,
// the same "owner-scoped by username" sub-pattern as PreflightRoutes): a
// service-scoped token sharing its creating principal's username could
// otherwise read the deploy config form, poll/advance an in-flight
// deployment, or delete a deployment — all outside its own service.
TEST_CASE("deployment routes: config/result/delete deny a service-scoped "
          "token sharing the creator's username, nothing leaked or mutated",
          "[pg][deployment][routes][security]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool dep_pool{{.conninfo = depdb.dsn(), .size = 4}};
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    DeploymentRunStore deploy_store(dep_pool);
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(deploy_store.is_open());
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-confinement-1";
    auto run = make_run(run_id, "alice", t);
    run.go = 1;
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));

    const std::string dep_id = "dep-confinement-1";
    auto dep = make_dep(dep_id, run_id, "alice", t);
    REQUIRE(deploy_store.create_deployment(dep, {tgt("agent-1")}));

    // The SAME principal ("alice") now authenticates with a service-scoped
    // token — mirrors ApiToken::principal_id sharing the creator's username.
    auto serviceScopedAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        s.token_scope_service = "printers";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    // Deliberately WIRED to authorize "agent-1" (the deployment's only device,
    // still in step="pending") — if the deny were bypassed, advance() would
    // claim + dispatch it (deployment_engine.cpp's CAS-claim-and-stage step).
    // An unwired/empty devices_fn would make dispatched==0 vacuously true
    // regardless of the fix (the device is SKIPPED, not dispatched, when
    // unauthorized) — gov QE review already caught this exact trap once in
    // this branch (PreflightRoutes' deny test).
    auto devices = [](const std::string&) {
        DeviceRow d;
        d.agent_id = "agent-1";
        return std::vector<DeviceRow>{d};
    };
    int dispatched = 0;
    auto dispatch = [&dispatched](const std::string&, const std::string&,
                                  const std::vector<std::string>&, const std::string&,
                                  const std::unordered_map<std::string, std::string>&,
                                  const std::string&,
                                  const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        ++dispatched;
        return {.sent = 1, .command_id = "cmd-1"};
    };
    auto poll = [](const std::string&) { return std::unordered_map<std::string, deployment::AgentResponse>{}; };
    std::vector<std::string> audit_log;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string&) -> bool {
        audit_log.push_back(a + "|" + r);
        return true;
    };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, serviceScopedAuth, okPerm, devices, dispatch, poll, audit,
                           &preflight_store, &deploy_store);

    auto cfg = sink.Get("/fragments/auto/deploy?run=" + run_id);
    REQUIRE(cfg);
    CHECK(cfg->status == 403);
    CHECK(cfg->body.find(run.name) == std::string::npos);

    auto result = sink.Get("/fragments/auto/deploy/result?dep=" + dep_id);
    REQUIRE(result);
    CHECK(result->status == 403);
    CHECK(result->body.find(dep.artifact_filename) == std::string::npos);
    CHECK(dispatched == 0); // the mutating advance() tick never ran

    auto del = sink.Post("/fragments/auto/deploy/delete?dep=" + dep_id, "",
                         "application/x-www-form-urlencoded");
    REQUIRE(del);
    CHECK(del->status == 403);
    // The deployment survives — the deny fires before delete_deployment.
    REQUIRE(deploy_store.get_deployment(dep_id, "alice").has_value());
    // Gate 8 (#2298 PR 3 hardening round, supersedes the prior GC-7 fix
    // this test pinned): `.permission` is now omitted entirely, not
    // renamed to the "correct" grant — `kServiceScopeGlobalSafe` is
    // compile-time-empty, so no grant, correctly-named or not, actually
    // admits a service-scoped caller here (routed-concern MUST clause 5).
    auto del_body = nlohmann::json::parse(del->body, nullptr, false);
    REQUIRE_FALSE(del_body.is_discarded());
    CHECK_FALSE(del_body["error"].contains("permission"));

    // Important finding from external review (PR #3156): the create route
    // itself - the first fleet-wide dispatch, not just the config/poll/
    // delete siblings above - had no deny at all until this fix.
    auto create = sink.Post("/fragments/auto/deploy/run?run=" + run_id, "",
                            "application/x-www-form-urlencoded");
    REQUIRE(create);
    CHECK(create->status == 403);
    CHECK(dispatched == 0); // still zero - create never reached advance() either
    auto create_body = nlohmann::json::parse(create->body, nullptr, false);
    REQUIRE_FALSE(create_body.is_discarded());
    CHECK_FALSE(create_body["error"].contains("permission"));
    // No second deployment was created for this run - the run's only
    // running deployment is still the pre-existing fixture, unchanged.
    auto still_running = deploy_store.find_running_for_run(run_id, "alice");
    REQUIRE(still_running.has_value());
    CHECK(*still_running == dep_id);

    REQUIRE(audit_log.size() == 4);
    CHECK(audit_log[0] == "deployment.config.view|denied");
    CHECK(audit_log[1] == "deployment.advance|denied");
    CHECK(audit_log[2] == "deployment.delete|denied");
    CHECK(audit_log[3] == "deployment.create|denied");
}

TEST_CASE("deployment routes: ordinary session reaches config/result/delete, "
          "audited success",
          "[pg][deployment][routes][security]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool dep_pool{{.conninfo = depdb.dsn(), .size = 4}};
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    DeploymentRunStore deploy_store(dep_pool);
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(deploy_store.is_open());
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-ordinary-1";
    auto run = make_run(run_id, "alice", t);
    run.go = 1;
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));

    const std::string dep_id = "dep-ordinary-1";
    auto dep = make_dep(dep_id, run_id, "alice", t);
    REQUIRE(deploy_store.create_deployment(dep, {tgt("agent-1")}));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto devices = [](const std::string&) { return std::vector<DeviceRow>{}; };
    auto dispatch = [](const std::string&, const std::string&, const std::vector<std::string>&,
                       const std::string&, const std::unordered_map<std::string, std::string>&,
                       const std::string&,
                       const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        return {.sent = 1, .command_id = "cmd-1"};
    };
    auto poll = [](const std::string&) { return std::unordered_map<std::string, deployment::AgentResponse>{}; };
    std::vector<std::string> audit_log;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string&) -> bool {
        audit_log.push_back(a + "|" + r);
        return true;
    };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, devices, dispatch, poll, audit, &preflight_store,
                           &deploy_store);

    auto cfg = sink.Get("/fragments/auto/deploy?run=" + run_id);
    REQUIRE(cfg);
    CHECK(cfg->status != 403);
    CHECK(cfg->body.find(run.name) != std::string::npos);

    auto result = sink.Get("/fragments/auto/deploy/result?dep=" + dep_id);
    REQUIRE(result);
    CHECK(result->status != 403);

    auto del = sink.Post("/fragments/auto/deploy/delete?dep=" + dep_id, "",
                         "application/x-www-form-urlencoded");
    REQUIRE(del);
    CHECK(del->status != 403);
    CHECK_FALSE(deploy_store.get_deployment(dep_id, "alice").has_value());

    for (const auto& a : audit_log)
        CHECK(a.find("|denied") == std::string::npos);
}

// #4036 (api-parity Batch A) — GET /api/v1/deployments/preview REST twin.

TEST_CASE("deployment routes: GET /api/v1/deployments/preview is owner-scoped "
          "and shares deploy_preview_json with the MCP twin's builder",
          "[pg][deployment][routes][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-preview-1";
    auto run = make_run(run_id, "alice", t);
    run.go = 4;
    run.warn = 2;
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));
    REQUIRE(preflight_store.persist_grid(run_id, {}, /*total=*/6, /*go=*/4, /*warn=*/2,
                                         /*nogo=*/0, /*inc=*/0));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, /*devices_fn=*/{}, /*dispatch_fn=*/{},
                           /*poll_fn=*/{}, /*audit_fn=*/{}, &preflight_store,
                           /*deploy_store=*/nullptr);

    auto res = sink.Get("/api/v1/deployments/preview?run=" + run_id);
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["meta"]["api_version"] == "v1");
    CHECK(body["data"]["run_id"] == run_id);
    CHECK(body["data"]["name"] == run.name);
    CHECK(body["data"]["go"] == 4);
    CHECK(body["data"]["warn"] == 2);

    // Missing run param -> 400.
    auto missing = sink.Get("/api/v1/deployments/preview");
    REQUIRE(missing);
    CHECK(missing->status == 400);

    // A genuinely nonexistent run -> 404.
    auto other = sink.Get("/api/v1/deployments/preview?run=does-not-exist");
    REQUIRE(other);
    CHECK(other->status == 404);

    // A run that EXISTS but belongs to someone else -> the SAME 404, not
    // distinguishable from not-found (no existence oracle) — the fragment's
    // own posture. This is the case the "does-not-exist" id above cannot
    // prove: a real row, owned by bob, requested by alice's session.
    auto bob_run_id = std::string("run-preview-bob-1");
    auto bob_run = make_run(bob_run_id, "bob", t);
    REQUIRE(preflight_store.create_run(bob_run, {{"agent-2", "host-2", "linux"}}));
    auto not_yours = sink.Get("/api/v1/deployments/preview?run=" + bob_run_id);
    REQUIRE(not_yours);
    CHECK(not_yours->status == 404);
    CHECK(not_yours->body.find(bob_run_id) == std::string::npos);
}

TEST_CASE("deployment routes: GET /api/v1/deployments/preview denies a "
          "service-scoped token sharing the run creator's username, audited "
          "under deployment.config.view (not deployment.create)",
          "[pg][deployment][routes][rest][security]") {
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-preview-svc-1";
    auto run = make_run(run_id, "alice", t);
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));

    auto serviceScopedAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        s.token_scope_service = "printers";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    std::vector<std::string> audit_log;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string&) -> bool {
        audit_log.push_back(a + "|" + r);
        return true;
    };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, serviceScopedAuth, okPerm, /*devices_fn=*/{}, /*dispatch_fn=*/{},
                           /*poll_fn=*/{}, audit, &preflight_store, /*deploy_store=*/nullptr);

    auto res = sink.Get("/api/v1/deployments/preview?run=" + run_id);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find(run_id) == std::string::npos);
    REQUIRE(audit_log.size() == 1);
    CHECK(audit_log[0] == "deployment.config.view|denied");
}

TEST_CASE("deployment routes: GET /api/v1/deployments/preview 503s (not 404) "
          "when the pre-flight store's connection pool is exhausted, "
          "#4036 hardening round",
          "[pg][deployment][routes][rest]") {
    // A store-level fault must not read as "not found" — get_run's plain
    // accessor collapsed a pool-acquire timeout into the same nullopt as a
    // genuine miss/not-yours; get_run_checked distinguishes them, and this
    // route must surface the distinction as 503, matching rest-api.md's
    // published "Pre-flight run store unavailable → 503" contract for this
    // route (previously only true for the unwired-pointer case).
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    // A pool of exactly one, whose sole connection this test holds for the
    // duration — same recipe as test_api_token_store.cpp's "an EXHAUSTED
    // connection pool is kUnavailable, not kInvalid".
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 1}};
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-preview-starved-1";
    auto run = make_run(run_id, "alice", t);
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, /*devices_fn=*/{}, /*dispatch_fn=*/{},
                           /*poll_fn=*/{}, /*audit_fn=*/{}, &preflight_store,
                           /*deploy_store=*/nullptr);

    // Hold the pool's only connection with a longer timeout than the store's
    // own kReadTimeout (2s), so the route's internal acquire is the one that
    // times out first.
    auto hog = pre_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog); // we now hold the only connection

    auto res = sink.Get("/api/v1/deployments/preview?run=" + run_id);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find(run_id) == std::string::npos);
    // #2146 Batch A retry-hint audit: this genuine store-fault (not the
    // unwired-pointer case in the sibling TEST_CASE below) must carry a
    // retry hint matching the MCP twin's own kMcpStoreFaultShortRetryMs
    // (2000ms) — see mcp_server.cpp's get_deployment_preview handler and
    // mcp_retry.hpp.
    auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["error"].contains("retry_after_ms"));
    CHECK(body["error"]["retry_after_ms"].get<int>() == 2000);
}

TEST_CASE("deployment routes: GET /api/v1/deployments/preview 503s when the "
          "pre-flight store is unwired",
          "[deployment][routes][rest]") {
    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        return std::optional<auth::Session>(auth::Session{});
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, /*devices_fn=*/{}, /*dispatch_fn=*/{},
                           /*poll_fn=*/{}, /*audit_fn=*/{}, /*preflight_store=*/nullptr,
                           /*deploy_store=*/nullptr);

    auto res = sink.Get("/api/v1/deployments/preview?run=whatever");
    REQUIRE(res);
    CHECK(res->status == 503);
}

// ── Read-only list + detail twins (REST v1 + fragments) ──────────────────────

namespace {

// Ids are 16 lowercase hex like production (gen_id), which the detail route's id class needs.
std::string hex_id(int n) {
    char buf[17];
    std::snprintf(buf, sizeof buf, "%016x", n);
    return buf;
}

struct ReadRig {
    std::vector<std::string> audits;
    int dispatches = 0;
    int polls = 0;
    std::string user = "alice";
    std::string token_service; // non-empty => service-scoped session
    bool authed = true;
    bool auth_writes_401 = true; // false: auth_fn_ returns no session without touching res
    bool perm_allow = true;
    std::vector<std::pair<std::string, std::string>> perms;

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;

    void wire(PreflightRunStore* pre, DeploymentRunStore* dep) {
        routes.register_routes(
            sink,
            [this](const httplib::Request&,
                   httplib::Response& res) -> std::optional<auth::Session> {
                if (!authed) {
                    // The real auth_fn writes its own 401 (A4 envelope) before returning nullopt.
                    if (auth_writes_401) {
                        res.status = 401;
                        res.set_content(R"({"error":{"code":401,"message":"from auth_fn"}})",
                                        "application/json");
                    }
                    return std::nullopt;
                }
                auth::Session s;
                s.username = user;
                s.token_scope_service = token_service;
                return s;
            },
            [this](const httplib::Request&, httplib::Response& res, const std::string& type,
                   const std::string& op) {
                perms.emplace_back(type, op);
                if (!perm_allow) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403}})", "application/json");
                    return false;
                }
                return true;
            },
            /*devices_fn=*/{},
            [this](auto&&...) -> yuzu::server::ConfinedDispatchOutcome {
                ++dispatches;
                return {};
            },
            [this](const std::string&) -> std::unordered_map<std::string, deployment::AgentResponse> {
                ++polls;
                return {};
            },
            [this](const httplib::Request&, const std::string& a, const std::string& r,
                   const std::string&, const std::string&, const std::string&) -> bool {
                audits.push_back(a + "|" + r);
                return true;
            },
            pre, dep);
    }
};

} // namespace

TEST_CASE("deployment routes: GET /api/v1/deployments is owner-scoped, newest first, "
          "clamped, and never carries the installer URL or arguments",
          "[pg][deployment][routes][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());

    const auto t = now_ms();
    REQUIRE(store.create_deployment(make_dep(hex_id(1), "run-a", "alice", t - 3000), {tgt("a1")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(2), "run-b", "alice", t - 2000), {tgt("a2")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(3), "run-c", "alice", t - 1000), {tgt("a3")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(4), "run-d", "bob", t), {tgt("b1")}));

    ReadRig rig;
    rig.wire(nullptr, &store);

    auto res = rig.sink.Get("/api/v1/deployments");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto body = nlohmann::json::parse(res->body);
    REQUIRE(body["data"].size() == 3); // bob's row is not alice's
    CHECK(body["data"][0]["deployment_id"] == hex_id(3)); // newest first
    CHECK(body["data"][2]["deployment_id"] == hex_id(1));
    CHECK(res->body.find("repo.lan") == std::string::npos); // artifact_url never shipped
    CHECK(res->body.find("/qn") == std::string::npos);      // exec_args never shipped
    CHECK(body["data"][0]["has_args"] == true);
    // No `total`: it used to be rows.size(), which read as the owner's count and was not.
    CHECK_FALSE(body["pagination"].contains("total"));
    CHECK(body["pagination"]["truncated"] == false); // 3 rows, default limit 20
    // Gate shape: SoftwareDeployment:Read, and unaudited on success.
    REQUIRE_FALSE(rig.perms.empty());
    CHECK(rig.perms.back() == std::make_pair(std::string("SoftwareDeployment"), std::string("Read")));
    CHECK(rig.audits.empty());

    // The shared builder is the shape: the route's row IS deployment_row_json.
    auto direct = store.get_deployment(hex_id(3), "alice");
    REQUIRE(direct);
    CHECK(body["data"][0] == deployment_row_json(*direct));

    // The dashboard fragment says when it shows only the newest rows (alice owns 3).
    auto cut_frag = rig.sink.Get("/fragments/auto/deployments?limit=1");
    REQUIRE(cut_frag);
    CHECK(cut_frag->body.find("data-truncated=\"1\"") != std::string::npos);
    auto whole_frag = rig.sink.Get("/fragments/auto/deployments?limit=50");
    REQUIRE(whole_frag);
    CHECK(whole_frag->body.find("data-truncated") == std::string::npos);

    // limit clamps to 1..100; garbage is a 400, not a silent default.
    auto one = rig.sink.Get("/api/v1/deployments?limit=1");
    REQUIRE(one);
    CHECK(nlohmann::json::parse(one->body)["data"].size() == 1);
    // Alice owns 3, so a page of 1 must say more exist (the old `total` said 1).
    CHECK(nlohmann::json::parse(one->body)["pagination"]["truncated"] == true);
    auto three = rig.sink.Get("/api/v1/deployments?limit=3");
    REQUIRE(three);
    CHECK(nlohmann::json::parse(three->body)["data"].size() == 3);
    CHECK(nlohmann::json::parse(three->body)["pagination"]["truncated"] == false); // exactly full
    auto zero = rig.sink.Get("/api/v1/deployments?limit=0");
    REQUIRE(zero);
    CHECK(nlohmann::json::parse(zero->body)["data"].size() == 1);
    auto huge = rig.sink.Get("/api/v1/deployments?limit=99999");
    REQUIRE(huge);
    CHECK(huge->status == 200);
    CHECK(nlohmann::json::parse(huge->body)["pagination"]["page_size"] == 100); // ceiling
    CHECK(body["pagination"]["page_size"] == 20);                                // default
    auto bad = rig.sink.Get("/api/v1/deployments?limit=abc");
    REQUIRE(bad);
    CHECK(bad->status == 400);
    // Trailing junk is rejected, not read as its numeric prefix (`20junk` used to mean 20).
    for (const char* junk : {"20junk", "5%20", "1e2", "2.5", "+", ""}) {
        auto r = rig.sink.Get(std::string("/api/v1/deployments?limit=") + junk);
        REQUIRE(r);
        INFO("limit=" << junk);
        CHECK(r->status == 400);
    }
    auto ok = rig.sink.Get("/api/v1/deployments?limit=2");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("deployment routes: an auth seam that answers nothing still gets an A4 401",
          "[deployment][routes][rest][security]") {
    ReadRig rig;
    rig.authed = false;
    rig.auth_writes_401 = false; // auth_fn_ returns no session and leaves the response untouched
    rig.wire(nullptr, nullptr);
    for (const std::string path :
         {std::string("/api/v1/deployments"), "/api/v1/deployments/" + hex_id(1),
          std::string("/api/v1/deployments/preview")}) {
        INFO(path);
        auto r = rig.sink.Get(path);
        REQUIRE(r);
        CHECK(r->status == 401);
        const auto body = nlohmann::json::parse(r->body);
        CHECK(body["error"]["code"] == 401);
        CHECK_FALSE(body["error"]["correlation_id"].get<std::string>().empty());
    }
}

TEST_CASE("deployment routes: deployments list/detail gate matrix (401, service-scoped, RBAC)",
          "[pg][deployment][routes][rest][security]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.create_deployment(make_dep(hex_id(7), "run-g", "alice", now_ms()), {tgt("a1")}));

    const std::string detail = "/api/v1/deployments/" + hex_id(7);
    {
        ReadRig rig;
        rig.authed = false;
        rig.wire(nullptr, &store);
        CHECK(rig.sink.Get("/api/v1/deployments")->status == 401);
        CHECK(rig.sink.Get(detail)->status == 401);
        // The REST pair keeps the 401 body auth_fn_ wrote (A4 envelope), not a plain-text one.
        CHECK(rig.sink.Get("/api/v1/deployments")->body.find("from auth_fn") != std::string::npos);
        CHECK(rig.sink.Get(detail)->body.find("from auth_fn") != std::string::npos);
        CHECK(rig.sink.Get("/api/v1/deployments/preview")->body.find("from auth_fn") !=
              std::string::npos);
        CHECK(rig.sink.Get("/fragments/auto/deployments")->status == 401);
        CHECK(rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(7))->status == 401);
    }
    {
        // A service-scoped token shares its creator's username: denied, with its OWN audited
        // verbs, and nothing about the deployment leaks into the body.
        ReadRig rig;
        rig.token_service = "printers";
        rig.wire(nullptr, &store);
        auto l = rig.sink.Get("/api/v1/deployments");
        auto d = rig.sink.Get(detail);
        REQUIRE(l);
        REQUIRE(d);
        CHECK(l->status == 403);
        CHECK(d->status == 403);
        CHECK(d->body.find(hex_id(7)) == std::string::npos);
        CHECK(rig.sink.Get("/fragments/auto/deployments")->status == 403);
        CHECK(rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(7))->status == 403);
        REQUIRE(rig.audits.size() == 4);
        CHECK(rig.audits[0] == "deployment.list.view|denied");
        CHECK(rig.audits[1] == "deployment.detail.view|denied");
        CHECK(rig.perms.empty()); // refused before the RBAC gate was even consulted
    }
    {
        // RBAC says no (e.g. PlatformEngineer holds no SoftwareDeployment grant).
        ReadRig rig;
        rig.perm_allow = false;
        rig.wire(nullptr, &store);
        CHECK(rig.sink.Get("/api/v1/deployments")->status == 403);
        CHECK(rig.sink.Get(detail)->status == 403);
        CHECK(rig.sink.Get("/fragments/auto/deployments")->status == 403);
        CHECK(rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(7))->status == 403);
        CHECK(rig.dispatches == 0);
    }
}

TEST_CASE("deployment routes: GET /api/v1/deployments/{id} is owner-scoped, bounded, and "
          "never advances the engine",
          "[pg][deployment][routes][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());

    const auto t = now_ms();
    REQUIRE(store.create_deployment(make_dep(hex_id(10), "run-x", "alice", t),
                                    {tgt("a1"), tgt("a2"), tgt("a3")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(11), "run-y", "bob", t), {tgt("b1")}));

    ReadRig rig;
    rig.wire(nullptr, &store);

    auto res = rig.sink.Get("/api/v1/deployments/" + hex_id(10));
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["data"]["deployment_id"] == hex_id(10));
    CHECK(body["data"]["total"] == 3);
    CHECK(body["data"]["devices"].size() == 3);
    CHECK(body["data"]["truncated"] == false);
    CHECK(body["data"]["device_limit"] == 500); // default
    auto big = rig.sink.Get("/api/v1/deployments/" + hex_id(10) + "?limit=99999");
    REQUIRE(big);
    CHECK(nlohmann::json::parse(big->body)["data"]["device_limit"] == 5000); // ceiling
    CHECK(body["data"]["devices"][0]["hostname"] == "host-a1"); // ordered by hostname
    CHECK(res->body.find("repo.lan") == std::string::npos);

    // device limit: bounded read, exact counts, truncated flag.
    // The detail route rejects trailing junk in limit the same way the list does.
    auto junk = rig.sink.Get("/api/v1/deployments/" + hex_id(10) + "?limit=20junk");
    REQUIRE(junk);
    CHECK(junk->status == 400);
    auto cut = rig.sink.Get("/api/v1/deployments/" + hex_id(10) + "?limit=2");
    REQUIRE(cut);
    auto cj = nlohmann::json::parse(cut->body);
    CHECK(cj["data"]["devices"].size() == 2);
    CHECK(cj["data"]["truncated"] == true);
    CHECK(cj["data"]["total"] == 3);

    // Not-yours and not-found are the same 404 (no existence oracle).
    auto theirs = rig.sink.Get("/api/v1/deployments/" + hex_id(11));
    auto absent = rig.sink.Get("/api/v1/deployments/" + hex_id(99));
    REQUIRE(theirs);
    REQUIRE(absent);
    CHECK(theirs->status == 404);
    CHECK(absent->status == 404);
    CHECK(theirs->body.find(hex_id(11)) == std::string::npos);

    // The preview route (registered earlier, not hex) is not shadowed by the id class.
    auto prev = rig.sink.Get("/api/v1/deployments/preview");
    REQUIRE(prev);
    CHECK(prev->status != 404);

    // H3: reading never advances. No dispatch, no poll, no audit row, devices still pending.
    CHECK(rig.dispatches == 0);
    CHECK(rig.polls == 0);
    CHECK(rig.audits.empty());
    auto devs = store.get_devices(hex_id(10));
    REQUIRE(devs.size() == 3);
    for (const auto& d : devs)
        CHECK(d.step == "pending");
}

TEST_CASE("deployment routes: a store fault is a 503 with a retry hint, never an empty list "
          "or a 404",
          "[pg][deployment][routes][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 1}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.create_deployment(make_dep(hex_id(20), "run-f", "alice", now_ms()), {tgt("a1")}));

    ReadRig rig;
    rig.wire(nullptr, &store);

    auto hog = pool.try_acquire_for(std::chrono::seconds{8}); // hold the only connection
    REQUIRE(hog);

    auto l = rig.sink.Get("/api/v1/deployments");
    REQUIRE(l);
    CHECK(l->status == 503);
    auto lj = nlohmann::json::parse(l->body);
    CHECK(lj["error"]["retry_after_ms"].get<int>() == 2000);
    CHECK(l->body.find("\"data\"") == std::string::npos);

    auto d = rig.sink.Get("/api/v1/deployments/" + hex_id(20));
    REQUIRE(d);
    CHECK(d->status == 503); // an EXISTING deployment must not read as not-found

    // Fragments keep 200 (htmx does not swap a non-2xx) but say so, never "No deployments".
    auto fl = rig.sink.Get("/fragments/auto/deployments");
    REQUIRE(fl);
    CHECK(fl->status == 200);
    CHECK(fl->body.find("failbox") != std::string::npos);
    CHECK(fl->body.find("No deployments") == std::string::npos);
    auto fd = rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(20));
    REQUIRE(fd);
    CHECK(fd->body.find("failbox") != std::string::npos);
    CHECK(fd->body.find("not found") == std::string::npos);
}

TEST_CASE("deployment routes: deployment twins answer 503 when the store is unwired",
          "[deployment][routes][rest]") {
    ReadRig rig;
    rig.wire(nullptr, nullptr);
    CHECK(rig.sink.Get("/api/v1/deployments")->status == 503);
    CHECK(rig.sink.Get("/api/v1/deployments/" + hex_id(1))->status == 503);
    auto f = rig.sink.Get("/fragments/auto/deployments");
    REQUIRE(f);
    CHECK(f->status == 200);
    CHECK(f->body.find("failbox") != std::string::npos);
}

TEST_CASE("deployment routes: list fragment resolves the target label owner-scoped and says "
          "so when the run aged out; detail fragment reads not-yours like not-found",
          "[pg][deployment][routes][fragment]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool dep_pool{{.conninfo = depdb.dsn(), .size = 4}};
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    DeploymentRunStore store(dep_pool);
    PreflightRunStore pre(pre_pool);
    REQUIRE(store.is_open());
    REQUIRE(pre.is_open());

    const auto t = now_ms();
    auto run = make_run("run-kept", "alice", t);
    run.scope_label = "Finance <laptops>";
    REQUIRE(pre.create_run(run, {{"a1", "host-a1", "windows"}}));
    REQUIRE(store.create_deployment(make_dep(hex_id(30), "run-kept", "alice", t - 10),
                                    {tgt("a1")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(31), "run-gone", "alice", t), {tgt("a2")}));
    REQUIRE(store.create_deployment(make_dep(hex_id(32), "run-bob", "bob", t), {tgt("b1")}));

    ReadRig rig;
    rig.wire(&pre, &store);

    auto l = rig.sink.Get("/fragments/auto/deployments");
    REQUIRE(l);
    CHECK(l->status == 200);
    CHECK(l->body.find("Finance &lt;laptops&gt;") != std::string::npos);
    CHECK(l->body.find("Run no longer kept") != std::string::npos);
    CHECK(l->body.find(hex_id(32)) == std::string::npos); // bob's deployment is not listed
    CHECK(l->body.find("repo.lan") == std::string::npos);
    CHECK(l->get_header_value("Cache-Control") == "no-store");

    auto mine = rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(30));
    auto theirs = rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(32));
    auto absent = rig.sink.Get("/fragments/auto/deployments/detail?dep=" + hex_id(99));
    REQUIRE(mine);
    REQUIRE(theirs);
    REQUIRE(absent);
    CHECK(mine->body.find("host-a1") != std::string::npos);
    CHECK(mine->get_header_value("Cache-Control") == "no-store");
    CHECK(theirs->body == absent->body); // byte-identical: no existence oracle
    CHECK(theirs->body.find("aged out of retention") != std::string::npos);
    CHECK(rig.dispatches == 0);
    CHECK(rig.polls == 0);
    CHECK(rig.audits.empty());
}

TEST_CASE("deployment routes: the deploy results script reveals the empty notice with 'block'",
          "[deployment][routes][ui]") {
    DeploymentRow dep;
    const std::string h = render_deploy_results(dep, {}, "");
    CHECK(h.find("e.style.display=vis?'none':'block'") != std::string::npos);
    CHECK(h.find("vis?'none':''") == std::string::npos);
}

// A run id that is not valid is refused at the create route: the answer is "not found" and
// nothing is created or dispatched.
TEST_CASE("deployment routes: POST run with an invalid run id is refused, nothing is created or "
          "dispatched",
          "[pg][deployment][routes][validation]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool dep_pool{{.conninfo = depdb.dsn(), .size = 4}};
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    DeploymentRunStore deploy_store(dep_pool);
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(deploy_store.is_open());
    REQUIRE(preflight_store.is_open());

    const auto t = now_ms();
    const std::string run_id = "run-invalid-1";
    auto run = make_run(run_id, "alice", t);
    run.go = 1;
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));
    const std::string dep_id = "dep-invalid-1";
    REQUIRE(deploy_store.create_deployment(make_dep(dep_id, run_id, "alice", t), {tgt("agent-1")}));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto devices = [](const std::string&) {
        DeviceRow d;
        d.agent_id = "agent-1";
        return std::vector<DeviceRow>{d};
    };
    int dispatched = 0;
    auto dispatch = [&dispatched](const std::string&, const std::string&,
                                  const std::vector<std::string>&, const std::string&,
                                  const std::unordered_map<std::string, std::string>&,
                                  const std::string&,
                                  const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        ++dispatched;
        return {.sent = 1, .command_id = "cmd-1"};
    };
    auto poll = [](const std::string&) {
        return std::unordered_map<std::string, deployment::AgentResponse>{};
    };
    std::vector<std::string> audit_log;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string&) -> bool {
        audit_log.push_back(a + "|" + r);
        return true;
    };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, devices, dispatch, poll, audit, &preflight_store,
                           &deploy_store);

    const std::string cfg = "&url=https%3A%2F%2Frepo.lan%2Fpkg.msi&filename=pkg.msi&sha256=" +
                            std::string(64, 'a');
    auto res = sink.Post("/fragments/auto/deploy/run?run=" + run_id + "%00junk" + cfg, "",
                         "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->body.find("Pre-flight run not found") != std::string::npos);
    CHECK(dispatched == 0);
    CHECK(audit_log.empty()); // no create, no resume, nothing

    // The existing run's deployment is untouched and no second one was minted.
    auto still_running = deploy_store.find_running_for_run(run_id, "alice");
    REQUIRE(still_running.has_value());
    CHECK(*still_running == dep_id);

    auto dep_after = deploy_store.get_deployment(dep_id, "alice");
    REQUIRE(dep_after.has_value());
    CHECK(dep_after->status == "running");
    CHECK(dep_after->source_run_id == run_id);

    auto devices_after = deploy_store.get_devices(dep_id);
    REQUIRE(devices_after.size() == 1);
    CHECK(devices_after[0].agent_id == "agent-1");
    CHECK(devices_after[0].step == "pending");

    auto listing = deploy_store.list_deployments_checked("alice", /*is_admin=*/false, 10);
    REQUIRE(listing.has_value());
    CHECK(listing->rows.size() == 1);
}

// Four-eyes P2 (OD-19, QE F2): the hold reaches the REST detail and the deploy result page.
TEST_CASE("deployment routes: four-eyes P2: GET /api/v1/deployments/{id} names the hold on a "
          "running deployment, by reason, and null when nothing holds it",
          "[pg][deployment][routes][rest][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.create_deployment(make_dep(hex_id(40), "run-h", "alice", now_ms()), {tgt("a1")}));

    using Reason = yuzu::server::detail::DispatchDenialReason;
    std::optional<Reason> answer = Reason::SecondPersonRequired;
    ReadRig rig;
    rig.routes.set_four_eyes_refusal(
        [&](const std::string&, const std::string&) { return answer; }, nullptr);
    rig.wire(nullptr, &store);

    auto held = rig.sink.Get("/api/v1/deployments/" + hex_id(40));
    REQUIRE(held);
    REQUIRE(held->status == 200);
    auto j = nlohmann::json::parse(held->body);
    REQUIRE(j["data"]["four_eyes_hold"].is_object());
    CHECK(j["data"]["four_eyes_hold"]["reason"] == "second_person_required");
    CHECK_FALSE(j["data"]["four_eyes_hold"]["message"].get<std::string>().empty());

    answer = Reason::FourEyesStateUnknown;
    j = nlohmann::json::parse(rig.sink.Get("/api/v1/deployments/" + hex_id(40))->body);
    CHECK(j["data"]["four_eyes_hold"]["reason"] == "four_eyes_state_unknown");

    answer.reset();
    j = nlohmann::json::parse(rig.sink.Get("/api/v1/deployments/" + hex_id(40))->body);
    REQUIRE(j["data"].contains("four_eyes_hold"));
    CHECK(j["data"]["four_eyes_hold"].is_null());
    CHECK(rig.dispatches == 0); // a read never advances the engine
}

TEST_CASE("deployment routes: four-eyes P2: a deployment held on its first tick is audited at "
          "creation and at resume, not only from the first poll",
          "[pg][deployment][routes][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    YUZU_REQUIRE_PG_DB_TPL(predb, preflight_routes_tpl);
    PgPool dep_pool{{.conninfo = depdb.dsn(), .size = 4}};
    PgPool pre_pool{{.conninfo = predb.dsn(), .size = 4}};
    DeploymentRunStore deploy_store(dep_pool);
    PreflightRunStore preflight_store(pre_pool);
    REQUIRE(deploy_store.is_open());
    REQUIRE(preflight_store.is_open());
    const std::string run_id = "run-4eyes-create";
    auto run = make_run(run_id, "alice", now_ms());
    run.go = 1;
    REQUIRE(preflight_store.create_run(run, {{"agent-1", "host-1", "windows"}}));
    PreflightRunDeviceRow go_row;
    go_row.agent_id = "agent-1";
    go_row.hostname = "host-1";
    go_row.os = "windows";
    go_row.bucket = "go";
    go_row.updated_at_ms = now_ms();
    REQUIRE(preflight_store.persist_grid(run_id, {go_row}, /*total=*/1, /*go=*/1, /*warn=*/0,
                                         /*nogo=*/0, /*inc=*/0));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto devices = [](const std::string&) {
        DeviceRow d;
        d.agent_id = "agent-1";
        return std::vector<DeviceRow>{d};
    };
    int sends = 0;
    auto dispatch = [&](const std::string&, const std::string&, const std::vector<std::string>&,
                        const std::string&, const std::unordered_map<std::string, std::string>&,
                        const std::string&,
                        const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        ++sends;
        return {.sent = 1, .command_id = "cmd-1"};
    };
    auto poll = [](const std::string&) {
        return std::unordered_map<std::string, deployment::AgentResponse>{};
    };
    std::vector<std::string> audits;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string& d) {
        audits.push_back(a + "|" + r + "|" + d.substr(0, d.find(' ')));
        return true;
    };

    DeploymentRoutes routes;
    using Reason = yuzu::server::detail::DispatchDenialReason;
    routes.set_four_eyes_refusal(
        [](const std::string&, const std::string&) -> std::optional<Reason> {
            return Reason::SecondPersonRequired;
        },
        nullptr);
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, devices, dispatch, poll, audit, &preflight_store,
                           &deploy_store);

    const std::string cfg = "&url=https%3A%2F%2Frepo.lan%2Fpkg.msi&filename=pkg.msi&sha256=" +
                            std::string(64, 'a');
    auto created = sink.Post("/fragments/auto/deploy/run?run=" + run_id + cfg, "",
                             "application/x-www-form-urlencoded");
    REQUIRE(created);
    CHECK(sends == 0);
    REQUIRE(audits.size() == 2);
    CHECK(audits[0] == "deployment.create|success|run=" + run_id);
    CHECK(audits[1] == "deployment.advance|held|reason=second_person_required");

    // Reopening resumes the running deployment: its first tick is held and audited too.
    auto resumed = sink.Post("/fragments/auto/deploy/run?run=" + run_id + cfg, "",
                             "application/x-www-form-urlencoded");
    REQUIRE(resumed);
    CHECK(sends == 0);
    REQUIRE(audits.size() == 4);
    CHECK(audits[2] == "deployment.create|resumed|run=" + run_id);
    CHECK(audits[3] == "deployment.advance|held|reason=second_person_required");
}

TEST_CASE("deployment routes: four-eyes P2: the deploy result page says why a held run sends "
          "nothing, and sends nothing",
          "[pg][deployment][routes][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    const std::string dep_id = "dep-4eyes-page";
    REQUIRE(store.create_deployment(make_dep(dep_id, "run-p", "alice", now_ms()),
                                    {tgt("agent-1")}));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) { return true; };
    auto devices = [](const std::string&) {
        DeviceRow d;
        d.agent_id = "agent-1";
        return std::vector<DeviceRow>{d};
    };
    int sends = 0;
    auto dispatch = [&](const std::string&, const std::string&, const std::vector<std::string>&,
                        const std::string&, const std::unordered_map<std::string, std::string>&,
                        const std::string&,
                        const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        ++sends;
        return {.sent = 1, .command_id = "cmd-1"};
    };
    auto poll = [](const std::string&) {
        return std::unordered_map<std::string, deployment::AgentResponse>{};
    };
    std::vector<std::string> audits;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string& d) {
        audits.push_back(a + "|" + r + "|" + d);
        return true;
    };

    yuzu::MetricsRegistry metrics;
    DeploymentRoutes routes;
    using Reason = yuzu::server::detail::DispatchDenialReason;
    std::optional<Reason> answer = Reason::SecondPersonRequired;
    routes.set_four_eyes_refusal(
        [&](const std::string&, const std::string&) { return answer; }, &metrics);
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, devices, dispatch, poll, audit, nullptr, &store);

    auto result = sink.Get("/fragments/auto/deploy/result?dep=" + dep_id);
    REQUIRE(result);
    CHECK(result->status == 200);
    CHECK(result->body.find("four-eyes is enforcing") != std::string::npos);
    CHECK(sends == 0);
    CHECK(metrics
              .counter(std::string(yuzu::server::kFourEyesAutomationRefusedMetric),
                       {{"automation", "deployment"}, {"reason", "second_person_required"}})
              .value() == 1.0);
    // F3: the tick's audit row is written after the tick and says it was held, by reason.
    REQUIRE(audits.size() == 1);
    CHECK(audits[0] == "deployment.advance|held|reason=second_person_required");

    answer = Reason::FourEyesStateUnknown;
    REQUIRE(sink.Get("/fragments/auto/deploy/result?dep=" + dep_id + "&n=2"));
    REQUIRE(audits.size() == 2);
    CHECK(audits[1] == "deployment.advance|held|reason=four_eyes_state_unknown");
    CHECK(sends == 0);

    // Nothing holds it: the tick sends and the row reads success.
    answer.reset();
    REQUIRE(sink.Get("/fragments/auto/deploy/result?dep=" + dep_id + "&n=3"));
    REQUIRE(audits.size() == 3);
    CHECK(audits[2] == "deployment.advance|success|");
    CHECK(sends == 1);
}

TEST_CASE("deployment routes: four-eyes P2: a tick that throws still leaves an error row, and the "
          "exception reaches the caller",
          "[pg][deployment][routes][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    const std::string dep_id = "dep-4eyes-throw";
    REQUIRE(
        store.create_deployment(make_dep(dep_id, "run-t", "alice", now_ms()), {tgt("agent-1")}));

    auto okAuth = [](const httplib::Request&, httplib::Response&) {
        auth::Session s;
        s.username = "alice";
        return std::optional<auth::Session>(s);
    };
    auto okPerm = [](const httplib::Request&, httplib::Response&, const std::string&,
                     const std::string&) {
        return true;
    };
    auto devices = [](const std::string&) {
        DeviceRow d;
        d.agent_id = "agent-1";
        return std::vector<DeviceRow>{d};
    };
    auto dispatch =
        [](const std::string&, const std::string&, const std::vector<std::string>&,
           const std::string&, const std::unordered_map<std::string, std::string>&,
           const std::string&,
           const yuzu::server::DispatchCaller&) -> yuzu::server::ConfinedDispatchOutcome {
        throw std::runtime_error("dispatch fault");
    };
    auto poll = [](const std::string&) {
        return std::unordered_map<std::string, deployment::AgentResponse>{};
    };
    std::vector<std::string> audits;
    auto audit = [&](const httplib::Request&, const std::string& a, const std::string& r,
                     const std::string&, const std::string&, const std::string& d) {
        audits.push_back(a + "|" + r + "|" + d);
        return true;
    };

    DeploymentRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink, okAuth, okPerm, devices, dispatch, poll, audit, nullptr, &store);

    CHECK_THROWS_AS(sink.Get("/fragments/auto/deploy/result?dep=" + dep_id), std::runtime_error);
    REQUIRE(audits.size() == 1);
    CHECK(audits[0] == "deployment.advance|error|reason=advance_failed");
}

// F2: the read-only detail page shows the same hold the REST and MCP twins report.
TEST_CASE("deployment routes: four-eyes P2: the deployment detail page names the hold a running "
          "deployment meets, and nothing when no device is waiting or nothing holds it",
          "[pg][deployment][routes][four_eyes]") {
    YUZU_REQUIRE_PG_DB_TPL(depdb, deprun_routes_tpl);
    PgPool pool{{.conninfo = depdb.dsn(), .size = 4}};
    DeploymentRunStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.create_deployment(make_dep(hex_id(41), "run-d", "alice", now_ms()), {tgt("a1")}));

    using Reason = yuzu::server::detail::DispatchDenialReason;
    std::optional<Reason> answer = Reason::SecondPersonRequired;
    ReadRig rig;
    rig.routes.set_four_eyes_refusal([&](const std::string&, const std::string&) { return answer; },
                                     nullptr);
    rig.wire(nullptr, &store);

    const std::string url = "/fragments/auto/deployments/detail?dep=" + hex_id(41);
    auto held = rig.sink.Get(url);
    REQUIRE(held);
    CHECK(held->status == 200);
    CHECK(held->body.find("data-four-eyes-hold") != std::string::npos);
    CHECK(held->body.find("four-eyes is enforcing") != std::string::npos);

    answer = Reason::FourEyesStateUnknown;
    CHECK(rig.sink.Get(url)->body.find("could not read its four-eyes state") != std::string::npos);

    answer.reset();
    CHECK(rig.sink.Get(url)->body.find("data-four-eyes-hold") == std::string::npos);

    // A running run whose only device is already executing has nothing to stage or run: no
    // hold on the page or in the REST twin, matching what a tick would ask.
    answer = Reason::SecondPersonRequired;
    REQUIRE(store.claim_for_stage(hex_id(41), {"a1"}).size() == 1);
    CHECK(rig.sink.Get(url)->body.find("data-four-eyes-hold") == std::string::npos);
    auto j = nlohmann::json::parse(rig.sink.Get("/api/v1/deployments/" + hex_id(41))->body);
    CHECK(j["data"]["four_eyes_hold"].is_null());
    CHECK(rig.dispatches == 0); // a read never advances the engine
}
