/**
 * test_stream_executions_sse.cpp -- #7815: GET /sse/executions/{id} (SseSurface::kDashboardExec,
 * the executions drawer) and the stream authority recheck.
 *
 * The first two cases are the seam's fail-closed attach (an unwired seam is a 503 that takes
 * nothing). The rest drive the REAL provider through `TestRouteSink` against the shared real-gate
 * rig (test_execution_owner_scope_rig.hpp): one real AuthRoutes, RbacStore, TagStore, management
 * groups, ApiTokenStore and AuditStore on live Postgres, wired into the route exactly as
 * server.cpp wires them (`recheck_via_auth_routes`, `principal_audit_via_auth_routes`). Nothing
 * sleeps: the seam carries an injected steady clock, the tick is the production 10 s with zero
 * jitter, and the test moves the clock. A queued frame makes the provider's 3 s wait return at
 * once, so each `drive_chunked_provider_once` is one provider pass.
 *
 * Every close case asserts the exact bytes: one final frame (`stream-closed`, or `stream-renew` for
 * a lifetime or auth_unavailable close) and nothing else (the frames queued before the recheck are
 * dropped unwritten), the provider's return value and `done()`, the audit row naming the
 * ATTACH-TIME principal, the close counter, and, after the response is destroyed, the lease, the
 * bus subscription and the listener back at baseline.
 */

#include "request_credential_pin.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/execution_event_bus.hpp"
#include "../../../server/core/src/stream_authority_api.hpp"
#include "../../../server/core/src/stream_budget.hpp"
#include "../../../server/core/src/workflow_routes.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using namespace std::chrono_literals;
namespace sr = yuzu::server::stream_revalidate;
using yuzu::test::ExecutionOwnerRig;
using Hdrs = ExecutionOwnerRig::Headers;

namespace {

// ── the unwired-seam harness (no database) ───────────────────────────────────

struct SseRoute {
    test::TestRouteSink sink;
    ExecutionEventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    WorkflowRoutes routes;
    int fleet_read_calls = 0;
    int audit_calls = 0;

    explicit SseRoute(std::shared_ptr<const sr::StreamAuthorityApi> seam) {
        WorkflowRoutes::Deps d;
        d.auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            return s;
        };
        d.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&) { return true; };
        d.fleet_read_fn = [this](const httplib::Request&, httplib::Response&, const std::string&,
                                 const std::string&) -> authz::FleetReadGate {
            ++fleet_read_calls;
            auth::Session s; // the session `auth_fn` above resolves
            s.username = "tester";
            s.role = auth::Role::admin;
            return {true, std::nullopt, s};
        };
        d.audit_fn = [this](const httplib::Request&, const std::string&, const std::string&,
                            const std::string&, const std::string&, const std::string&) {
            ++audit_calls;
        };
        d.execution_event_bus = &bus;
        d.stream_budget = &budget;
        d.stream_authority_api = std::move(seam);
        routes.register_routes(sink, std::move(d));
    }
};

// ── the real-gate harness ────────────────────────────────────────────────────

struct Frame {
    std::string id, event, retry;
    nlohmann::json data;
};

std::vector<Frame> parse_frames(const std::string& wire) {
    std::vector<Frame> out;
    std::size_t at = 0;
    while (at < wire.size()) {
        auto end = wire.find("\n\n", at);
        if (end == std::string::npos)
            end = wire.size();
        const std::string block = wire.substr(at, end - at);
        at = end + 2;
        Frame f;
        std::size_t line = 0;
        while (line < block.size()) {
            auto nl = block.find('\n', line);
            if (nl == std::string::npos)
                nl = block.size();
            const std::string l = block.substr(line, nl - line);
            line = nl + 1;
            if (l.rfind("id: ", 0) == 0)
                f.id = l.substr(4);
            else if (l.rfind("event: ", 0) == 0)
                f.event = l.substr(7);
            else if (l.rfind("retry: ", 0) == 0)
                f.retry = l.substr(7);
            else if (l.rfind("data: ", 0) == 0)
                f.data = nlohmann::json::parse(l.substr(6), nullptr, false);
        }
        if (!f.event.empty())
            out.push_back(std::move(f));
    }
    return out;
}

std::vector<Frame> without_heartbeats(std::vector<Frame> v) {
    std::erase_if(v, [](const Frame& f) { return f.event == "heartbeat"; });
    return v;
}

std::vector<std::string> agents_of(const std::vector<Frame>& fs) {
    std::vector<std::string> out;
    for (const auto& f : fs)
        if (f.event == "agent-transition")
            out.push_back(f.data.value("agent_id", std::string{"?"}));
    return out;
}

constexpr const char* kExecAudit = "execution.live_close";

/// One route, wired like server.cpp: the rig's real AuthRoutes for authentication, permission and
/// fleet-read; the production recheck and audit adapters over it; a fake clock in the seam.
struct Live {
    ExecutionOwnerRig& r;
    ExecutionEventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    yuzu::MetricsRegistry metrics;
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    int recheck_calls = 0;
    /// When set, replaces the real recheck (a scripted verdict).
    std::function<sr::StreamRecheck()> script;
    std::shared_ptr<const sr::StreamAuthorityApi> api;
    test::TestRouteSink sink;
    WorkflowRoutes routes;

    explicit Live(ExecutionOwnerRig& rig) : r(rig) {
        sr::StreamAuthorityWatch::Config cfg; // production tick, grace and lifetime
        cfg.tick_jitter_max = 0ms;
        cfg.grace_jitter_max = 0ms;
        cfg.lifetime_jitter_max = 0ms;
        auto real = sr::recheck_via_auth_routes(*r.auth);
        api = sr::make_stream_authority_api(
            [this, real](const httplib::Request& req, const std::string& principal,
                         const std::vector<sr::ScopeTarget>& targets) {
                ++recheck_calls;
                return script ? script() : real(req, principal, targets);
            },
            sr::principal_audit_via_auth_routes(*r.auth), &metrics,
            [this] { return now; }, cfg);
        REQUIRE(api);
        WorkflowRoutes::Deps d;
        d.auth_fn = r.auth_fn();
        d.perm_fn = r.perm_fn();
        d.fleet_read_fn = r.fleet_read_fn();
        d.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                        const std::string&, const std::string&, const std::string&) {};
        d.execution_tracker = &r.tracker;
        d.execution_event_bus = &bus;
        d.stream_budget = &budget;
        d.stream_authority_api = api;
        d.audit_as_session_fn = r.auth->audit_as_session_fn(); // as server.cpp wires it
        routes.register_routes(sink, std::move(d));
    }

    void advance(std::chrono::milliseconds by) { now += by; }

    std::unique_ptr<httplib::Response> attach(const std::string& exec, const Hdrs& headers) {
        return sink.dispatch("GET", "/sse/executions/" + exec, {}, "application/json", headers);
    }
    void publish_agent(const std::string& exec, const std::string& agent) {
        bus.publish(exec, "agent-transition",
                    R"({"agent_id":")" + agent + R"(","status":"running"})", false);
    }
    double closes(const char* reason) {
        return metrics.counter(sr::kMetricStreamCloses,
                               {{"surface", "dashboard_exec"}, {"reason", reason}})
            .value();
    }
    double closes_total() {
        double n = 0;
        for (const char* reason : {"credential_revoked", "authority_changed", "auth_unavailable",
                                   "lifetime_expired", "client_disconnect"})
            n += closes(reason);
        return n;
    }
};

struct AuditRowView {
    std::string principal, role, target_type, target_id, result, detail;
};

std::vector<AuditRowView> close_rows(ExecutionOwnerRig& r) {
    AuditQuery q;
    q.action = kExecAudit;
    q.limit = 1000;
    auto rows = r.audit_store.query(q);
    REQUIRE(rows.has_value());
    std::vector<AuditRowView> out;
    for (const auto& row : *rows)
        out.push_back({row.principal, row.principal_role, row.target_type, row.target_id,
                       row.result, row.detail});
    return out;
}

bool has(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

/// Open the stream, deliver one frame (a pass that is not due for a recheck) and return the
/// attach response. Asserts the pre-trigger state every close case shares.
std::unique_ptr<httplib::Response> attach_and_deliver(Live& L, const std::string& exec,
                                                      const Hdrs& headers,
                                                      const std::string& agent) {
    auto res = L.attach(exec, headers);
    REQUIRE(res);
    REQUIRE(res->status == 200);
    REQUIRE(res->content_provider_);
    CHECK(res->get_header_value("Connection") == "close");
    L.publish_agent(exec, agent);
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
    const auto frames = parse_frames(run.body);
    CHECK(agents_of(frames) == std::vector<std::string>{agent});
    CHECK(frames.back().event == "heartbeat");
    CHECK(L.recheck_calls == 0); // the tick is not due yet
    return res;
}

/// What a close pass must look like: the clock moves past the tick, a frame is queued BEFORE the
/// recheck, and the provider ends the body with exactly one final frame (`stream-closed`, or
/// `stream-renew` for a lifetime or auth_unavailable close).
struct ClosePass {
    bool returned{false};
    bool done_called{false};
    std::string body;
    std::vector<Frame> frames;
};

ClosePass close_pass(Live& L, httplib::Response& res, const std::string& exec,
                     const std::string& queued_agent) {
    L.advance(11s);
    L.publish_agent(exec, queued_agent);
    const auto run = test::drive_chunked_provider_once(res);
    ClosePass out;
    out.returned = run.returned;
    out.done_called = run.done_called;
    out.body = run.body;
    out.frames = parse_frames(run.body);
    return out;
}

void expect_one_close_frame(const ClosePass& p, const httplib::Response& res, const char* reason) {
    CHECK(p.returned);
    CHECK(p.done_called);
    // Exactly one frame: no queued agent frame, no heartbeat.
    REQUIRE(p.frames.size() == 1);
    const auto& f = p.frames[0];
    // Lifetime and auth_unavailable closes are renewals; the other two end the stream for good.
    const std::string name =
        std::string{reason} == "lifetime_expired" || std::string{reason} == "auth_unavailable"
            ? "stream-renew"
            : "stream-closed";
    CHECK(f.event == name);
    CHECK(f.id.empty()); // the client's Last-Event-ID is not advanced
    CHECK(p.body.rfind("id:", 0) == std::string::npos);
    CHECK(has(p.body, "\nretry: "));
    CHECK(f.data.value("type", std::string{}) == name);
    CHECK(f.data.value("reason", std::string{}) == reason);
    CHECK(f.data.value("correlation_id", std::string{}) == res.get_header_value("X-Correlation-Id"));
    CHECK_FALSE(f.data.value("correlation_id", std::string{}).empty());
    CHECK_FALSE(f.data.contains("execution_id")); // that field belongs to /api/v1/events only
    const auto retry = f.data.value("retry_after_ms", -1);
    CHECK(retry >= 1000);
    CHECK(retry <= 5000);
    CHECK(std::to_string(retry) == f.retry);
}

/// The row a server-initiated close writes: the ATTACH-TIME principal, the raw execution id.
void expect_close_row(ExecutionOwnerRig& r, const std::string& principal, const std::string& exec,
                      const char* reason, const char* cause, const std::string& cid) {
    const auto rows = close_rows(r);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].principal == principal);
    CHECK(rows[0].role == "user");
    CHECK(rows[0].target_type == "Execution");
    CHECK(rows[0].target_id == exec);
    CHECK(rows[0].result == "success");
    CHECK(rows[0].detail == std::string("reason=") + reason + " cause=" + cause + " cid=" + cid +
                                " role_as_of=attach");
}

/// After the response is destroyed (httplib runs the releaser from ~Response): the lease, the bus
/// subscription and the listener are all gone.
void expect_released(Live& L, const std::string& exec, std::unique_ptr<httplib::Response>& res) {
    res.reset();
    CHECK(L.budget.active() == 0);
    CHECK(L.bus.subscribers_total() == 0);
    CHECK(L.bus.subscriber_count(exec) == 0);
}

} // namespace

// ── the seam's fail-closed attach ────────────────────────────────────────────

TEST_CASE("GET /sse/executions/{id} with an unwired stream authority seam is 503 and takes nothing",
          "[stream][executions_sse][7815]") {
    SseRoute r{nullptr};
    const auto res = r.sink.Get("/sse/executions/exec-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body == "live updates not available");
    // Refused before the gate, so no fleet-read decision, no audit row, no lease, no subscription.
    CHECK(r.fleet_read_calls == 0);
    CHECK(r.audit_calls == 0);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.subscribers_total() == 0);
    CHECK_FALSE(res->content_provider_); // not a stream
}

TEST_CASE("GET /sse/executions/{id} with the seam wired reaches the gate",
          "[stream][executions_sse][7815]") {
    SseRoute r{yuzu::test::inert_stream_authority_api()};
    const auto res = r.sink.Get("/sse/executions/exec-1");
    REQUIRE(res);
    // No tracker is wired in this fixture, so the route stops at its tracker 503 AFTER the gate:
    // what this pins is that a wired seam is not what refused the request.
    CHECK(r.fleet_read_calls == 1);
    CHECK(res->body == "tracker not available");
}

// ── the trigger matrix (plan 5.1 case 1, 2, 5) ──────────────────────────────

TEST_CASE("an API token revoked while the drawer is open ends the stream with credential_revoked",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto token = r.mint("mina");
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(token), "a1");
    CHECK(L.budget.active() == 1);
    CHECK(L.bus.subscriber_count(exec) == 1);

    r.revoke_token(token);
    const auto pass = close_pass(L, *res, exec, "a2"); // a2 is queued BEFORE the recheck
    expect_one_close_frame(pass, *res, "credential_revoked");
    CHECK(L.recheck_calls == 1);
    CHECK(L.closes("credential_revoked") == 1);
    CHECK(L.closes_total() == 1);
    // The row names the attach-time principal although the credential no longer resolves.
    expect_close_row(r, "mina", exec, "credential_revoked", "credential_revoked",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a signed-out cookie session ends the stream with credential_revoked",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto session = r.cookie_session("mina");
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::cookie(session), "a1");

    r.sign_out(session);
    const auto pass = close_pass(L, *res, exec, "a2");
    expect_one_close_frame(pass, *res, "credential_revoked");
    CHECK(L.closes("credential_revoked") == 1);
    expect_close_row(r, "mina", exec, "credential_revoked", "credential_revoked",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a removed grant ends the stream with authority_changed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto token = r.mint("mina");
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(token), "a1");

    // The credential stays valid; only the Execution:Read grant goes.
    REQUIRE(r.rbac.unassign_role("user", "mina", "ExecutionReader5557").has_value());
    const auto pass = close_pass(L, *res, exec, "a2");
    expect_one_close_frame(pass, *res, "authority_changed");
    CHECK(L.closes("authority_changed") == 1);
    CHECK(L.closes("credential_revoked") == 0);
    expect_close_row(r, "mina", exec, "authority_changed", "forbidden",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);

    // A reconnect is refused at the gate, so the client's EventSource ends CLOSED.
    auto again = L.attach(exec, ExecutionOwnerRig::bearer(token));
    REQUIRE(again);
    CHECK(again->status == 403);
}

TEST_CASE("a management-group scope that grows ends the stream with authority_changed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.bob_pending; // bob's own dispatch: admitted by the owner disjunct
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.bob), "a1");

    REQUIRE(r.mgmt.add_member(r.bob_group, "a2").has_value()); // bob's scope {a1} -> {a1,a2}
    const auto pass = close_pass(L, *res, exec, "a2");
    expect_one_close_frame(pass, *res, "authority_changed");
    expect_close_row(r, "bob", exec, "authority_changed", "scope_grew",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a management-group scope that shrinks ends the stream with authority_changed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.bob_pending;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.bob), "a1");

    REQUIRE(r.mgmt.remove_member(r.bob_group, "a1").has_value()); // bob's scope {a1} -> {}
    const auto pass = close_pass(L, *res, exec, "a1");
    expect_one_close_frame(pass, *res, "authority_changed");
    expect_close_row(r, "bob", exec, "authority_changed", "scope_shrunk",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a JIT elevation that lapses ends the stream with authority_changed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    // dan holds no Execution:Read; only the elevated (admin) session is admitted.
    const auto session = r.cookie_session("dan");
    REQUIRE(r.auth_mgr.elevate_session(session, 600s).has_value());
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::cookie(session), "a1");

    r.auth_mgr.lapse_elevation_for_test(session, 700s);
    const auto pass = close_pass(L, *res, exec, "a2");
    expect_one_close_frame(pass, *res, "authority_changed");
    // The row names the role the stream was admitted with, as of attach: the elevated admin.
    const auto rows = close_rows(r);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].principal == "dan");
    CHECK(rows[0].role == "admin");
    CHECK(has(rows[0].detail, "reason=authority_changed cause=forbidden"));
    expect_released(L, exec, res);
}

TEST_CASE("a service-scoped token: a tag removed from an agent ends the stream",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run; // a1 running, a2 success, b1 running; service A = {a1,a2}
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    REQUIRE(r.tags.delete_tag("a2", "service").has_value()); // A: {a1,a2} -> {a1}
    const auto pass = close_pass(L, *res, exec, "a1");
    expect_one_close_frame(pass, *res, "authority_changed");
    expect_close_row(r, "mina", exec, "authority_changed", "scope_shrunk",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a service-scoped token: a tag added to an agent ends the stream",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    REQUIRE(r.tags.set_tag("b1", "service", "A").has_value()); // A: {a1,a2} -> {a1,a2,b1}
    const auto pass = close_pass(L, *res, exec, "a1");
    expect_one_close_frame(pass, *res, "authority_changed");
    expect_close_row(r, "mina", exec, "authority_changed", "scope_grew",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("a service-scoped token: removing the account that created it ends the stream",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    // The token row is untouched and still resolves; the account that minted it is gone.
    REQUIRE(r.auth_mgr.remove_user("mina"));
    const auto pass = close_pass(L, *res, exec, "a2");
    expect_one_close_frame(pass, *res, "authority_changed");
    CHECK(L.closes("authority_changed") == 1);
    CHECK(L.closes("credential_revoked") == 0);
    expect_close_row(r, "mina", exec, "authority_changed", "forbidden",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);

    // A reconnect is refused at the gate.
    auto again = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.svc_a));
    REQUIRE(again);
    CHECK(again->status == 403);
}

TEST_CASE("turning RBAC enforcement off ends a service-scoped stream with authority_changed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    r.rbac.set_rbac_enabled(false); // a service-scoped token is refused with enforcement off
    const auto pass = close_pass(L, *res, exec, "a1");
    expect_one_close_frame(pass, *res, "authority_changed");
    expect_close_row(r, "mina", exec, "authority_changed", "forbidden",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("an unchanged authority never closes: frames and heartbeats keep flowing",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    for (int tick = 1; tick <= 3; ++tick) {
        L.advance(11s);
        // z1 is outside service A: the listener's attach-time projection drops it; a2 passes.
        L.publish_agent(exec, "z1");
        L.publish_agent(exec, "a2");
        const auto run = test::drive_chunked_provider_once(*res);
        CHECK(run.returned);
        CHECK_FALSE(run.done_called);
        const auto frames = parse_frames(run.body);
        CHECK(agents_of(frames) == std::vector<std::string>{"a2"});
        CHECK(L.recheck_calls == tick);
    }
    CHECK(L.closes_total() == 0);
    CHECK(close_rows(r).empty());
    expect_released(L, exec, res);
}

// ── fail closed on an unreadable store (plan 5.1 case 3 and 9) ──────────────

TEST_CASE("a service-scoped token: an unreadable tag store rides the grace, never widens, then closes",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815");
    // Inside the 30 s grace: the stream stays open, keeps its attach-time scope, and does not
    // widen: z1 and b1 stay out, a2 stays in.
    L.advance(11s);
    L.publish_agent(exec, "b1");
    L.publish_agent(exec, "a2");
    {
        const auto run = test::drive_chunked_provider_once(*res);
        CHECK(run.returned);
        CHECK_FALSE(run.done_called);
        CHECK(agents_of(parse_frames(run.body)) == std::vector<std::string>{"a2"});
        CHECK(L.recheck_calls == 1);
        CHECK(L.closes_total() == 0);
    }
    // Past the grace, still unreadable: closes auth_unavailable.
    L.advance(25s); // 36 s after the last authoritative confirmation (attach)
    L.publish_agent(exec, "a2");
    const auto run = test::drive_chunked_provider_once(*res);
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815 RENAME TO tags");
    ClosePass pass{run.returned, run.done_called, run.body, parse_frames(run.body)};
    expect_one_close_frame(pass, *res, "auth_unavailable");
    CHECK(L.closes("auth_unavailable") == 1);
    expect_close_row(r, "mina", exec, "auth_unavailable", "degraded_grace_expired",
                     res->get_header_value("X-Correlation-Id"));
    expect_released(L, exec, res);
}

TEST_CASE("an unreadable store that recovers inside the grace keeps the stream open",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.svc_a), "a1");

    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815");
    L.advance(11s);
    L.publish_agent(exec, "a2");
    CHECK(test::drive_chunked_provider_once(*res).returned);
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815 RENAME TO tags");

    // Healed at the next check: confirmed, the spell is over. A later outage gets a FRESH grace
    // measured from this confirmation, so 25 s into it the stream is still open.
    L.advance(11s);
    L.publish_agent(exec, "a2");
    CHECK(test::drive_chunked_provider_once(*res).returned);
    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815");
    L.advance(25s);
    L.publish_agent(exec, "a2");
    const auto run = test::drive_chunked_provider_once(*res);
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815 RENAME TO tags");
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
    CHECK(agents_of(parse_frames(run.body)) == std::vector<std::string>{"a2"});
    CHECK(L.closes_total() == 0);
    expect_released(L, exec, res);
}

TEST_CASE("a recheck that throws is an unreadable store: it rides the grace and then closes",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.mina), "a1");

    L.script = []() -> sr::StreamRecheck { throw std::runtime_error("auth store exploded"); };
    L.advance(11s);
    L.publish_agent(exec, "a2");
    {
        const auto run = test::drive_chunked_provider_once(*res);
        CHECK(run.returned);
        CHECK_FALSE(run.done_called);
        CHECK(agents_of(parse_frames(run.body)) == std::vector<std::string>{"a2"});
    }
    L.advance(25s);
    L.publish_agent(exec, "a2");
    const auto run = test::drive_chunked_provider_once(*res);
    ClosePass pass{run.returned, run.done_called, run.body, parse_frames(run.body)};
    expect_one_close_frame(pass, *res, "auth_unavailable");
    expect_released(L, exec, res);
}

// ── lifetime (plan 5.1 case 7) ───────────────────────────────────────────────

TEST_CASE("the lifetime cap closes with lifetime_expired, writes no audit row, and a reconnect resumes",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    L.publish_agent(exec, "a1"); // ring id 1
    L.publish_agent(exec, "a2"); // ring id 2
    auto res = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(agents_of(parse_frames(test::drive_chunked_provider_once(*res).body)) ==
          std::vector<std::string>{"a1", "a2"});

    L.advance(31min);
    L.publish_agent(exec, "b1"); // ring id 3, queued before the close
    const auto run = test::drive_chunked_provider_once(*res);
    // Nothing is wrong with the caller, so the queued frame is written before the renewal: a
    // reconnect after the execution finished would get 410 and never see it.
    auto frames_at_close = parse_frames(run.body);
    REQUIRE(frames_at_close.size() == 2);
    CHECK(frames_at_close[0].id == "3");
    CHECK(agents_of(frames_at_close) == std::vector<std::string>{"b1"});
    ClosePass pass{run.returned,
                   run.done_called,
                   run.body.substr(run.body.find("event: stream-")),
                   {frames_at_close[1]}};
    expect_one_close_frame(pass, *res, "lifetime_expired");
    CHECK(L.closes("lifetime_expired") == 1);
    CHECK(close_rows(r).empty()); // counted, never audited
    expect_released(L, exec, res);

    // The frames stay in the ring: an authorised reconnect from id 2 gets the third again.
    auto again = L.sink.dispatch("GET", "/sse/executions/" + exec, {}, "application/json",
                                 [&] {
                                     auto h = ExecutionOwnerRig::bearer(r.creds.mina);
                                     h["Last-Event-ID"] = "2";
                                     return h;
                                 }());
    REQUIRE(again);
    REQUIRE(again->status == 200);
    const auto frames = parse_frames(test::drive_chunked_provider_once(*again).body);
    REQUIRE(without_heartbeats(frames).size() == 1);
    CHECK(frames[0].id == "3");
    CHECK(agents_of(frames) == std::vector<std::string>{"b1"});
}

TEST_CASE("a dashboard reader that stalls loses the oldest frames and is told how many",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
    REQUIRE(res);
    const int cap = static_cast<int>(detail::kPerConnectionQueueCapDefault);
    for (int i = 0; i < cap + 5; ++i)
        L.publish_agent(exec, "a1");

    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(has(run.body, "event: events-dropped\ndata: {\"execution_id\":\"" + exec +
                            "\",\"type\":\"events-dropped\",\"dropped_count\":5,"));
    CHECK(agents_of(parse_frames(run.body)).size() == static_cast<std::size_t>(cap));
    CHECK(L.metrics.counter(sr::kMetricStreamFramesDropped, {{"surface", "dashboard_exec"}})
              .value() == 5);
}

TEST_CASE("a dashboard recheck that falls due between two frames stops the batch and can end "
          "the stream",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.mina), "a1");
    L.script = [] {
        return sr::StreamRecheck{auth::CredentialCheck::kRevoked, {sr::ScopeRead{}}};
    };
    for (const char* agent : {"a2", "a1", "a2"})
        L.publish_agent(exec, agent);

    // The first write takes longer than the tick.
    const auto cut = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1)
            L.advance(11s);
    });
    CHECK(cut.returned);
    CHECK_FALSE(cut.done_called);
    CHECK(parse_frames(cut.body).size() == 1); // no second frame and no heartbeat
    CHECK(agents_of(parse_frames(cut.body)) == std::vector<std::string>{"a2"});
    CHECK(L.recheck_calls == 0);

    const auto next = test::drive_chunked_provider_once(*res);
    const ClosePass pass{next.returned, next.done_called, next.body, parse_frames(next.body)};
    expect_one_close_frame(pass, *res, "credential_revoked");
    CHECK(L.recheck_calls == 1);
    expect_released(L, exec, res);
}

TEST_CASE("a dashboard lifetime close that a recheck cuts short writes no marker, and the rest "
          "is replayed",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
    REQUIRE(res);
    L.advance(31min);
    for (const char* agent : {"a1", "a2", "b1"}) // ring ids 1 to 3
        L.publish_agent(exec, agent);

    const auto run = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1)
            L.advance(11s);
    });
    CHECK(run.done_called);
    CHECK_FALSE(has(run.body, "events-dropped"));
    const auto frames = parse_frames(run.body);
    REQUIRE(frames.size() == 2);
    CHECK(frames[0].id == "1");
    CHECK(frames[1].event == "stream-renew");
    CHECK(frames[1].data.value("reason", std::string{}) == "lifetime_expired");
    expect_released(L, exec, res);

    auto headers = ExecutionOwnerRig::bearer(r.creds.mina);
    headers["Last-Event-ID"] = "1";
    auto again = L.attach(exec, headers);
    REQUIRE(again);
    const auto replay = parse_frames(test::drive_chunked_provider_once(*again).body);
    CHECK(agents_of(replay) == std::vector<std::string>{"a2", "b1"});
}

TEST_CASE("a stopping server ends the dashboard stream with no frame, recheck or audit row",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
    REQUIRE(res);
    L.publish_agent(exec, "a1");
    L.advance(11s);
    L.budget.begin_closing();
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK_FALSE(run.returned);
    CHECK(run.body.empty());
    CHECK_FALSE(run.done_called);
    CHECK(L.recheck_calls == 0);
    CHECK(close_rows(r).empty());
    expect_released(L, exec, res);
}

// ── cadence and lock discipline (plan 5.1 case 12, 10) ──────────────────────

TEST_CASE("the recheck runs once per tick, not once per wake",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.mina), "a1");

    // 100 publishes spread over 5 provider passes inside one tick: no recheck at all.
    std::size_t written = 0;
    for (int pass = 0; pass < 5; ++pass) {
        for (int i = 0; i < 20; ++i)
            L.publish_agent(exec, "a1");
        written += agents_of(parse_frames(test::drive_chunked_provider_once(*res).body)).size();
    }
    CHECK(written == 100);
    CHECK(L.recheck_calls == 0);

    L.advance(11s); // the tick comes due: exactly one recheck, however many passes follow
    L.publish_agent(exec, "a1");
    CHECK(test::drive_chunked_provider_once(*res).returned);
    CHECK(L.recheck_calls == 1);
    for (int pass = 0; pass < 3; ++pass) {
        L.publish_agent(exec, "a1");
        CHECK(test::drive_chunked_provider_once(*res).returned);
    }
    CHECK(L.recheck_calls == 1);
    expect_released(L, exec, res);
}

TEST_CASE("a recheck parked on a latch does not block a publisher on the same execution",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.mina), "a1");

    std::promise<void> entered;
    std::promise<void> release;
    auto release_signal = release.get_future().share();
    // The bounded waits are watchdogs, not sleeps: they return the instant the event happens.
    L.script = [&]() -> sr::StreamRecheck {
        entered.set_value();
        release_signal.wait_for(30s); // parked here, on the provider's own worker
        return sr::StreamRecheck{auth::CredentialCheck::kValid,
                                 {sr::ScopeRead{sr::ScopeAnswer::kAdmitted, std::nullopt}}};
    };
    L.advance(11s);
    L.publish_agent(exec, "a2");
    auto running =
        std::async(std::launch::async, [&res] { return test::drive_chunked_provider_once(*res); });
    const bool parked = entered.get_future().wait_for(30s) == std::future_status::ready;
    bool published = false;
    if (parked) {
        // The recheck is parked: neither the sink mutex nor the bus mutex is held, so a
        // publisher on this very execution completes.
        auto publisher =
            std::async(std::launch::async, [&L, &exec] { L.publish_agent(exec, "a1"); });
        published = publisher.wait_for(10s) == std::future_status::ready;
        release.set_value();
        publisher.get();
    } else {
        release.set_value();
    }
    const auto run = running.get();
    REQUIRE(parked);
    CHECK(published);
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
    expect_released(L, exec, res);
}

// ── races (plan 5.1 case 11) ─────────────────────────────────────────────────

TEST_CASE("publish racing a close: the close pass writes only the close frame, a second call is inert",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    L.script = [] {
        return sr::StreamRecheck{auth::CredentialCheck::kRevoked, {}};
    };
    constexpr int kIterations = 60;
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        auto res = L.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        // Pass 1 is not due for a recheck.
        L.publish_agent(exec, "a1");
        CHECK(test::drive_chunked_provider_once(*res).returned);

        std::atomic<bool> stop{false};
        std::atomic<int> go{0};
        std::thread publisher([&] {
            go = 1;
            while (!stop.load())
                L.publish_agent(exec, "a2");
        });
        while (go.load() == 0)
            std::this_thread::yield();
        L.advance(11s);
        const auto close = test::drive_chunked_provider_once(*res);
        stop = true;
        publisher.join();

        // Whatever the publisher queued before, during or after the swap, the pass wrote the
        // close frame and only the close frame.
        const auto frames = parse_frames(close.body);
        REQUIRE(frames.size() == 1);
        CHECK(frames[0].event == "stream-closed");
        CHECK(close.returned);
        CHECK(close.done_called);

        // Frames published after the decision are never written, and a second invocation is
        // inert: no frame, no second audit row, no second count.
        L.publish_agent(exec, "a2");
        const auto again = test::drive_chunked_provider_once(*res);
        CHECK_FALSE(again.returned);
        CHECK_FALSE(again.done_called);
        CHECK(again.body.empty());

        // The releaser after a close leaves no listener and no lease.
        res.reset();
        CHECK(L.budget.active() == 0);
        CHECK(L.bus.subscriber_count(exec) == 0);
        CHECK(L.bus.subscribers_total() == 0);
    }
    CHECK(L.closes("credential_revoked") == kIterations);
    CHECK(L.closes_total() == kIterations);
    CHECK(close_rows(r).size() == static_cast<std::size_t>(kIterations));
}

TEST_CASE("a client that leaves is counted as client_disconnect and never audited",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Live L{r};
    const auto exec = r.ids.run;
    auto res = attach_and_deliver(L, exec, ExecutionOwnerRig::bearer(r.creds.mina), "a1");

    // A sink whose socket is gone: the write fails.
    L.publish_agent(exec, "a2");
    httplib::DataSink sink;
    sink.write = [](const char*, size_t) { return false; };
    sink.is_writable = [] { return true; };
    sink.done = [] {};
    CHECK_FALSE(res->content_provider_(0, 0, sink));
    CHECK(L.closes("client_disconnect") == 1);
    CHECK(L.closes_total() == 1);
    CHECK(close_rows(r).empty());
    expect_released(L, exec, res);
}

// -- one credential for the whole attach ----------------------------------------------------

TEST_CASE("the dashboard stream refuses an attach whose credential dies while another on the "
          "request answers",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig rig{db.dsn()};
    Live L{rig};
    const auto second =
        GENERATE(std::string{"same user"}, std::string{"other user"}, std::string{"second token"});
    // Pinned: the request's own state, where the second lookup yields no session. With the pin
    // lifted, the attach's own comparison of the two sessions is what refuses.
    const bool pinned = GENERATE(true, false);
    CAPTURE(second, pinned);
    const auto exec = rig.ids.minter_pending;
    auto both = rig.two_credentials(second);
    {
        const auto whole = L.attach(exec, both.headers); // both alive: admitted
        REQUIRE(whole);
        CHECK(whole->status == 200);
    }
    const auto rows_before = rig.audit("execution.live_subscribe").size();

    rig.on_admit = [&](authz::FleetReadGate&) {
        both.end_first();
        if (!pinned)
            request_pin::end_request();
    };
    const auto res = L.attach(exec, both.headers);
    REQUIRE(res);
    CHECK(res->status == (pinned ? 401 : 503));
    CHECK_FALSE(res->content_provider_);
    CHECK(rig.audit("execution.live_subscribe").size() == rows_before);
    CHECK(L.budget.active() == 0);
    CHECK(L.bus.subscriber_count(exec) == 0);
}

TEST_CASE("the dashboard stream refuses an admit that reports no session",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig rig{db.dsn()};
    Live L{rig};
    rig.on_admit = [](authz::FleetReadGate& gate) {
        gate.session.reset();
    };
    const auto res = L.attach(rig.ids.minter_pending, ExecutionOwnerRig::bearer(rig.creds.mina));
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->content_provider_);
    CHECK(L.budget.active() == 0);
}

TEST_CASE("the dashboard stream rechecks only the credential it was admitted on",
          "[pg][stream][executions_sse][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig rig{db.dsn()};
    Live L{rig};
    const auto second = GENERATE(std::string{"same user"}, std::string{"second token"});
    CAPTURE(second);
    const auto exec = rig.ids.minter_pending;
    auto both = rig.two_credentials(second);
    // Every subscribe row is written by the session-bound writer; this route's plain `audit_fn`
    // stores nothing in this rig.
    const auto res = attach_and_deliver(L, exec, both.headers, "a1");
    CHECK(rig.audit("execution.live_subscribe").size() == 1);

    both.end_first();
    L.advance(11s);
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.find("\"reason\":\"credential_revoked\"") != std::string::npos);
    CHECK(run.done_called);
}
