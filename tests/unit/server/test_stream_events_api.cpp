/**
 * test_stream_events_api.cpp -- #7815: GET /api/v1/events (SseSurface::kApiEvents) and the stream
 * authority recheck.
 *
 * Two kinds of case. The seam cases: an unwired seam fails CLOSED at attach, before the gate, the
 * lease and the bus subscription. The recheck cases drive the route's real chunked provider one
 * pass at a time (`drive_chunked_provider_once`) against the shared real-gate rig
 * (`ExecutionOwnerRig`: one real AuthRoutes, RBAC, management groups, tags and audit store on
 * Postgres), through the production seam adapters (`recheck_via_auth_routes`,
 * `principal_audit_via_auth_routes`) and a FAKE CLOCK injected through the seam, so no case
 * sleeps: the recheck is due when the clock is advanced past the tick, and a pass that has
 * nothing queued never waits because the watch's wait hint is zero once a check is due.
 *
 * What is asserted is exact: the bytes a pass wrote, the provider's return value, whether it
 * called done(), the audit row, the counters, and that the lease, the bus listener and the active
 * gauge are back at baseline after the response is destroyed.
 *
 * Triggers not built here: an authoritative token EXPIRY, which was not attempted (the rig mints
 * tokens an hour out and this file added no clock seam to the token store). The credential path
 * it would take is the one the token-revoke case drives. The triggers that ARE driven through the
 * real gate are: token revoked, session signed out, RBAC grant removed, service tag removed
 * (scope shrinks), service tag added (scope grows), JIT elevation lapsed, RBAC enforcement
 * switched on, and the tag store becoming unreadable.
 */

#include "request_credential_pin.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/execution_event_bus.hpp"
#include "../../../server/core/src/rest_api_v1.hpp"
#include "../../../server/core/src/stream_authority_api.hpp"
#include "../../../server/core/src/stream_budget.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using namespace std::chrono_literals;
using yuzu::test::ExecutionOwnerRig;
namespace sr = yuzu::server::stream_revalidate;
namespace det = yuzu::server::detail;
using Hdrs = ExecutionOwnerRig::Headers;

namespace {

// RestApiV1 wired with the minimum GET /api/v1/events needs, and a fleet-read closure that
// counts its calls: an unwired seam must refuse BEFORE the gate, the lease and the subscription.
struct EventsRoute {
    test::TestRouteSink sink;
    ExecutionEventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    RestApiV1 api;
    int fleet_read_calls = 0;
    int audit_calls = 0;

    explicit EventsRoute(std::shared_ptr<const stream_revalidate::StreamAuthorityApi> seam) {
        RestApiV1::AuthFn auth_fn = [](const httplib::Request&,
                                       httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) { return true; };
        auto audit_fn = [this](const httplib::Request&, const std::string&, const std::string&,
                               const std::string&, const std::string&, const std::string&) {
            ++audit_calls;
            return true;
        };
        RestApiV1::FleetReadFn fleet_read_fn =
            [this](const httplib::Request&, httplib::Response&, const std::string&,
                   const std::string&) -> authz::FleetReadGate {
            ++fleet_read_calls;
            auth::Session s; // the session `auth_fn` above resolves
            s.username = "tester";
            s.role = auth::Role::admin;
            return {true, std::nullopt, s};
        };
        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr, /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr, /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr, /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr, /*guaranteed_state_store=*/nullptr,
                            /*metrics_registry=*/nullptr, /*session_revoke_fn=*/{}, &bus,
                            /*result_set_store=*/nullptr, /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/{}, /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{},
                            /*network_api=*/{}, /*lockout_clear_fn=*/{}, /*baseline_store=*/nullptr,
                            /*scoped_perm_fn=*/{}, /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{}, /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr, /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr, &budget, /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{}, fleet_read_fn, /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/{}, /*device_api=*/{},
                            /*dex_api=*/{}, /*dex_perf_api=*/{}, /*guardian_api=*/{},
                            /*tier_policy_fn=*/{}, /*authorize_dispatch_fn=*/{}, std::move(seam));
    }
};

// ── the recheck rig ──────────────────────────────────────────────────────────

// A clock the test advances. The seam hands it to every watch, so "ten seconds later" is one
// call and never a sleep.
struct FakeClock {
    std::chrono::steady_clock::time_point base = std::chrono::steady_clock::now();
    std::atomic<std::int64_t> offset_ms{0};
    sr::StreamAuthorityWatch::Clock fn() {
        return [this] {
            return base + std::chrono::milliseconds(offset_ms.load());
        };
    }
    void advance(std::chrono::milliseconds d) { offset_ms.fetch_add(d.count()); }
};

using RecheckFn = sr::StreamAuthorityApi::RecheckFn;

sr::StreamRecheck admitted_unfiltered() {
    sr::ScopeRead read;
    read.answer = sr::ScopeAnswer::kAdmitted;
    return sr::StreamRecheck{auth::CredentialCheck::kValid, {read}};
}

sr::StreamRecheck revoked() {
    return sr::StreamRecheck{auth::CredentialCheck::kRevoked, {sr::ScopeRead{}}};
}

struct Frame {
    std::string event;
    std::string id;
    nlohmann::json data;
};

// The non-heartbeat frames of a wire body, in order.
std::vector<Frame> frames_of(const std::string& wire) {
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
            if (l.rfind("event: ", 0) == 0)
                f.event = l.substr(7);
            else if (l.rfind("id: ", 0) == 0)
                f.id = l.substr(4);
            else if (l.rfind("data: ", 0) == 0)
                f.data = nlohmann::json::parse(l.substr(6), nullptr, false);
        }
        if (!f.event.empty() && f.event != "heartbeat")
            out.push_back(std::move(f));
    }
    return out;
}

std::vector<std::string> agents_of(const std::string& wire) {
    std::vector<std::string> out;
    for (const auto& f : frames_of(wire))
        if (f.event == "agent-transition")
            out.push_back(f.data["payload"].value("agent_id", std::string{"?"}));
    return out;
}

constexpr int kRetryMs = 2500;

struct Opts {
    std::chrono::milliseconds tick = 10s;
    std::chrono::milliseconds grace = 30s;
    std::chrono::milliseconds lifetime = 30min;
};

// GET /api/v1/events wired the way server.cpp wires it: the rig's ONE real AuthRoutes feeds
// authentication, permission and fleet-read, a real tracker publishes onto a real bus, and the
// stream authority seam is the production adapters plus a fake clock and a pinned retry delay.
struct EventsRig {
    ExecutionEventBus bus; // outlives the tracker (declared first), as in server.cpp
    ExecutionOwnerRig r;
    yuzu::MetricsRegistry metrics;
    det::StreamBudget budget{det::StreamBudget::Config{}};
    FakeClock clock;
    test::TestRouteSink sink;
    RestApiV1 api;

    // A test overrides the recheck (a stub store answer, a parked recheck); unset, the production
    // adapter asks the real gate. Set before attach: a stream's watch reads it through the seam.
    RecheckFn recheck_override;
    std::atomic<int> rechecks{0};
    std::atomic<bool> audit_fails{false};

    explicit EventsRig(const std::string& dsn, Opts opts = {}) : r(dsn) {
        r.tracker.set_event_bus(&bus);
        auto real = sr::recheck_via_auth_routes(*r.auth);
        auto real_audit = sr::principal_audit_via_auth_routes(*r.auth);
        auto seam = std::make_shared<sr::StreamAuthorityApi>();
        seam->recheck = [this, real](const httplib::Request& req, const std::string& principal,
                                     const std::vector<sr::ScopeTarget>& targets) {
            ++rechecks;
            if (recheck_override)
                return recheck_override(req, principal, targets);
            return real(req, principal, targets);
        };
        seam->audit_for_principal =
            [this, real_audit](const httplib::Request& req, const std::string& action,
                               const std::string& result, const sr::StreamClosePrincipal& p,
                               const std::string& target_type, const std::string& target_id,
                               const std::string& detail) {
                if (audit_fails.load())
                    return false;
                return real_audit(req, action, result, p, target_type, target_id, detail);
            };
        seam->clock = clock.fn();
        seam->watch.tick = opts.tick;
        seam->watch.tick_jitter_max = 0ms;
        seam->watch.grace = opts.grace;
        seam->watch.grace_jitter_max = 0ms;
        seam->watch.lifetime = opts.lifetime;
        seam->watch.lifetime_jitter_max = 0ms;
        seam->retry_after_min = std::chrono::milliseconds{kRetryMs};
        seam->retry_after_jitter_max = 0ms;
        seam->metrics = &metrics;

        auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) -> bool {
            return true;
        };
        api.set_audit_as_session_fn(r.auth->audit_as_session_fn()); // as server.cpp wires it
        api.register_routes(sink, r.auth_fn(), r.perm_fn(), audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr, &r.tracker,
                            /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr, /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr, /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr, /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr, /*guaranteed_state_store=*/nullptr, &metrics,
                            /*session_revoke_fn=*/{}, &bus,
                            /*result_set_store=*/nullptr, /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/{}, /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{},
                            /*network_api=*/{}, /*lockout_clear_fn=*/{}, /*baseline_store=*/nullptr,
                            /*scoped_perm_fn=*/{}, /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{}, /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr, /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr, &budget, /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{}, r.fleet_read_fn(), /*agents_fn=*/{},
                            /*response_visible_set_fn=*/{}, /*verify_api=*/{}, /*device_api=*/{},
                            /*dex_api=*/{}, /*dex_perf_api=*/{}, /*guardian_api=*/{},
                            /*tier_policy_fn=*/{}, /*authorize_dispatch_fn=*/{},
                            std::shared_ptr<const sr::StreamAuthorityApi>(std::move(seam)));
    }

    // Attach as `headers` (200 required). `extra` adds request headers such as Last-Event-ID.
    std::unique_ptr<httplib::Response> attach(const std::string& exec, const Hdrs& headers,
                                              Hdrs extra = {}) {
        for (const auto& [k, v] : headers)
            extra[k] = v;
        auto res = sink.dispatch("GET", "/api/v1/events?execution_id=" + exec, {},
                                 "application/json", extra);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return res;
    }

    void transition(const std::string& exec, const std::string& agent) {
        bus.publish(exec, "agent-transition",
                    R"({"agent_id":")" + agent + R"(","status":"running"})", false);
    }

    // The exact bytes of the one close frame this route writes (retry delay pinned above).
    static std::string close_frame(const httplib::Response& res, const std::string& exec,
                                   const std::string& reason) {
        // Lifetime and auth_unavailable closes are renewals; the other two end the stream for good.
        const std::string name = reason == "lifetime_expired" || reason == "auth_unavailable"
                                     ? "stream-renew"
                                     : "stream-closed";
        return "event: " + name + "\nretry: " + std::to_string(kRetryMs) +
               "\ndata: {\"correlation_id\":\"" + res.get_header_value("X-Correlation-Id") +
               "\",\"execution_id\":\"" + exec + "\",\"reason\":\"" + reason +
               "\",\"retry_after_ms\":" + std::to_string(kRetryMs) +
               ",\"type\":\"" + name + "\"}\n\n";
    }

    double closes(const std::string& reason) {
        return metrics
            .counter(sr::kMetricStreamCloses, {{"surface", "api_events"}, {"reason", reason}})
            .value();
    }
    double audit_failed() {
        return metrics.counter(sr::kMetricStreamCloseAuditFailed, {{"surface", "api_events"}})
            .value();
    }
    double active_gauge() {
        return metrics.gauge("yuzu_server_sse_api_active", {{"route", "events"}}).value();
    }

    // Lease, bus listener and active gauge all back at baseline: the response was destroyed.
    void expect_released(const std::string& exec) {
        CHECK(bus.subscriber_count(exec) == 0);
        CHECK(budget.active() == 0);
        CHECK(active_gauge() == 0.0);
    }

    // The persisted close rows for this surface.
    std::vector<AuditEvent> close_rows() {
        AuditQuery q;
        q.action = sr::kAuditApiEventsClose;
        q.limit = 1000;
        auto rows = r.audit_store.query(q);
        REQUIRE(rows.has_value());
        return *rows;
    }
};

// The provider's pass, as httplib calls it.
test::ChunkedProviderRun drive(httplib::Response& res) {
    return test::drive_chunked_provider_once(res);
}

} // namespace

// ── the seam ─────────────────────────────────────────────────────────────────

TEST_CASE("GET /api/v1/events with an unwired stream authority seam is 503 and takes nothing",
          "[stream][events_api][7815]") {
    EventsRoute r{nullptr};
    const auto res = r.sink.Get("/api/v1/events?execution_id=exec-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(body.is_object());
    CHECK(body["error"]["code"] == 503);
    CHECK(body["error"]["message"] == "service unavailable");
    // Refused before the gate, so no fleet-read decision, no audit row, no lease, no subscription.
    CHECK(r.fleet_read_calls == 0);
    CHECK(r.audit_calls == 0);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.subscribers_total() == 0);
    CHECK_FALSE(res->content_provider_); // not a stream
}

TEST_CASE("GET /api/v1/events with the seam wired reaches the gate", "[stream][events_api][7815]") {
    EventsRoute r{yuzu::test::inert_stream_authority_api()};
    const auto res = r.sink.Get("/api/v1/events?execution_id=exec-1");
    REQUIRE(res);
    // No tracker is wired in this fixture, so the route stops at its tracker 503 AFTER the gate:
    // what this pins is that a wired seam is not what refused the request.
    CHECK(r.fleet_read_calls == 1);
}

// ── attach ───────────────────────────────────────────────────────────────────

TEST_CASE("events stream: attach sets Connection close and runs no recheck",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    // The clean end of a server-initiated close needs the socket to close with the body.
    CHECK(res->get_header_value("Connection") == "close");
    CHECK(R.rechecks == 0);
    CHECK(R.budget.active() == 1);
    CHECK(R.bus.subscriber_count(exec) == 1);
    CHECK(R.active_gauge() == 1.0);
    res.reset();
    R.expect_released(exec);
}

// ── a pass whose tick is not due ─────────────────────────────────────────────

TEST_CASE("events stream: a pass whose tick is not due delivers exactly the in-scope frames",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    // Service A sees a1 and a2 of {a1, a2, b1}; z1 is outside every service.
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.svc_a));
    R.transition(exec, "a1");
    R.transition(exec, "z1");
    R.transition(exec, "b1");
    R.transition(exec, "a2");
    const auto out = drive(*res);
    // The listener's by-value scope classifies between rechecks: only a1 and a2 are written.
    CHECK(agents_of(out.body) == std::vector<std::string>{"a1", "a2"});
    CHECK(out.returned);
    CHECK_FALSE(out.done_called); // an ordinary pass leaves the body open
    CHECK(R.rechecks == 0);
    CHECK(R.closes("credential_revoked") == 0.0);
    CHECK(R.close_rows().empty());
}

// ── 100 wakes, one recheck per tick ──────────────────────────────────────────

TEST_CASE("events stream: the recheck runs once per tick, not once per wake",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return admitted_unfiltered();
    };
    const auto exec = R.r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));

    // A hundred publishes, each one waking the provider, inside one tick.
    for (int i = 0; i < 100; ++i) {
        R.transition(exec, "a1");
        const auto out = drive(*res);
        REQUIRE(out.returned);
        REQUIRE_FALSE(out.done_called);
    }
    CHECK(R.rechecks == 0);

    // The tick elapses: one recheck on the next pass, then a hundred wakes inside the next tick.
    R.clock.advance(10s);
    for (int i = 0; i < 100; ++i) {
        R.transition(exec, "a1");
        const auto out = drive(*res);
        REQUIRE(out.returned);
        REQUIRE_FALSE(out.done_called);
    }
    CHECK(R.rechecks == 1);
    // The healthy recheck wrote nothing of its own: no close row, no close count.
    CHECK(R.close_rows().empty());
    for (const char* reason :
         {"credential_revoked", "authority_changed", "auth_unavailable", "lifetime_expired"})
        CHECK(R.closes(reason) == 0.0);
}

// ── the trigger matrix, through the real gate ────────────────────────────────

namespace {

enum class Trigger {
    kTokenRevoked,
    kSessionSignedOut,
    kGrantRemoved,
    kRetagShrinksScope,
    kRetagGrowsScope,
    kElevationLapsed,
    kRbacEnforcementEnabled,
    kCreatorRemoved,
};

struct Expect {
    const char* name;
    const char* reason;
    const char* cause;
    const char* principal;
    const char* role_as_of_attach;
    const char* principal_class;
};

Expect expect_for(Trigger t) {
    switch (t) {
    case Trigger::kTokenRevoked:
        return {"token revoked", "credential_revoked", "credential_revoked", "mina", "user",
                "agent"};
    case Trigger::kSessionSignedOut:
        return {"session signed out",
                "credential_revoked",
                "credential_revoked",
                "mina",
                "user",
                "human"};
    case Trigger::kGrantRemoved:
        return {"grant removed", "authority_changed", "forbidden", "mina", "user", "agent"};
    case Trigger::kRetagShrinksScope:
        return {"service-scoped token retagged, scope shrinks",
                "authority_changed",
                "scope_shrunk",
                "mina",
                "user",
                "agent"};
    case Trigger::kRetagGrowsScope:
        return {"service-scoped token retagged, scope grows",
                "authority_changed",
                "scope_grew",
                "mina",
                "user",
                "agent"};
    case Trigger::kElevationLapsed:
        // The role is the effective role AS OF ATTACH: dan was elevated to admin then.
        return {"elevation lapsed", "authority_changed", "forbidden", "dan", "admin", "human"};
    case Trigger::kRbacEnforcementEnabled:
        // dan is admitted while RBAC is off (the legacy answer) and refused once it is enforced.
        return {"RBAC enforcement switched on",
                "authority_changed",
                "forbidden",
                "dan",
                "user",
                "agent"};
    case Trigger::kCreatorRemoved:
        // The token row is untouched and still resolves; the account that created it is gone.
        return {"service-scoped token's creating account removed",
                "authority_changed",
                "forbidden",
                "mina",
                "user",
                "agent"};
    }
    return {};
}

} // namespace

TEST_CASE("events stream: authority lost or changed closes with one frame and drops the queue",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    const auto trigger =
        GENERATE(Trigger::kTokenRevoked, Trigger::kSessionSignedOut, Trigger::kGrantRemoved,
                 Trigger::kRetagShrinksScope, Trigger::kRetagGrowsScope, Trigger::kElevationLapsed,
                 Trigger::kRbacEnforcementEnabled, Trigger::kCreatorRemoved);
    const auto want = expect_for(trigger);
    INFO(want.name);
    EventsRig R{db.dsn()};
    auto& r = R.r;
    const auto exec = r.ids.run;

    // Attach as the credential the trigger will take away, and the mutation that takes it.
    Hdrs headers;
    std::function<void()> mutate;
    switch (trigger) {
    case Trigger::kTokenRevoked: {
        const auto tok = r.mint("mina");
        headers = ExecutionOwnerRig::bearer(tok);
        mutate = [&r, tok] {
            r.revoke_token(tok);
        };
        break;
    }
    case Trigger::kSessionSignedOut: {
        const auto tok = r.cookie_session("mina");
        headers = ExecutionOwnerRig::cookie(tok);
        mutate = [&r, tok] {
            r.sign_out(tok);
        };
        break;
    }
    case Trigger::kGrantRemoved:
        headers = ExecutionOwnerRig::bearer(r.creds.mina);
        mutate = [&r] {
            auto removed = r.rbac.unassign_role("user", "mina", "ExecutionReader5557");
            REQUIRE(removed.has_value());
            REQUIRE(*removed);
        };
        break;
    case Trigger::kRetagShrinksScope:
        headers = ExecutionOwnerRig::bearer(r.creds.svc_a);
        mutate = [&r] {
            REQUIRE(r.tags.delete_tag("a2", "service").has_value());
        };
        break;
    case Trigger::kRetagGrowsScope:
        headers = ExecutionOwnerRig::bearer(r.creds.svc_a);
        mutate = [&r] {
            REQUIRE(r.tags.set_tag("b1", "service", "A").has_value());
        };
        break;
    case Trigger::kElevationLapsed: {
        // dan holds no Execution:Read of his own: only the JIT elevation admits him.
        const auto tok = r.cookie_session("dan");
        REQUIRE(r.auth_mgr.elevate_session(tok, 60s).has_value());
        headers = ExecutionOwnerRig::cookie(tok);
        mutate = [&r, tok] {
            r.auth_mgr.lapse_elevation_for_test(tok, 120s);
        };
        break;
    }
    case Trigger::kRbacEnforcementEnabled:
        // The rig enforces RBAC from construction; switch it off, attach, then back on.
        r.rbac.set_rbac_enabled(false);
        headers = ExecutionOwnerRig::bearer(r.creds.dan);
        mutate = [&r] {
            r.rbac.set_rbac_enabled(true);
        };
        break;
    case Trigger::kCreatorRemoved:
        headers = ExecutionOwnerRig::bearer(r.creds.svc_a);
        mutate = [&r] {
            REQUIRE(r.auth_mgr.remove_user("mina"));
        };
        break;
    }

    auto res = R.attach(exec, headers);
    const std::string cid = res->get_header_value("X-Correlation-Id");
    REQUIRE_FALSE(cid.empty());

    // A frame queued BEFORE the authority change: it was admitted under authority the caller
    // no longer holds when the recheck runs, so it must never be written.
    R.transition(exec, "a1");
    mutate();
    R.clock.advance(10s); // the tick is now due

    const auto out = drive(*res);
    CHECK(out.body == EventsRig::close_frame(*res, exec, want.reason));
    CHECK(out.returned);
    CHECK(out.done_called); // done() then true: a clean chunked end, not a truncated body
    CHECK(R.rechecks == 1);

    // Exactly one close counted, on the right reason only.
    CHECK(R.closes(want.reason) == 1.0);
    for (const char* other :
         {"credential_revoked", "authority_changed", "auth_unavailable", "lifetime_expired"})
        if (std::string(other) != want.reason)
            CHECK(R.closes(other) == 0.0);
    CHECK(R.closes("client_disconnect") == 0.0);

    // Exactly one audit row, naming the ATTACH-TIME actor even though the credential is gone.
    const auto rows = R.close_rows();
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "success");
    CHECK(rows[0].principal == want.principal);
    CHECK(rows[0].principal_role == want.role_as_of_attach);
    CHECK(rows[0].principal_class == want.principal_class);
    CHECK(rows[0].target_type == "Execution");
    CHECK(rows[0].target_id == exec);
    CHECK(rows[0].detail == std::string("reason=") + want.reason + " cause=" + want.cause +
                                " cid=" + cid + " role_as_of=attach");
    CHECK(R.audit_failed() == 0.0);

    // A second invocation (httplib will not make one, but nothing may follow a close) is inert:
    // no bytes, no done(), no second row, no second count, no second recheck.
    const auto again = drive(*res);
    CHECK(again.body.empty());
    CHECK_FALSE(again.returned);
    CHECK_FALSE(again.done_called);
    CHECK(R.close_rows().size() == 1);
    CHECK(R.closes(want.reason) == 1.0);
    CHECK(R.rechecks == 1);

    // The response's end returns the lease, the bus listener and the gauge.
    res.reset();
    R.expect_released(exec);
}

TEST_CASE("events stream: frames before the change are the in-scope ones and none follow it",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    auto& r = R.r;
    const auto exec = r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.svc_a));

    R.transition(exec, "a1");
    R.transition(exec, "z1"); // outside service A
    const auto before = drive(*res);
    CHECK(agents_of(before.body) == std::vector<std::string>{"a1"});
    CHECK_FALSE(before.done_called);

    // a2 is queued, the service tag is moved off a2 (scope shrinks to {a1}), the tick elapses.
    R.transition(exec, "a2");
    REQUIRE(r.tags.delete_tag("a2", "service").has_value());
    R.clock.advance(10s);
    const auto closing = drive(*res);
    CHECK(closing.body == EventsRig::close_frame(*res, exec, "authority_changed"));
    CHECK(closing.done_called);
    CHECK(agents_of(closing.body).empty());

    // The dropped frame is still in the ring: a reconnect replays the ring under ITS scope, and
    // the caller whose authority shrank receives only what it may still see.
    auto back = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.svc_a), {{"Last-Event-ID", "0"}});
    const auto replay = drive(*back);
    CHECK(agents_of(replay.body) == std::vector<std::string>{"a1"});
}

// ── the store is unreadable, and the lifetime cap ────────────────────────────

TEST_CASE(
    "events stream: an unreadable store rides the grace with the attach-time scope, then closes",
    "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    auto& r = R.r;
    const auto exec = r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.svc_a));

    // The tag store becomes unreadable: the gate answers Degraded, never a widened scope.
    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815_events");
    struct Restore {
        ExecutionOwnerRig& rig;
        bool done = false;
        void run() {
            if (!done)
                rig.exec_sql("ALTER TABLE tag_store.tags_hidden_7815_events RENAME TO tags");
            done = true;
        }
        ~Restore() { run(); }
    } restore{r};

    // Inside the grace: the stream stays open and keeps classifying with its attach-time scope.
    R.clock.advance(10s);
    R.transition(exec, "a1");
    R.transition(exec, "z1");
    const auto pass = drive(*res);
    CHECK(R.rechecks == 1);
    CHECK(pass.returned);
    CHECK_FALSE(pass.done_called);
    CHECK(agents_of(pass.body) == std::vector<std::string>{"a1"});

    // Past the grace (30 s from the last authoritative confirmation, taken at attach): closed.
    R.clock.advance(25s);
    R.transition(exec, "a1");
    const auto closing = drive(*res);
    CHECK(closing.body == EventsRig::close_frame(*res, exec, "auth_unavailable"));
    CHECK(closing.returned);
    CHECK(closing.done_called);
    CHECK(R.closes("auth_unavailable") == 1.0);
    restore.run();
    const auto rows = R.close_rows();
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("reason=auth_unavailable cause=degraded_grace_expired") == 0);
}

TEST_CASE("events stream: recovery inside the grace clears it", "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    auto& r = R.r;
    const auto exec = r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.svc_a));

    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815_events");
    R.clock.advance(10s);
    R.transition(exec, "a1");
    CHECK_FALSE(drive(*res).done_called); // degraded, inside the grace
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815_events RENAME TO tags");

    // The next ticks read the real scope again and it equals the attach-time one.
    R.clock.advance(10s);
    R.transition(exec, "a1");
    CHECK_FALSE(drive(*res).done_called);
    // At 30 s, where the first spell's deadline would have fallen: still open.
    R.clock.advance(10s);
    R.transition(exec, "a1");
    const auto out = drive(*res);
    CHECK_FALSE(out.done_called);
    CHECK(out.returned);
    CHECK(R.rechecks == 3);
    CHECK(R.close_rows().empty());
}

TEST_CASE("events stream: the lifetime cap closes with no audit row and a reconnect replays",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    auto& r = R.r;
    const auto exec = r.ids.run;
    // A healthy recheck throughout: only the lifetime ends this stream.
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return admitted_unfiltered();
    };
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina));
    R.transition(exec, "a1");
    R.transition(exec, "b1");

    R.clock.advance(31min);
    const auto out = drive(*res);
    // Nothing is wrong with the caller, so what was taken for this pass is written first: a
    // reconnect to an execution that finished meanwhile would get 410 and never see it.
    CHECK(agents_of(out.body) == std::vector<std::string>{"a1", "b1"});
    const auto renew = EventsRig::close_frame(*res, exec, "lifetime_expired");
    REQUIRE(out.body.size() > renew.size());
    CHECK(out.body.compare(out.body.size() - renew.size(), renew.size(), renew) == 0);
    CHECK(out.returned);
    CHECK(out.done_called);
    CHECK(R.closes("lifetime_expired") == 1.0);
    // Counted, not audited: a reconnect already writes a subscribe row.
    CHECK(R.close_rows().empty());
    CHECK(R.audit_failed() == 0.0);
    res.reset();
    R.expect_released(exec);

    // A reconnect from the start replays both from the ring.
    auto back = R.attach(exec, ExecutionOwnerRig::bearer(r.creds.mina), {{"Last-Event-ID", "0"}});
    const auto replay = drive(*back);
    CHECK(agents_of(replay.body) == std::vector<std::string>{"a1", "b1"});
    CHECK_FALSE(replay.done_called);
}

TEST_CASE("events stream: a lifetime close that a recheck cuts short writes no marker, and the "
          "rest is replayed",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return admitted_unfiltered();
    };
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    for (const char* agent : {"a1", "a2", "b1"}) // ring ids 1 to 3
        R.transition(exec, agent);
    R.clock.advance(31min);

    const auto run = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1)
            R.clock.advance(10s);
    });
    CHECK(run.done_called);
    CHECK(run.body.find("events-dropped") == std::string::npos);
    CHECK(agents_of(run.body) == std::vector<std::string>{"a1"});
    const auto renew = EventsRig::close_frame(*res, exec, "lifetime_expired");
    REQUIRE(run.body.size() > renew.size());
    CHECK(run.body.compare(run.body.size() - renew.size(), renew.size(), renew) == 0);
    res.reset();
    R.expect_released(exec);

    auto back = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina), {{"Last-Event-ID", "1"}});
    CHECK(agents_of(drive(*back).body) == std::vector<std::string>{"a2", "b1"});
}

TEST_CASE("events stream: a revocation that falls due between two frames stops the batch",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    std::atomic<bool> gone{false};
    R.recheck_override = [&gone](const httplib::Request&, const std::string&,
                                 const std::vector<sr::ScopeTarget>&) {
        return gone.load() ? revoked() : admitted_unfiltered();
    };
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.transition(exec, "a1");
    R.transition(exec, "a2");

    std::string first;
    httplib::DataSink sink;
    sink.write = [&](const char* d, size_t n) {
        first.append(d, n);
        if (!gone.exchange(true))
            R.clock.advance(10s); // a slow socket: the recheck falls due mid-batch
        return true;
    };
    sink.is_writable = [] {
        return true;
    };
    sink.done = [] {
    };
    CHECK(res->content_provider_(0, 0, sink));
    CHECK(agents_of(first) == std::vector<std::string>{"a1"});

    const auto out = drive(*res);
    CHECK(out.body == EventsRig::close_frame(*res, exec, "credential_revoked"));
    CHECK(out.done_called);
}

TEST_CASE("events stream: a stopping server ends the stream with no frame, recheck or audit row",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.transition(exec, "a1");
    R.clock.advance(10s);
    R.budget.begin_closing();
    const auto out = drive(*res);
    CHECK_FALSE(out.returned);
    CHECK(out.body.empty());
    CHECK_FALSE(out.done_called);
    CHECK(R.rechecks == 0);
    CHECK(R.close_rows().empty());
    res.reset();
    R.expect_released(exec);
}

// ── audit and client-gone paths ──────────────────────────────────────────────

TEST_CASE("events stream: a failing audit sink still closes and is counted",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return revoked();
    };
    R.audit_fails = true;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.clock.advance(10s);
    const auto out = drive(*res);
    CHECK(out.body == EventsRig::close_frame(*res, exec, "credential_revoked"));
    CHECK(out.done_called);
    CHECK(R.audit_failed() == 1.0);
    CHECK(R.closes("credential_revoked") == 1.0);
    CHECK(R.close_rows().empty());
}

TEST_CASE("events stream: a client that left is counted as a disconnect, never audited",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.transition(exec, "a1");

    httplib::DataSink gone;
    gone.write = [](const char*, size_t) {
        return false;
    };
    gone.is_writable = [] {
        return false;
    };
    bool done_called = false;
    gone.done = [&done_called] {
        done_called = true;
    };
    REQUIRE(res->content_provider_);
    const bool returned = res->content_provider_(0, 0, gone);
    CHECK_FALSE(returned);
    CHECK_FALSE(done_called);
    CHECK(R.closes("client_disconnect") == 1.0);
    CHECK(R.closes("credential_revoked") == 0.0);
    CHECK(R.close_rows().empty());
}

TEST_CASE("events stream: a close frame that cannot be written is one close, not a disconnect",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return revoked();
    };
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.clock.advance(10s);

    httplib::DataSink gone;
    gone.write = [](const char*, size_t) {
        return false;
    };
    gone.is_writable = [] {
        return false;
    };
    bool done_called = false;
    gone.done = [&done_called] {
        done_called = true;
    };
    CHECK_FALSE(res->content_provider_(0, 0, gone));
    CHECK_FALSE(done_called);
    // The close was decided, audited and counted once; the departed peer adds no second count.
    CHECK(R.closes("credential_revoked") == 1.0);
    CHECK(R.closes("client_disconnect") == 0.0);
    CHECK(R.close_rows().size() == 1);
}

// ── lock discipline and races ────────────────────────────────────────────────

TEST_CASE("events stream: a parked recheck holds no lock a publisher needs",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn(), Opts{.tick = 0ms}};
    const auto exec = R.r.ids.run;

    std::promise<void> entered;
    std::promise<void> release;
    auto release_signal = release.get_future().share();
    R.recheck_override = [&entered, release_signal](const httplib::Request&, const std::string&,
                                                    const std::vector<sr::ScopeTarget>&) {
        entered.set_value();
        release_signal.wait_for(30s); // parked here, on the provider's own worker
        return revoked();
    };
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    R.transition(exec, "a1");

    auto running = std::async(std::launch::async, [&res] { return drive(*res); });
    // The bounded waits are watchdogs, not sleeps: they return the instant the event happens.
    const bool parked = entered.get_future().wait_for(30s) == std::future_status::ready;
    bool publish_finished = false;
    if (parked) {
        // The provider is inside the recheck and holds neither the sink mutex nor any bus
        // mutex: a publisher on the same execution must complete while it is parked.
        auto publisher = std::async(std::launch::async, [&R, &exec] {
            for (int i = 0; i < 50; ++i)
                R.transition(exec, "a2");
        });
        publish_finished = publisher.wait_for(30s) == std::future_status::ready;
        release.set_value();
        publisher.get();
    } else {
        release.set_value();
    }
    const auto out = running.get();
    REQUIRE(parked);
    CHECK(publish_finished);
    // The frame queued before the decision and the 50 queued during the recheck are all dropped.
    CHECK(out.body == EventsRig::close_frame(*res, exec, "credential_revoked"));
    CHECK(out.done_called);
}

namespace {
struct JoinOnExit {
    std::thread& thread;
    ~JoinOnExit() {
        if (thread.joinable())
            thread.join();
    }
};
} // namespace

TEST_CASE("events stream: frames the queue cap discards are counted by surface",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn()};
    const auto exec = R.r.ids.run;
    auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
    const int cap = static_cast<int>(det::kPerConnectionQueueCapDefault);
    for (int i = 0; i < cap + 7; ++i)
        R.transition(exec, "a1");
    const auto run = drive(*res);
    CHECK(run.body.find("\"dropped_count\":7,") != std::string::npos);
    CHECK(R.metrics.counter(sr::kMetricStreamFramesDropped, {{"surface", "api_events"}}).value() ==
          7);
}

TEST_CASE("events stream: publish racing a close never writes a frame after the decision",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig R{db.dsn(), Opts{.tick = 0ms}};
    const auto exec = R.r.ids.run;
    R.recheck_override = [](const httplib::Request&, const std::string&,
                            const std::vector<sr::ScopeTarget>&) {
        return revoked();
    };

    constexpr int kIterations = 60;
    for (int i = 0; i < kIterations; ++i) {
        auto res = R.attach(exec, ExecutionOwnerRig::bearer(R.r.creds.mina));
        std::thread publisher([&R, &exec] {
            for (int k = 0; k < 100; ++k)
                R.transition(exec, "a1");
        });
        // A failed REQUIRE below unwinds past a joinable thread, which would terminate the run.
        const JoinOnExit join_publisher{publisher};
        const auto out = drive(*res);
        // The pass swapped whatever had arrived and then decided: the body is the close frame
        // alone, however the publisher interleaved with it.
        REQUIRE(out.body == EventsRig::close_frame(*res, exec, "credential_revoked"));
        REQUIRE(out.returned);
        REQUIRE(out.done_called);
        // Nothing follows a close, whatever the publisher keeps queueing.
        const auto again = drive(*res);
        REQUIRE(again.body.empty());
        REQUIRE_FALSE(again.returned);
        REQUIRE_FALSE(again.done_called);
        publisher.join();
        // The releaser after a close leaves no listener, no lease and no gauge count.
        res.reset();
        REQUIRE(R.bus.subscriber_count(exec) == 0);
        REQUIRE(R.budget.active() == 0);
        REQUIRE(R.active_gauge() == 0.0);
    }
    CHECK(R.closes("credential_revoked") == static_cast<double>(kIterations));
    CHECK(R.close_rows().size() == static_cast<std::size_t>(kIterations));
    CHECK(R.rechecks == kIterations);
}

// ── one credential for the whole attach ──────────────────────────────────────

TEST_CASE("GET /api/v1/events refuses an attach whose credential dies while another on the "
          "request answers",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig E{db.dsn()};
    const auto second =
        GENERATE(std::string{"same user"}, std::string{"other user"}, std::string{"second token"});
    // Pinned: the request's own state, where the second lookup yields no session. With the pin
    // lifted, the attach's own comparison of the two sessions is what refuses.
    const bool pinned = GENERATE(true, false);
    CAPTURE(second, pinned);
    const auto exec = E.r.ids.minter_pending;
    auto both = E.r.two_credentials(second);
    {
        const auto whole = E.attach(exec, both.headers); // both alive: admitted
        CHECK(whole->content_provider_);
    }
    const auto rows_before = E.r.audit("api.v1.events.subscribe").size();

    E.r.on_admit = [&](authz::FleetReadGate&) {
        both.end_first();
        if (!pinned)
            request_pin::end_request();
    };
    const auto res = E.sink.dispatch("GET", "/api/v1/events?execution_id=" + exec, {},
                                     "application/json", both.headers);
    REQUIRE(res);
    CHECK(res->status == (pinned ? 401 : 503));
    CHECK_FALSE(res->content_provider_);
    CHECK(E.r.audit("api.v1.events.subscribe").size() == rows_before);
    E.expect_released(exec);
}

TEST_CASE("GET /api/v1/events refuses an admit that reports no session",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig E{db.dsn()};
    E.r.on_admit = [](authz::FleetReadGate& gate) {
        gate.session.reset();
    };
    const auto res =
        E.sink.dispatch("GET", "/api/v1/events?execution_id=" + E.r.ids.minter_pending, {},
                        "application/json", ExecutionOwnerRig::bearer(E.r.creds.mina));
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->content_provider_);
    E.expect_released(E.r.ids.minter_pending);
}

TEST_CASE("GET /api/v1/events rechecks only the credential it was admitted on",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig E{db.dsn()};
    const auto second = GENERATE(std::string{"same user"}, std::string{"second token"});
    CAPTURE(second);
    const auto exec = E.r.ids.minter_pending;
    auto both = E.r.two_credentials(second);
    const auto res = E.attach(exec, both.headers);
    // The success row names the admitted session, written by the session-bound writer (the
    // route's plain `audit_fn` in this rig stores nothing).
    CHECK(E.r.audit("api.v1.events.subscribe").size() == 1);

    both.end_first();
    E.clock.advance(11s);
    E.transition(exec, "a1");
    const auto run = drive(*res);
    CHECK(run.body == EventsRig::close_frame(*res, exec, "credential_revoked"));
    CHECK(run.done_called);
}

TEST_CASE("GET /api/v1/events counts a service-scoped token under its creating account's ceiling",
          "[pg][stream][events_api][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    EventsRig E{db.dsn()};
    const auto exec = E.r.ids.run;

    // The account's other service-scoped tokens hold the whole ceiling on this surface. Each
    // lease is keyed as a different token, so no per-token allowance is the cause of a refusal.
    const std::size_t ceiling = std::min(det::kCreatorCeilingApiEvents,
                                         std::max<std::size_t>(E.budget.capacity() / 4, 1));
    std::vector<det::StreamBudget::Lease> held;
    for (std::size_t i = 0; i < ceiling; ++i) {
        auto got = E.budget.try_acquire(det::SseSurface::kApiEvents,
                                        "\x1f" "tok:other" + std::to_string(i),
                                        det::kPerPrincipalApiEvents,
                                        det::StreamBudget::Admission::kEnforceCaps, 0, "mina",
                                        det::kCreatorCeilingApiEvents);
        REQUIRE(got.lease);
        held.push_back(std::move(got.lease));
    }

    // The route passes the ceiling: a new stream from the same creator's token is refused.
    const auto refused =
        E.sink.dispatch("GET", "/api/v1/events?execution_id=" + exec, {}, "application/json",
                        ExecutionOwnerRig::bearer(E.r.creds.svc_a));
    REQUIRE(refused);
    CHECK(refused->status == 429);
    CHECK(E.budget.active() == ceiling);

    // The account's own credential is not under the ceiling.
    const auto own = E.attach(exec, ExecutionOwnerRig::bearer(E.r.creds.mina));
    REQUIRE(own);
    CHECK(own->status == 200);
}
