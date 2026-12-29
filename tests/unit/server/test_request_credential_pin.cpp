/**
 * test_request_credential_pin.cpp -- #7815: one credential per HTTP request
 * (request_credential_pin.hpp).
 *
 * A request carries two credentials and the first one dies between two session resolutions. Every
 * case asserts that the second credential never answers for that request, through the real
 * AuthRoutes (test_execution_owner_scope_rig.hpp). The second credential is another user's
 * ("other user"), the same user's ("same user", cookie then token) or a second token of the same
 * user ("second token", Bearer then X-Yuzu-Token).
 *
 * TestRouteSink opens one request scope per dispatch. It runs no pre-routing handler, so the
 * drivers below resolve the session once before the first gate, as server.cpp's pre-routing does.
 */

#include "execution_event_bus.hpp"
#include "execution_routes.hpp"
#include "request_credential_pin.hpp"
#include "rest_api_v1.hpp"
#include "schedule_engine.hpp"
#include "schedule_routes.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/reporters/catch_reporter_event_listener.hpp>
#include <catch2/reporters/catch_reporter_registrars.hpp>

#include <functional>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::test::ExecutionOwnerRig;
using Hdrs = ExecutionOwnerRig::Headers;

namespace {

// The pin is per thread and a case that drives a gate without a request scope (the step-up
// chokepoint opens one on a pass) leaves it set, which refuses a later case's credential in a
// random order. Every case starts unpinned. Applies to the whole binary.
class RequestPinResetListener : public Catch::EventListenerBase {
public:
    using Catch::EventListenerBase::EventListenerBase;

    void testCaseStarting(Catch::TestCaseInfo const& /*info*/) override {
        request_pin::end_request();
    }
};

constexpr const char* kSeconds[] = {"other user", "same user", "second token"};

/// Fresh credentials each call, so one rig serves many cases.
ExecutionOwnerRig::TwoCredentials two(ExecutionOwnerRig& r, const std::string& second) {
    if (second == "second token") {
        const auto first = r.mint("mina");
        Hdrs h = ExecutionOwnerRig::bearer(first);
        h["X-Yuzu-Token"] = r.mint("mina");
        return {std::move(h), [&r, first] { r.revoke_token(first); }};
    }
    const auto first = r.cookie_session("mina");
    Hdrs h = ExecutionOwnerRig::cookie(first);
    h["Authorization"] = "Bearer " + r.mint(second == "other user" ? "bob" : "mina");
    return {std::move(h), [&r, first] { r.sign_out(first); }};
}

/// Counts the hooks a route calls and ends the first credential before hook number `kill_at`
/// (-1: never). Before hook 0 it resolves once, standing in for pre-routing.
struct KillBefore {
    ExecutionOwnerRig& r;
    int kill_at{-1};
    std::function<void()> end_first{};
    int calls{0};

    void arm(int at, std::function<void()> end) {
        kill_at = at;
        end_first = std::move(end);
        calls = 0;
    }
    void step(const httplib::Request& req) {
        if (calls == 0) {
            const auto first = r.auth->resolve_session(req);
            REQUIRE(first.has_value());
            REQUIRE(first->username == "mina");
        }
        if (calls == kill_at)
            end_first();
        ++calls;
    }
    ExecutionOwnerRig::PermFn perm_fn() {
        return [this, inner = r.perm_fn()](const httplib::Request& req, httplib::Response& res,
                                           const std::string& t, const std::string& o) {
            step(req);
            return inner(req, res, t, o);
        };
    }
    ExecutionOwnerRig::FleetReadFn fleet_read_fn() {
        return
            [this, inner = r.fleet_read_fn()](const httplib::Request& req, httplib::Response& res,
                                              const std::string& t, const std::string& o) {
                step(req);
                return inner(req, res, t, o);
            };
    }
    ExecutionOwnerRig::AuthFn auth_fn() {
        return [this, inner = r.auth_fn()](const httplib::Request& req, httplib::Response& res) {
            step(req);
            return inner(req, res);
        };
    }
    ExecutionOwnerRig::ResolveSessionFn resolve_session_fn() {
        return [this, inner = r.resolve_session_fn()](const httplib::Request& req) {
            step(req);
            return inner(req);
        };
    }
};

struct AuditCall {
    std::string action, result;
};

/// The legacy execution routes and the REST v1 routes, both behind the same counting hooks.
struct Routes {
    ExecutionOwnerRig& r;
    KillBefore kill;
    std::vector<AuditCall> audits;
    ExecutionEventBus bus;
    yuzu::MetricsRegistry metrics;
    yuzu::server::test::TestRouteSink legacy;
    yuzu::server::test::TestRouteSink v1;
    RestApiV1 api;

    explicit Routes(ExecutionOwnerRig& rig) : r(rig), kill{rig} {
        auto audit_fn = [this](const httplib::Request&, const std::string& a,
                               const std::string& res, const std::string&, const std::string&,
                               const std::string&) {
            audits.push_back({a, res});
            return true;
        };
        execution::Deps d;
        d.perm_fn = kill.perm_fn();
        d.fleet_read_fn = kill.fleet_read_fn();
        d.resolve_session_fn = kill.resolve_session_fn();
        d.audit_fn = audit_fn;
        d.emit_event_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                             const nlohmann::json&) {
        };
        d.execution_tracker = &r.tracker;
        execution::register_execution_routes(legacy, std::move(d));

        api.register_routes(v1, kill.auth_fn(), kill.perm_fn(), audit_fn,
                            /*rbac_store=*/nullptr,
                            /*mgmt_store=*/nullptr, r.api_tokens.get(),
                            /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr, &r.tracker,
                            /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr,
                            /*audit_store=*/nullptr,
                            /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/nullptr,
                            /*metrics_registry=*/&metrics,
                            /*session_revoke_fn=*/{}, &bus,
                            /*result_set_store=*/nullptr,
                            /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/{},
                            /*guardian_push_fn=*/{},
                            /*dex_perf_fn=*/{},
                            /*network_api=*/{},
                            /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr,
                            /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr, /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr, /*stream_budget=*/nullptr,
                            /*exec_visible_fn=*/{}, /*list_read_fn=*/{}, kill.fleet_read_fn(),
                            /*agents_fn=*/{}, /*response_visible_set_fn=*/{}, /*verify_api=*/{},
                            /*device_api=*/{}, /*dex_api=*/{}, /*dex_perf_api=*/{},
                            /*guardian_api=*/{}, /*tier_policy_fn=*/{},
                            /*authorize_dispatch_fn=*/{}, yuzu::test::inert_stream_authority_api());
    }

    bool succeeded(const std::string& action) const {
        for (const auto& a : audits)
            if (a.action == action && a.result == "success")
                return true;
        return false;
    }
};

void grant(ExecutionOwnerRig& r, const char* type, const char* op) {
    REQUIRE(r.rbac.set_permission({"ExecutionReader5557", type, op, "allow"}).has_value());
}

std::vector<std::string> principals_of(ExecutionOwnerRig& r, const std::string& action) {
    AuditQuery q;
    q.action = action;
    q.limit = 100;
    auto rows = r.audit_store.query(q);
    REQUIRE(rows.has_value());
    std::vector<std::string> out;
    for (const auto& row : *rows)
        out.push_back(row.principal);
    return out;
}

} // namespace

TEST_CASE("request pin: a request's later resolutions land on its first credential or nothing",
          "[pg][auth_routes][request_pin][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto second =
        GENERATE(std::string(kSeconds[0]), std::string(kSeconds[1]), std::string(kSeconds[2]));
    INFO("second credential: " << second);

    auto creds = two(r, second);
    httplib::Request req;
    for (const auto& [k, v] : creds.headers)
        req.set_header(k, v);
    const auto check = [&] {
        return r.auth->revalidate_stream(req, "mina", auth::CredentialReadMode::kAuthoritative);
    };

    {
        const request_pin::RequestScope scope;
        const auto first = r.auth->resolve_session(req);
        REQUIRE(first.has_value());
        CHECK(first->username == "mina");
        // Both alive: the same credential answers every time.
        REQUIRE(r.auth->resolve_session(req).has_value());
        CHECK(check() == auth::CredentialCheck::kValid);

        creds.end_first();

        CHECK_FALSE(r.auth->resolve_session(req).has_value());
        httplib::Response res;
        CHECK_FALSE(r.auth->require_auth(req, res).has_value());
        CHECK(res.status == 401);
        // The in-request credential check (a synchronous run's step boundary) agrees.
        CHECK(check() != auth::CredentialCheck::kValid);
        // An audit row written after the credential died still names the request's first actor.
        (void)r.auth->audit_log(req, "pin.denied_after_revoke", "denied");
        CHECK(principals_of(r, "pin.denied_after_revoke") == std::vector<std::string>{"mina"});
    }

    // Outside a request scope nothing is pinned: the second credential answers, which is what the
    // refusals above are refusing.
    const auto after = r.auth->resolve_session(req);
    REQUIRE(after.has_value());
    CHECK(after->username == (second == "other user" ? "bob" : "mina"));
}

TEST_CASE("request pin: cancel and rerun change nothing once the first credential dies mid-request",
          "[pg][execution][request_pin][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    grant(r, "Execution", "Execute");
    Routes routes{r};

    const std::string surface = GENERATE(std::string("legacy"), std::string("v1"));
    const std::string verb = GENERATE(std::string("cancel"), std::string("rerun"));
    const std::string second =
        GENERATE(std::string(kSeconds[0]), std::string(kSeconds[1]), std::string(kSeconds[2]));
    // Three hooks per route: -1 is the control with both credentials alive.
    const int kill_at = GENERATE(-1, 0, 1, 2);
    INFO(surface << ' ' << verb << ", second credential: " << second
                 << ", first credential ends before hook " << kill_at);

    // The row belongs to the second credential's user, so that user would pass the ownership check.
    const std::string owner = second == "other user" ? "bob" : "mina";
    std::string id;
    if (verb == "cancel") {
        id = r.make_exec(owner, ExecutionOwnerRig::kBaseAt + 500, 1, "running");
    } else {
        id = r.make_exec(owner, ExecutionOwnerRig::kBaseAt + 500, 1);
        r.put_status(id, "a1", "success");
    }
    const auto before = r.tracker.get_execution(id);
    REQUIRE(before.has_value());

    auto creds = two(r, second);
    routes.kill.arm(kill_at, creds.end_first);
    auto& sink = surface == "legacy" ? routes.legacy : routes.v1;
    const std::string path =
        (surface == "legacy" ? "/api/executions/" : "/api/v1/executions/") + id + "/" + verb;
    auto res = sink.dispatch("POST", path, {}, "application/json", creds.headers);
    REQUIRE(res);
    INFO(res->status << ' ' << res->body);
    REQUIRE(routes.kill.calls > kill_at);

    const auto after = r.tracker.get_execution(id);
    REQUIRE(after.has_value());
    if (kill_at < 0) {
        CHECK(res->status < 300);
        CHECK(routes.succeeded("execution." + verb));
        CHECK(routes.kill.calls == 3);
        CHECK(r.tracker.get_children(id).size() == (verb == "rerun" ? 1u : 0u));
    } else {
        CHECK(res->status >= 400);
        CHECK_FALSE(routes.succeeded("execution." + verb));
        CHECK(after->status == before->status);
        CHECK(r.tracker.get_children(id).empty());
    }
}

TEST_CASE("request pin: a token is not minted for the second credential's user",
          "[pg][rest][request_pin][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    grant(r, "ApiToken", "Write");
    Routes routes{r};

    const int kill_at = GENERATE(-1, 1);
    INFO("first credential ends before hook " << kill_at);
    auto creds = two(r, "other user");
    const auto count = [&](const char* user) {
        auto rows = r.api_tokens->list_tokens(user);
        REQUIRE(rows.has_value());
        return rows->size();
    };
    const auto mina_before = count("mina");
    const auto bob_before = count("bob");

    routes.kill.arm(kill_at, creds.end_first);
    auto res = routes.v1.dispatch("POST", "/api/v1/tokens", R"({"name":"pin"})", "application/json",
                                  creds.headers);
    REQUIRE(res);
    INFO(res->status << ' ' << res->body);
    CHECK(count("bob") == bob_before);
    if (kill_at < 0) {
        CHECK(res->status < 300);
        CHECK(count("mina") == mina_before + 1);
    } else {
        CHECK(res->status == 401);
        CHECK(count("mina") == mina_before);
    }
}

TEST_CASE("request pin: a schedule of the second credential's user is not touched",
          "[pg][schedule][request_pin][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    grant(r, "Schedule", "Delete");
    grant(r, "Schedule", "Write");
    ScheduleEngine engine{r.pool};
    REQUIRE(engine.is_open());

    KillBefore kill{r};
    yuzu::server::test::TestRouteSink sink;
    schedule::Deps d;
    d.perm_fn = kill.perm_fn();
    d.resolve_session_fn = kill.resolve_session_fn();
    d.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                    const std::string&, const std::string&, const std::string&) {
        return true;
    };
    d.schedule_engine = &engine;
    schedule::register_schedule_routes(sink, std::move(d));

    InstructionSchedule sched;
    sched.name = "bobs";
    sched.definition_id = "def-pin";
    sched.frequency_type = "daily";
    sched.created_by = "bob";
    const auto id = engine.create_schedule(sched);
    REQUIRE(id.has_value());

    const std::string verb = GENERATE(std::string("delete"), std::string("disable"));
    INFO(verb);
    auto creds = two(r, "other user");
    kill.arm(1, creds.end_first);
    auto res = verb == "delete"
                   ? sink.dispatch("DELETE", "/api/schedules/" + *id, {}, "application/json",
                                   creds.headers)
                   : sink.dispatch("POST", "/api/schedules/" + *id + "/enable",
                                   R"({"enabled":false})", "application/json", creds.headers);
    REQUIRE(res);
    INFO(res->status << ' ' << res->body);
    CHECK(res->status == 503);
    const auto rows = engine.query_schedules();
    REQUIRE(rows.size() == 1);
    CHECK(rows.front().enabled);
}

CATCH_REGISTER_LISTENER(RequestPinResetListener)
