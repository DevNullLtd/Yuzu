/**
 * test_stream_executions_sse.cpp -- #7815: GET /sse/executions/{id} (SseSurface::kDashboardExec,
 * the executions drawer) and the stream authority recheck.
 *
 * This file is registered now so the dashboard surface's recheck cases can be added without
 * touching tests/meson.build; a later change in this series fills it (trigger matrix, close
 * protocol, lease and gauge baseline). Today it holds the cases that belong to the seam itself:
 * an unwired seam fails CLOSED at attach.
 */

#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/execution_event_bus.hpp"
#include "../../../server/core/src/stream_budget.hpp"
#include "../../../server/core/src/workflow_routes.hpp"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <optional>
#include <string>

using namespace yuzu::server;

namespace {

struct SseRoute {
    test::TestRouteSink sink;
    ExecutionEventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    WorkflowRoutes routes;
    int fleet_read_calls = 0;
    int audit_calls = 0;

    explicit SseRoute(std::shared_ptr<const stream_revalidate::StreamAuthorityApi> seam) {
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
            return {true, std::nullopt};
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

} // namespace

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

TEST_CASE("test_stream_executions_sse.cpp is registered and filled by the dashboard recheck change",
          "[stream][executions_sse][7815]") {
    SUCCEED("placeholder for the /sse/executions/{id} recheck cases");
}
