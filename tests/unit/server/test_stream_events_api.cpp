/**
 * test_stream_events_api.cpp -- #7815: GET /api/v1/events (SseSurface::kApiEvents) and the stream
 * authority recheck.
 *
 * This file is registered now so the REST surface's recheck cases can be added without touching
 * tests/meson.build; a later change in this series fills it (trigger matrix, close protocol,
 * lease and gauge baseline). Today it holds the cases that belong to the seam itself: an unwired
 * seam fails CLOSED at attach.
 */

#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/execution_event_bus.hpp"
#include "../../../server/core/src/rest_api_v1.hpp"
#include "../../../server/core/src/stream_budget.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;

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
            return {true, std::nullopt};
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

} // namespace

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

TEST_CASE("test_stream_events_api.cpp is registered and filled by the REST recheck change",
          "[stream][events_api][7815]") {
    SUCCEED("placeholder for the /api/v1/events recheck cases");
}
