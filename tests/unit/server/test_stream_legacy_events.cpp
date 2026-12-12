/**
 * test_stream_legacy_events.cpp -- #7815: the legacy GET /events stream (SseSurface::kLegacyEvents)
 * and the stream authority recheck.
 *
 * This file is registered now so the legacy surface's recheck cases can be added without touching
 * tests/meson.build; a later change in this series fills it (trigger matrix, close protocol,
 * lease and gauge baseline). Today it holds the cases that belong to the seam itself: an unwired
 * seam fails CLOSED at attach. The pre-existing admission, scope and replay cases for this route
 * stay in test_legacy_events_routes.cpp.
 */

#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/event_bus.hpp"
#include "../../../server/core/src/legacy_events_routes.hpp"
#include "../../../server/core/src/stream_budget.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <memory>
#include <optional>
#include <string>

using namespace yuzu::server;

namespace {

struct LegacyRoute {
    test::TestRouteSink sink;
    detail::EventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    int fleet_read_calls = 0;

    explicit LegacyRoute(std::shared_ptr<const stream_revalidate::StreamAuthorityApi> seam) {
        legacy_events::Deps deps;
        deps.event_bus = &bus;
        deps.stream_budget = &budget;
        deps.deny_service_scoped_fn = [](const httplib::Request&, httplib::Response&,
                                         const std::string&, const std::string&,
                                         const std::string&, const std::string&) { return false; };
        deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response&, const std::string&,
                                    const std::string&) -> authz::FleetReadGate {
            ++fleet_read_calls;
            return authz::FleetReadGate{.admitted = true, .scope = std::nullopt};
        };
        deps.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) {
            return true;
        };
        deps.resolve_session_fn = [](const httplib::Request&) -> std::optional<auth::Session> {
            return std::nullopt;
        };
        deps.stream_authority_api = std::move(seam);
        legacy_events::register_legacy_events_routes(sink, std::move(deps));
    }
};

} // namespace

TEST_CASE("GET /events with an unwired stream authority seam is 503 and takes nothing",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{nullptr};
    const auto res = r.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(body.is_object());
    CHECK(body["error"]["code"] == 503);
    // Refused before the gate, so no fleet-read decision, no lease, no subscription.
    CHECK(r.fleet_read_calls == 0);
    CHECK(r.budget.active() == 0);
    CHECK_FALSE(res->content_provider_); // not a stream
}

TEST_CASE("GET /events with the seam wired reaches the gate and opens the stream",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{yuzu::test::inert_stream_authority_api()};
    const auto res = r.sink.Get("/events");
    REQUIRE(res);
    CHECK(r.fleet_read_calls == 2); // Response:Read then Execution:Read
    CHECK(res->status == 200);
    CHECK(res->content_provider_); // a held-open response
    CHECK(r.budget.active() == 1);
}

TEST_CASE("test_stream_legacy_events.cpp is registered and filled by the legacy recheck change",
          "[stream][legacy_events][7815]") {
    SUCCEED("placeholder for the legacy /events recheck cases");
}
