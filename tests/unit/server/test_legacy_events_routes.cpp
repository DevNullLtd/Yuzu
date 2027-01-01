/**
 * test_legacy_events_routes.cpp — route-handler coverage for the legacy
 * `GET /events` SSE stream (#2542 PR-12), driven in-process through
 * TestRouteSink (no httplib acceptor, #438), mirroring
 * `test_rest_api_events.cpp`'s split for its `/api/v1/events` sibling.
 *
 * Two surfaces under test:
 *   1. The synchronous handler phase (deny_service_scoped_fn gate ->
 *      best-effort resolve_session_fn -> admission-control try_acquire ->
 *      headers -> bus subscribe -> set_chunked_content_provider
 *      registration) via TestRouteSink. TestRouteSink does NOT invoke the
 *      chunked content provider, so wire-level assertions stop at the
 *      handler-returned response state (status, headers, subscription side
 *      effect on `deps.event_bus`) — same boundary
 *      `test_rest_api_events.cpp`'s own file header documents for its
 *      sibling.
 *   2. Admission control (ADR-0034): this route leases from the SAME
 *      `StreamBudget` instance/`SseSurface::kLegacyEvents` key every other
 *      streaming surface does — the 429 + Retry-After shape, and that a
 *      budget rejection never subscribes to the bus.
 *
 * What is deliberately NOT covered here: end-to-end SSE wire framing — see
 * `test_rest_api_events.cpp`'s file header for why (the #438 TSan trap this
 * fixture exists to dodge). No Postgres needed anywhere in this module.
 */

#include "legacy_events_routes.hpp"
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp" // #7815: inert stream authority seam

#include "event_bus.hpp"
#include "stream_budget.hpp"
#include <yuzu/server/auth_types.hpp>

#include <catch2/catch_test_macros.hpp>
#include <httplib.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using yuzu::server::detail::EventBus;
using yuzu::server::detail::StreamBudget;

namespace {

struct DenyCall {
    std::string action, message, target_type, target_id;
};

/// Declaration order: `sink` LAST (CLAUDE.md / test_route_sink.hpp
/// convention) — its registered handlers capture `this` and hold pointers
/// into this struct's other members, so those members must outlive it.
///
/// Also: `bus`/`budget` (owned OUTSIDE this struct by the test, passed in
/// as pointers) must outlive `sink` too. TestRouteSink's synthesized
/// `httplib::Response` fires the resource releaser in its OWN destructor
/// (the handler's body comment: "`lease` dies here"), which calls back into
/// `*deps.event_bus` to unsubscribe. Each TEST_CASE below keeps `bus`/
/// `budget` as locals declared BEFORE the harness, so they outlive every
/// `Response` the sink hands back.
struct Harness {
    EventBus* bus;
    StreamBudget* budget{nullptr};

    bool deny_service_scoped{false};
    std::vector<DenyCall> deny_calls;

    // Resolvable by default: an unresolvable session is refused (#7815).
    std::optional<auth::Session> session_to_return = [] {
        auth::Session s;
        s.username = "operator";
        return std::optional<auth::Session>{s};
    }();

    /// What the fake gate reports it admitted; unset = `session_to_return`.
    std::optional<auth::Session> gate_session;

    // WP06 F11: fake `require_fleet_read`. Default = admitted with TOP scope.
    bool fleet_wired{true};
    bool stream_authority_wired{true}; // #7815: false = the unwired-seam 503 case
    bool fleet_admit{true};
    int fleet_deny_status{403};
    yuzu::server::authz::VisibleSet fleet_scope{std::nullopt};
    std::vector<std::string> fleet_calls;
    std::vector<std::string> audit_rows; // "<action>|<result>|<detail>"

    yuzu::server::test::TestRouteSink sink;

    explicit Harness(EventBus* b) : bus(b) {}

    void wire() {
        legacy_events::Deps deps;
        deps.event_bus = bus;
        deps.stream_budget = budget;
        if (stream_authority_wired)
            deps.stream_authority_api = yuzu::test::inert_stream_authority_api(); // #7815
        deps.deny_service_scoped_fn =
            [this](const httplib::Request&, httplib::Response& res, const std::string& action,
                   const std::string& message, const std::string& target_type,
                   const std::string& target_id) -> bool {
            deny_calls.push_back({action, message, target_type, target_id});
            if (deny_service_scoped) {
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                "application/json");
                return true;
            }
            return false;
        };
        if (fleet_wired)
            deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                        const std::string& type,
                                        const std::string& op) -> authz::FleetReadGate {
                fleet_calls.push_back(type + ":" + op);
                if (!fleet_admit) {
                    res.status = fleet_deny_status;
                    res.set_content(R"({"error":{"code":403}})", "application/json");
                    return authz::FleetReadGate{};
                }
                return authz::FleetReadGate{.admitted = true,
                                            .scope = fleet_scope,
                                            .session =
                                                gate_session ? gate_session : session_to_return};
            };
        deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&, const std::string&,
                               const std::string& detail) {
            audit_rows.push_back(action + "|" + result + "|" + detail);
            return true;
        };
        deps.resolve_session_fn = [this](const httplib::Request&) { return session_to_return; };
        legacy_events::register_legacy_events_routes(sink, deps);
    }
};

} // namespace

// ── Registration shape ──────────────────────────────────────────────────

TEST_CASE("legacy_events_routes: registers exactly 1 route",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    h.wire();
    CHECK(h.sink.route_count() == 1);
}

// ── deny_service_scoped_fn gate ─────────────────────────────────────────

TEST_CASE("legacy_events_routes: a service-scoped-token denial 403s before subscribing, "
          "with the documented action/message and empty target_type/target_id",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    h.deny_service_scoped = true;
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(bus.listener_count() == 0);

    REQUIRE(h.deny_calls.size() == 1);
    CHECK(h.deny_calls[0].action == "events.stream.access_denied");
    CHECK(h.deny_calls[0].message ==
          "service-scoped tokens may not open the fleet-wide legacy event stream");
    CHECK(h.deny_calls[0].target_type.empty());
    CHECK(h.deny_calls[0].target_id.empty());
}

// ── WP06 F11: fleet-read authorization ──────────────────────────────────

TEST_CASE("legacy_events_routes: F11 a caller the fleet-read gate refuses never subscribes "
          "and never takes a lease",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    StreamBudget budget{StreamBudget::Config{/*global_cap=*/4}};
    Harness h{&bus};
    h.budget = &budget;
    h.fleet_admit = false;
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(bus.listener_count() == 0);
    CHECK(budget.active() == 0);
    REQUIRE(h.fleet_calls.size() == 1);
    CHECK(h.fleet_calls[0] == "Response:Read");
}

TEST_CASE("legacy_events_routes: F11 a scoped (non-empty or deny-all) admit is refused 403, "
          "because the legacy bus cannot be filtered per agent",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    SECTION("non-empty scope") {
        h.fleet_scope = std::unordered_set<std::string>{"agent-a"};
    }
    SECTION("empty (deny-all) scope") {
        h.fleet_scope = yuzu::server::authz::deny_all();
    }
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("Response:Read") != std::string::npos);
    CHECK(res->has_header("X-Correlation-Id"));
    CHECK(bus.listener_count() == 0);
    // The refusal is audited like its siblings (the 403 never depends on the write).
    REQUIRE(h.audit_rows.size() == 1);
    CHECK(h.audit_rows[0].starts_with("events.stream.access_denied|denied|"));
}

TEST_CASE("legacy_events_routes: F11 an unwired fleet_read_fn fails CLOSED (503)",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    h.fleet_wired = false;
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->has_header("X-Correlation-Id"));
    CHECK(bus.listener_count() == 0);
}

TEST_CASE("legacy_events_routes: F11 the service-scoped deny still runs before the fleet gate",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    h.deny_service_scoped = true;
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.fleet_calls.empty());
}

TEST_CASE("legacy_events_routes: F11 admitted with TOP scope checks both Response and "
          "Execution Read, then subscribes",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(bus.listener_count() == 1);
    REQUIRE(h.fleet_calls.size() == 2);
    CHECK(h.fleet_calls[0] == "Response:Read");
    CHECK(h.fleet_calls[1] == "Execution:Read");
}

// ── Happy path: subscribes, sets the documented headers ────────────────

TEST_CASE("legacy_events_routes: an admitted request sets Cache-Control/X-Accel-Buffering "
          "and subscribes to the event bus",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    auth::Session s;
    s.username = "alice";
    h.session_to_return = s;
    h.wire();

    CHECK(bus.listener_count() == 0);
    {
        auto res = h.sink.Get("/events"); // kept alive: see Harness's header comment
        REQUIRE(res);
        CHECK(res->status == 200); // TestRouteSink pre-sets 200; handler never overrides it here
        CHECK(res->get_header_value("Cache-Control") == "no-cache");
        CHECK(res->get_header_value("X-Accel-Buffering") == "no");
        CHECK(bus.listener_count() == 1);
    }
    // Response destruction fires httplib's content_provider_resource_releaser_,
    // which is where the subscription's cleanup lives -- confirm it actually
    // unsubscribes rather than just trusting the releaser exists.
    CHECK(bus.listener_count() == 0);
}

TEST_CASE("legacy_events_routes: a session that no longer resolves after admission is a 503 "
          "that takes no lease and subscribes nothing (#7815)",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus};
    StreamBudget budget{StreamBudget::Config{}};
    h.budget = &budget;
    h.gate_session = h.session_to_return; // the gates admit
    h.session_to_return = std::nullopt;   // "who is this" lookup fails
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK_FALSE(res->content_provider_);
    CHECK(bus.listener_count() == 0);
    CHECK(budget.active() == 0);
}

// ── Admission control (ADR-0034) ────────────────────────────────────────

TEST_CASE("legacy_events_routes: 429 with Retry-After once the shared budget is exhausted, "
          "and no subscription is made",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    StreamBudget budget{StreamBudget::Config{/*global_cap=*/1}};
    auto held = budget.try_acquire(yuzu::server::detail::SseSurface::kLegacyEvents,
                                   "someone-else", yuzu::server::detail::kPerPrincipalDashboard);
    REQUIRE(held.lease);

    Harness h{&bus};
    h.budget = &budget;
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 429);
    CHECK(res->get_header_value("Retry-After") == "5");
    CHECK(bus.listener_count() == 0); // lease taken before subscribe -- a reject subscribes nothing
    CHECK(budget.active() == 1);      // the pre-seeded holder's lease, unaffected
}

TEST_CASE("legacy_events_routes: a null stream_budget is an unmetered seam -- request still "
          "serves",
          "[server][routes][legacy_events_routes]") {
    EventBus bus;
    Harness h{&bus}; // budget stays nullptr
    h.wire();

    auto res = h.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status != 429);
    CHECK(bus.listener_count() == 1);
}

// ═══════════════════════════════════════════════════════════════════════════
// Wiring tripwire.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("legacy_events_routes: wiring -- server.cpp still calls "
          "register_legacy_events_routes",
          "[server][routes][legacy_events_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    CHECK(src.find("register_legacy_events_routes(") != std::string::npos);
    // WP06 F11: the fleet-read gate must be wired into the Deps (null = 503).
    const auto at = src.find("legacy_events::Deps{");
    REQUIRE(at != std::string::npos);
    CHECK(src.substr(at, 600).find(".fleet_read_fn = fleet_read_fn") != std::string::npos);
}
