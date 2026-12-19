/**
 * test_stream_legacy_events.cpp -- #7815: the legacy GET /events stream (SseSurface::kLegacyEvents)
 * and the stream authority recheck.
 *
 * Drives the route through TestRouteSink, then drives the chunked provider one pass at a time with
 * `drive_chunked_provider_once` (the bytes, the provider's return value and whether it called
 * `done()`). The seam is built by hand with a fake clock, a zero-jitter watch and a scripted
 * recheck, so no case sleeps: with a zero tick every pass is due, and a frame queued before the
 * pass (or a wait the watch shortens to zero) makes the provider return at once.
 *
 * The pre-existing admission, scope and replay cases for this route stay in
 * test_legacy_events_routes.cpp. Cases here: the unwired seam (503), the attach wiring (two
 * targets in order, the principal, the request copy, `Connection: close`), the close protocol
 * (exact frame, frames dropped, clean end, audit row, counters), the trigger matrix (revoked,
 * either scope engaged, forbidden, indeterminate grace, lifetime), the "anonymous" fallback, a
 * client that left, tick-per-tick (not per wake), lock discipline, and the publish-versus-close
 * and release races.
 */

#include "request_credential_pin.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_route_sink.hpp"
#include "test_stream_authority_api_helpers.hpp"

#include "../../../server/core/src/event_bus.hpp"
#include "../../../server/core/src/legacy_events_routes.hpp"
#include "../../../server/core/src/stream_budget.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace yuzu::server;
namespace sr = yuzu::server::stream_revalidate;
using auth::CredentialCheck;
using namespace std::chrono_literals;

namespace {

constexpr auto kRetry = 2500ms;

struct AuditRow {
    std::string action, result, principal_id, principal_role, principal_cls, target_type, target_id,
        detail;
};

sr::ScopeRead top() {
    return {sr::ScopeAnswer::kAdmitted, std::nullopt};
}
sr::ScopeRead engaged(std::unordered_set<std::string> ids) {
    return {sr::ScopeAnswer::kAdmitted, std::move(ids)};
}
sr::ScopeRead answer_only(sr::ScopeAnswer a) {
    return {a, std::nullopt};
}
sr::StreamRecheck recheck_of(CredentialCheck c, std::vector<sr::ScopeRead> scopes) {
    return sr::StreamRecheck{c, std::move(scopes)};
}
sr::StreamRecheck all_valid() {
    return recheck_of(CredentialCheck::kValid, {top(), top()});
}
sr::StreamRecheck revoked() {
    return recheck_of(CredentialCheck::kRevoked, {sr::ScopeRead{}, sr::ScopeRead{}});
}

/// The route over a scripted seam. Declaration order: `sink` LAST (its handlers capture `this`;
/// the bus and the budget must outlive every Response it hands back, whose releaser unsubscribes
/// from the bus and returns the lease).
struct LegacyRoute {
    // The fake clock: milliseconds past a fixed origin, readable from the provider's thread.
    std::atomic<std::int64_t> now_ms{3'600'000};
    // What the next recheck answers, and what the recheck was asked.
    std::mutex mu;
    sr::StreamRecheck next = all_valid();
    std::function<void()> on_recheck; // runs inside the recheck, no lock held
    int rechecks = 0;
    std::string last_principal;
    std::vector<sr::ScopeTarget> last_targets;
    std::string last_authorization;

    std::vector<AuditRow> audit_rows;
    bool audit_returns = true;

    yuzu::MetricsRegistry metrics;
    std::shared_ptr<const sr::StreamAuthorityApi> api;

    detail::EventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    int fleet_read_calls = 0;
    std::optional<auth::Session> session;
    std::optional<auth::Session> gate_session; ///< when the gates answer differently

    test::TestRouteSink sink;

    explicit LegacyRoute(sr::StreamAuthorityWatch::Config cfg = zero_tick_config(),
                         bool wired = true) {
        auto value = std::make_shared<sr::StreamAuthorityApi>();
        value->recheck = [this](const httplib::Request& req, const std::string& principal,
                                const std::vector<sr::ScopeTarget>& targets) {
            std::function<void()> hook;
            sr::StreamRecheck answer;
            {
                std::lock_guard<std::mutex> lk(mu);
                ++rechecks;
                last_principal = principal;
                last_targets = targets;
                last_authorization = req.get_header_value("Authorization");
                hook = on_recheck;
                answer = next;
            }
            if (hook)
                hook();
            return answer;
        };
        value->audit_for_principal =
            [this](const httplib::Request&, const std::string& action, const std::string& result,
                   const sr::StreamClosePrincipal& p, const std::string& target_type,
                   const std::string& target_id, const std::string& detail) {
                std::lock_guard<std::mutex> lk(mu);
                audit_rows.push_back(
                    {action, result, p.id, p.role, p.cls, target_type, target_id, detail});
                return audit_returns;
            };
        value->clock = [this] {
            return std::chrono::steady_clock::time_point{} +
                   std::chrono::milliseconds(now_ms.load());
        };
        value->watch = cfg;
        value->retry_after_min = kRetry;
        value->retry_after_jitter_max = 0ms;
        value->metrics = &metrics;
        api = std::move(value);

        legacy_events::Deps deps;
        deps.event_bus = &bus;
        deps.stream_budget = &budget;
        deps.deny_service_scoped_fn = [](const httplib::Request&, httplib::Response&,
                                         const std::string&, const std::string&, const std::string&,
                                         const std::string&) {
            return false;
        };
        deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response&, const std::string&,
                                    const std::string&) -> authz::FleetReadGate {
            ++fleet_read_calls;
            return authz::FleetReadGate{.admitted = true,
                                        .scope = std::nullopt,
                                        .session = gate_session ? gate_session : session};
        };
        deps.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) {
            return true;
        };
        deps.resolve_session_fn = [this](const httplib::Request&) {
            return session;
        };
        if (wired)
            deps.stream_authority_api = api;
        legacy_events::register_legacy_events_routes(sink, std::move(deps));
    }

    static sr::StreamAuthorityWatch::Config zero_tick_config() {
        sr::StreamAuthorityWatch::Config cfg;
        cfg.tick = 0ms;
        cfg.tick_jitter_max = 0ms;
        cfg.grace = 10'000ms;
        cfg.grace_jitter_max = 0ms;
        cfg.lifetime = 24h;
        cfg.lifetime_jitter_max = 0ms;
        return cfg;
    }

    /// Attach with a bearer header the recheck can read back from the request copy.
    std::unique_ptr<httplib::Response> attach() {
        return sink.Get("/events", {{"Authorization", "Bearer attach-token"}});
    }

    void advance(std::chrono::milliseconds d) { now_ms.fetch_add(d.count()); }
    void script(sr::StreamRecheck r) {
        std::lock_guard<std::mutex> lk(mu);
        next = std::move(r);
    }
    int recheck_count() {
        std::lock_guard<std::mutex> lk(mu);
        return rechecks;
    }
    double closes(const char* reason) {
        return metrics
            .counter(sr::kMetricStreamCloses, {{"surface", "legacy_events"}, {"reason", reason}})
            .value();
    }
    double audit_failed() {
        return metrics.counter(sr::kMetricStreamCloseAuditFailed, {{"surface", "legacy_events"}})
            .value();
    }
};

auth::Session make_session(std::string name, auth::Role role, bool engine = false) {
    auth::Session s;
    s.username = std::move(name);
    s.role = role;
    if (engine)
        s.principal_kind = "engine";
    return s;
}

/// The exact bytes `close_stream` writes: `retry: 2500`, compact JSON with the keys in the
/// sorted order nlohmann emits, no `id:` line. Written out here, not built through
/// `build_close_frame`, so a change to the frame is a change to this test.
std::string close_frame(const std::string& cid, const std::string& reason) {
    // Lifetime and auth_unavailable closes are renewals; the other two end the stream for good.
    const std::string name = reason == "lifetime_expired" || reason == "auth_unavailable"
                                 ? "stream-renew"
                                 : "stream-closed";
    return "event: " + name + "\nretry: 2500\ndata: {\"correlation_id\":\"" + cid +
           "\",\"reason\":\"" + reason +
           "\",\"retry_after_ms\":2500,\"type\":\"" + name + "\"}\n\n";
}

std::string cid_of(const httplib::Response& res) {
    return res.get_header_value("X-Correlation-Id");
}

const std::string kHeartbeat = "event: heartbeat\ndata: \n\n";

} // namespace

// -- the seam at attach ----------------------------------------------------------------------

TEST_CASE("GET /events with an unwired stream authority seam is 503 and takes nothing",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{LegacyRoute::zero_tick_config(), false};
    const auto res = r.sink.Get("/events");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE(body.is_object());
    CHECK(body["error"]["code"] == 503);
    // Refused before the gate, so no fleet-read decision, no lease, no subscription.
    CHECK(r.fleet_read_calls == 0);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
    CHECK_FALSE(res->content_provider_); // not a stream
}

TEST_CASE("GET /events with the seam wired reaches the gate and opens the stream",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    CHECK(r.fleet_read_calls == 2); // Response:Read then Execution:Read
    CHECK(res->status == 200);
    CHECK(res->content_provider_); // a held-open response
    CHECK(r.budget.active() == 1);
    CHECK(r.bus.listener_count() == 1);
    // A server-initiated close ends the body cleanly, so the socket must close with it.
    CHECK(res->get_header_value("Connection") == "close");
    CHECK(res->get_header_value("Cache-Control") == "no-cache");
}

TEST_CASE("the first pass rechecks both reads, in order, for the lease principal, with the "
          "request copy",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    CHECK(r.recheck_count() == 0); // attach asks nothing: the gate just answered
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == kHeartbeat);
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
    REQUIRE(r.recheck_count() == 1);
    CHECK(r.last_principal == "mina");
    REQUIRE(r.last_targets.size() == 2);
    CHECK(r.last_targets[0].securable == "Response");
    CHECK(r.last_targets[0].operation == "Read");
    CHECK(r.last_targets[1].securable == "Execution");
    CHECK(r.last_targets[1].operation == "Read");
    // The recheck reads the credential headers of the stream's own copy of the attach request.
    CHECK(r.last_authorization == "Bearer attach-token");
}

// -- the close protocol ------------------------------------------------------------------------

TEST_CASE("a revoked credential ends the stream with exactly one stream-closed frame and drops "
          "the queued frames",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    // Healthy pass: the frame queued before it is delivered, with the heartbeat.
    r.bus.publish("agent-online", "a1");
    const auto first = test::drive_chunked_provider_once(*res);
    CHECK(first.body == "event: agent-online\ndata: a1\n\n" + kHeartbeat);
    CHECK(first.returned);
    CHECK_FALSE(first.done_called);

    // The credential is revoked; a frame was queued in the same window.
    r.script(revoked());
    r.bus.publish("command-output", "SECRET-after-revoke");
    const auto closed = test::drive_chunked_provider_once(*res);
    CHECK(closed.body == close_frame(cid_of(*res), "credential_revoked"));
    CHECK(closed.body.find("SECRET") == std::string::npos);
    CHECK(closed.returned);
    CHECK(closed.done_called); // a clean chunked terminator, not a truncated body

    CHECK(r.closes("credential_revoked") == 1);
    CHECK(r.audit_failed() == 0);
    REQUIRE(r.audit_rows.size() == 1);
    const auto& row = r.audit_rows[0];
    CHECK(row.action == "events.stream.close");
    CHECK(row.result == "success");
    CHECK(row.principal_id == "mina");
    CHECK(row.principal_role == "admin");
    CHECK(row.principal_cls.empty());
    CHECK(row.target_type.empty());
    CHECK(row.target_id.empty());
    CHECK(row.detail == "reason=credential_revoked cause=credential_revoked cid=" + cid_of(*res) +
                            " role_as_of=attach");
}

TEST_CASE("the frame carries the response's correlation id, no id: line and no execution id",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    CHECK_FALSE(cid_of(*res).empty());
    r.script(revoked());
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.rfind("id:", 0) == std::string::npos);
    CHECK(run.body.find("\nid:") == std::string::npos);
    const auto data = run.body.substr(run.body.find("data: ") + 6);
    const auto j = nlohmann::json::parse(data.substr(0, data.find('\n')));
    CHECK(j["correlation_id"] == cid_of(*res));
    CHECK_FALSE(j.contains("execution_id")); // fleet-wide stream: no execution
}

TEST_CASE("the close row names the attach-time role and class, even for an engine principal",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("engine:triage", auth::Role::user, /*engine=*/true);
    const auto res = r.attach();
    REQUIRE(res);
    r.script(revoked());
    (void)test::drive_chunked_provider_once(*res);
    REQUIRE(r.audit_rows.size() == 1);
    CHECK(r.audit_rows[0].principal_id == "engine:triage");
    CHECK(r.audit_rows[0].principal_role == "user");
    CHECK(r.audit_rows[0].principal_cls == "engine");
}

TEST_CASE("a failing audit sink still closes the stream and counts the failed row",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    r.audit_returns = false;
    const auto res = r.attach();
    REQUIRE(res);
    r.script(revoked());
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == close_frame(cid_of(*res), "credential_revoked"));
    CHECK(run.returned);
    CHECK(run.done_called);
    CHECK(r.audit_rows.size() == 1); // it tried
    CHECK(r.audit_failed() == 1);
    CHECK(r.closes("credential_revoked") == 1);
}

TEST_CASE("a pass after the close is inert: nothing written, audited or counted twice",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    r.script(revoked());
    const auto first = test::drive_chunked_provider_once(*res);
    REQUIRE(first.done_called);
    const int rechecks_at_close = r.recheck_count();

    r.bus.publish("command-output", "late");
    const auto second = test::drive_chunked_provider_once(*res);
    CHECK(second.body.empty());
    CHECK_FALSE(second.returned);
    CHECK_FALSE(second.done_called);
    CHECK(r.recheck_count() == rechecks_at_close); // the recheck is not run again
    CHECK(r.audit_rows.size() == 1);
    CHECK(r.closes("credential_revoked") == 1);
}

TEST_CASE("releasing the response after a close leaves no listener and no lease",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    {
        const auto res = r.attach();
        REQUIRE(res);
        CHECK(r.budget.active() == 1);
        CHECK(r.bus.listener_count() == 1);
        r.script(revoked());
        const auto run = test::drive_chunked_provider_once(*res);
        REQUIRE(run.done_called);
        // The close itself releases nothing: the response's own releaser does.
        CHECK(r.budget.active() == 1);
        CHECK(r.bus.listener_count() == 1);
    }
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
}

// -- the trigger matrix ----------------------------------------------------------------------

TEST_CASE("a scope that becomes engaged, or a read that is refused, on either target closes "
          "authority_changed",
          "[stream][legacy_events][7815]") {
    struct Trigger {
        const char* label;
        std::vector<sr::ScopeRead> scopes;
        const char* cause;
    };
    const std::vector<Trigger> triggers = {
        {"Response:Read engaged", {engaged({"a1"}), top()}, "scope_shrunk"},
        {"Execution:Read engaged", {top(), engaged({"a1"})}, "scope_shrunk"},
        {"Execution:Read engaged empty (deny-all)", {top(), engaged({})}, "scope_shrunk"},
        {"Response:Read forbidden", {answer_only(sr::ScopeAnswer::kForbidden), top()}, "forbidden"},
        {"Execution:Read forbidden",
         {top(), answer_only(sr::ScopeAnswer::kForbidden)},
         "forbidden"},
        {"gate invariant violated",
         {top(), answer_only(sr::ScopeAnswer::kInvariantViolated)},
         "invariant"},
        {"one answer for two reads", {top()}, "invariant"},
    };
    for (const auto& t : triggers) {
        CAPTURE(t.label);
        LegacyRoute r;
        r.session = make_session("mina", auth::Role::admin);
        const auto res = r.attach();
        REQUIRE(res);
        r.script(recheck_of(CredentialCheck::kValid, t.scopes));
        r.bus.publish("command-output", "queued");
        const auto run = test::drive_chunked_provider_once(*res);
        CHECK(run.body == close_frame(cid_of(*res), "authority_changed"));
        CHECK(run.returned);
        CHECK(run.done_called);
        CHECK(r.closes("authority_changed") == 1);
        REQUIRE(r.audit_rows.size() == 1);
        CHECK(r.audit_rows[0].detail == std::string("reason=authority_changed cause=") + t.cause +
                                            " cid=" + cid_of(*res) + " role_as_of=attach");
    }
}

TEST_CASE("an unreadable store rides the grace with the attach-time scope, then closes "
          "auth_unavailable; a recovery clears the spell",
          "[stream][legacy_events][7815]") {
    LegacyRoute r; // grace 10 s, no jitter, measured from the last confirmation
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);

    // Indeterminate (the default StreamRecheck): inside the grace nothing closes, frames flow.
    r.script(sr::StreamRecheck{});
    r.advance(4s);
    r.bus.publish("agent-online", "a1");
    auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == "event: agent-online\ndata: a1\n\n" + kHeartbeat);
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
    CHECK(r.audit_rows.empty());

    // A readable credential with one unreadable scope is the same spell.
    r.script(recheck_of(CredentialCheck::kValid, {top(), answer_only(sr::ScopeAnswer::kDegraded)}));
    r.advance(4s);
    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == kHeartbeat);
    CHECK_FALSE(run.done_called);

    // Recovery: a full confirmation restarts the window.
    r.script(all_valid());
    r.advance(1s);
    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == kHeartbeat);

    // 9 s into the next outage is still inside a fresh 10 s window; 11 s is not.
    r.script(sr::StreamRecheck{});
    r.advance(9s);
    run = test::drive_chunked_provider_once(*res);
    CHECK_FALSE(run.done_called);
    r.advance(2s);
    r.bus.publish("command-output", "queued");
    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == close_frame(cid_of(*res), "auth_unavailable"));
    CHECK(run.done_called);
    CHECK(r.closes("auth_unavailable") == 1);
    REQUIRE(r.audit_rows.size() == 1);
    CHECK(r.audit_rows[0].detail == "reason=auth_unavailable cause=degraded_grace_expired cid=" +
                                        cid_of(*res) + " role_as_of=attach");
}

TEST_CASE("the lifetime cap closes lifetime_expired and writes no audit row",
          "[stream][legacy_events][7815]") {
    auto cfg = LegacyRoute::zero_tick_config();
    cfg.lifetime = 30min;
    LegacyRoute r{cfg};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);

    r.advance(29min);
    auto run = test::drive_chunked_provider_once(*res);
    CHECK_FALSE(run.done_called);

    r.advance(2min);
    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == close_frame(cid_of(*res), "lifetime_expired"));
    CHECK(run.returned);
    CHECK(run.done_called);
    CHECK(
        r.audit_rows.empty()); // counted, not audited (volume; a reconnect writes a subscribe row)
    CHECK(r.audit_failed() == 0);
    CHECK(r.closes("lifetime_expired") == 1);
}

// -- an unresolvable session -------------------------------------------------------------------

TEST_CASE("a session that no longer resolves after admission is refused, never streamed as "
          "anonymous",
          "[stream][legacy_events][7815]") {
    LegacyRoute r; // the gates admit; the resolver returns nothing
    r.gate_session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->content_provider_);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
    CHECK(r.recheck_count() == 0);
}

// -- a client that left ------------------------------------------------------------------------

TEST_CASE("a write that fails because the client left is counted as a disconnect, not a close",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    r.bus.publish("agent-online", "a1");

    httplib::DataSink sink;
    int writes = 0;
    bool done = false;
    sink.write = [&writes](const char*, size_t) {
        ++writes;
        return false; // the peer is gone
    };
    sink.is_writable = [] {
        return true;
    };
    sink.done = [&done] {
        done = true;
    };
    REQUIRE(res->content_provider_);
    const bool returned = res->content_provider_(0, 0, sink);
    CHECK_FALSE(returned);
    CHECK(writes == 1); // stopped at the first failed write
    CHECK_FALSE(done);
    CHECK(r.closes("client_disconnect") == 1);
    CHECK(r.closes("credential_revoked") == 0);
    CHECK(r.audit_rows.empty()); // never audited
}

// -- cadence -----------------------------------------------------------------------------------

TEST_CASE("the recheck runs once per tick, not once per wake", "[stream][legacy_events][7815]") {
    auto cfg = LegacyRoute::zero_tick_config();
    cfg.tick = 10s;
    LegacyRoute r{cfg};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);

    // 100 publishes inside the first tick, drained over several wakes: no recheck yet.
    for (int i = 0; i < 100; ++i)
        r.bus.publish("command-output", std::to_string(i));
    auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.find("event: command-output\ndata: 99\n\n") != std::string::npos);
    for (int i = 0; i < 3; ++i) {
        r.bus.publish("command-output", "more");
        (void)test::drive_chunked_provider_once(*res);
    }
    CHECK(r.recheck_count() == 0);

    // The tick elapses: exactly one recheck, however many wakes follow at that instant.
    r.advance(10s);
    r.bus.publish("command-output", "x");
    (void)test::drive_chunked_provider_once(*res);
    CHECK(r.recheck_count() == 1);
    for (int i = 0; i < 3; ++i) {
        r.bus.publish("command-output", "y");
        (void)test::drive_chunked_provider_once(*res);
    }
    CHECK(r.recheck_count() == 1);
}

TEST_CASE("the provider's wait is shortened to the watch's next check",
          "[stream][legacy_events][7815]") {
    // Driven through the shared provider with a hook that asks for zero: an empty queue returns at
    // once instead of blocking for the 3 s keep-alive tick. The asserted fact is the cap the
    // provider hands the hook (3000 ms); the time bound has a half-second margin under the 3 s a
    // provider that ignored the hook would take.
    auto state = std::make_shared<detail::SseSinkState>();
    detail::SseProviderWatch watch;
    std::chrono::milliseconds seen_cap{-1};
    watch.wait_cap = [&seen_cap](std::chrono::milliseconds cap) {
        seen_cap = cap;
        return std::chrono::milliseconds{0};
    };
    httplib::DataSink sink;
    std::string body;
    sink.write = [&body](const char* d, size_t n) {
        body.append(d, n);
        return true;
    };
    sink.is_writable = [] {
        return true;
    };
    sink.done = [] {
    };
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = detail::sse_content_provider(state, 0, sink, nullptr, &watch);
    const auto took = std::chrono::steady_clock::now() - t0;
    CHECK(ok);
    CHECK(seen_cap == 3000ms);
    CHECK(body == kHeartbeat);
    CHECK(took < 2500ms);
}

// -- locks and races ---------------------------------------------------------------------------

TEST_CASE("a recheck parked in the store does not block a publish on the bus",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);

    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool entered = false;
    bool release = false;
    {
        std::lock_guard<std::mutex> lk(r.mu);
        r.on_recheck = [&] {
            std::unique_lock<std::mutex> lk(gate_mu);
            entered = true;
            gate_cv.notify_all();
            gate_cv.wait(lk, [&] { return release; });
        };
    }
    auto pass =
        std::async(std::launch::async, [&] { return test::drive_chunked_provider_once(*res); });
    {
        std::unique_lock<std::mutex> lk(gate_mu);
        REQUIRE(gate_cv.wait_for(lk, 10s, [&] { return entered; }));
    }
    // The provider is inside the recheck. A publisher takes the bus mutex, then the sink mutex;
    // neither may be held by the recheck.
    auto published = std::async(std::launch::async, [&] { r.bus.publish("agent-online", "a1"); });
    const bool publisher_done = published.wait_for(10s) == std::future_status::ready;
    {
        std::lock_guard<std::mutex> lk(gate_mu);
        release = true;
    }
    gate_cv.notify_all();
    REQUIRE(publisher_done);
    published.get();
    const auto run = pass.get();
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);
}

TEST_CASE("publish racing a close never puts a frame after the close frame; the release leaves "
          "no listener and no lease",
          "[stream][legacy_events][7815]") {
    for (int iteration = 0; iteration < 200; ++iteration) {
        CAPTURE(iteration);
        LegacyRoute r;
        r.session = make_session("mina", auth::Role::admin);
        r.script(revoked());
        {
            const auto res = r.attach();
            REQUIRE(res);
            const std::string cid = cid_of(*res);
            std::atomic<bool> go{false};
            std::thread publisher([&] {
                while (!go.load()) {}
                for (int i = 0; i < 20; ++i)
                    r.bus.publish("command-output", "p" + std::to_string(i));
            });
            go.store(true);
            const auto run = test::drive_chunked_provider_once(*res);
            publisher.join();
            // The decision is taken before any frame is written, so the body is the close frame
            // and nothing else, whatever the publisher got in.
            CHECK(run.body == close_frame(cid, "credential_revoked"));
            CHECK(run.done_called);
            // And a later pass writes nothing, however much the publisher queued meanwhile.
            const auto after = test::drive_chunked_provider_once(*res);
            CHECK(after.body.empty());
            CHECK(r.audit_rows.size() == 1);
            CHECK(r.closes("credential_revoked") == 1);
        }
        CHECK(r.budget.active() == 0);
        CHECK(r.bus.listener_count() == 0);
    }
}

// -- the queue cap, the between-frame check and the lifetime batch --------------------------

namespace {

std::size_t occurrences(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1))
        ++n;
    return n;
}

sr::StreamAuthorityWatch::Config slow_tick_config() {
    auto cfg = LegacyRoute::zero_tick_config();
    cfg.tick = 10s;
    cfg.lifetime = 30min;
    return cfg;
}

} // namespace

TEST_CASE("a reader that stalls loses the oldest legacy frames and is told how many",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{slow_tick_config()};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    for (int i = 0; i < 600; ++i)
        r.bus.publish("command-output", "n" + std::to_string(i));

    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.rfind("event: events-dropped\ndata: {\"type\":\"events-dropped\","
                         "\"dropped_count\":100,",
                         0) == 0);
    CHECK(occurrences(run.body, "event: command-output\n") == 500);
    CHECK(run.body.find("data: n99\n") == std::string::npos);
    CHECK(run.body.find("data: n100\n") != std::string::npos);
    CHECK(run.body.find("data: n599\n") != std::string::npos);
    CHECK(
        r.metrics.counter(sr::kMetricStreamFramesDropped, {{"surface", "legacy_events"}}).value() ==
        100);
}

// The shared provider takes its authority watch explicitly: a new caller cannot get "no recheck"
// by leaving an argument out.
template <class State>
concept provider_without_watch = requires(State state, httplib::DataSink& sink) {
    detail::sse_content_provider(state, std::size_t{0}, sink,
                                 static_cast<const detail::StreamBudget*>(nullptr));
};
static_assert(!provider_without_watch<std::shared_ptr<detail::SseSinkState>>);

TEST_CASE("a recheck that falls due between two frames stops the batch and can end the stream",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{slow_tick_config()};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    for (const char* d : {"one", "two", "three"})
        r.bus.publish("command-output", d);

    // The first write takes longer than the tick, and the credential is revoked meanwhile.
    auto run = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1) {
            r.script(revoked());
            r.advance(11s);
        }
    });
    CHECK(run.body == "event: command-output\ndata: one\n\n");
    CHECK(run.returned);
    CHECK_FALSE(run.done_called);

    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == close_frame(cid_of(*res), "credential_revoked"));
    CHECK(run.done_called);
}

TEST_CASE("a batch cut short by a recheck that passes is finished, in order, on the next pass",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{slow_tick_config()};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    for (const char* d : {"one", "two", "three"})
        r.bus.publish("command-output", d);

    auto run = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1) {
            r.advance(11s);
            r.bus.publish("command-output", "four");
        }
    });
    CHECK(run.body == "event: command-output\ndata: one\n\n");

    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == "event: command-output\ndata: two\n\n"
                      "event: command-output\ndata: three\n\n"
                      "event: command-output\ndata: four\n\n" +
                          kHeartbeat);
}

TEST_CASE("a lifetime close writes the frames it had taken before the renew frame",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{slow_tick_config()};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    r.advance(31min);
    r.bus.publish("command-output", "one");
    r.bus.publish("command-output", "two");

    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == "event: command-output\ndata: one\n\n"
                      "event: command-output\ndata: two\n\n" +
                          close_frame(cid_of(*res), "lifetime_expired"));
    CHECK(run.done_called);
}

TEST_CASE("what a lifetime close cannot write before a recheck is due is reported as dropped",
          "[stream][legacy_events][7815]") {
    LegacyRoute r{slow_tick_config()};
    r.session = make_session("mina", auth::Role::admin);
    const auto res = r.attach();
    REQUIRE(res);
    r.advance(31min);
    for (const char* d : {"one", "two", "three"})
        r.bus.publish("command-output", d);

    const auto run = test::drive_chunked_provider_with_hook(*res, [&](int n) {
        if (n == 1)
            r.advance(11s);
    });
    CHECK(run.body == "event: command-output\ndata: one\n\n"
                      "event: events-dropped\ndata: {\"type\":\"events-dropped\","
                      "\"dropped_count\":2,"
                      "\"reason\":\"stream renewed before these events were written\"}\n\n" +
                          close_frame(cid_of(*res), "lifetime_expired"));
    CHECK(run.done_called);
}

TEST_CASE("UnwindGuard runs on unwind and not after dismiss", "[stream][legacy_events][7815]") {
    int ran = 0;
    try {
        detail::UnwindGuard guard{[&ran]() noexcept { ++ran; }};
        throw std::runtime_error("releaser installation failed");
    } catch (const std::runtime_error&) {}
    CHECK(ran == 1);
    {
        detail::UnwindGuard guard{[&ran]() noexcept { ++ran; }};
        guard.dismiss();
    }
    CHECK(ran == 1);
}

// -- the production recheck under this route -----------------------------------------------

namespace {

/// GET /events wired as server.cpp wires it: the rig's one real AuthRoutes for the fleet-read
/// gate, the resolver and the stream authority seam, with a clock the test moves.
struct RealLegacyRoute {
    yuzu::test::ExecutionOwnerRig& r;
    detail::EventBus bus;
    detail::StreamBudget budget{detail::StreamBudget::Config{}};
    yuzu::MetricsRegistry metrics;
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    /// Runs after each admission the gate answered, with the 1-based call number.
    std::function<void(int)> after_gate;
    int gate_calls = 0;
    test::TestRouteSink sink;

    explicit RealLegacyRoute(yuzu::test::ExecutionOwnerRig& rig) : r(rig) {
        // The route gates on Response:Read as well as the rig's Execution:Read.
        REQUIRE(r.rbac.set_permission({"ExecutionReader5557", "Response", "Read", "allow"})
                    .has_value());
        sr::StreamAuthorityWatch::Config cfg;
        cfg.tick_jitter_max = 0ms;
        cfg.grace_jitter_max = 0ms;
        legacy_events::Deps deps;
        deps.event_bus = &bus;
        deps.stream_budget = &budget;
        deps.deny_service_scoped_fn = [](const httplib::Request&, httplib::Response&,
                                         const std::string&, const std::string&, const std::string&,
                                         const std::string&) {
            return false;
        };
        deps.fleet_read_fn =
            [this, gate = r.fleet_read_fn()](const httplib::Request& req, httplib::Response& res,
                                             const std::string& type, const std::string& op) {
                auto answer = gate(req, res, type, op);
                if (after_gate)
                    after_gate(++gate_calls);
                return answer;
            };
        deps.audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) {
            return true;
        };
        deps.resolve_session_fn = r.resolve_session_fn();
        deps.audit_as_session_fn = r.auth->audit_as_session_fn(); // as server.cpp wires it
        deps.stream_authority_api = sr::make_stream_authority_api(
            sr::recheck_via_auth_routes(*r.auth), sr::principal_audit_via_auth_routes(*r.auth),
            &metrics, [this] { return now; }, cfg);
        legacy_events::register_legacy_events_routes(sink, std::move(deps));
    }
};

} // namespace

TEST_CASE("the legacy stream on the production recheck stays open while the token lives and "
          "closes when it is revoked",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    const auto res = r.sink.Get("/events", yuzu::test::ExecutionOwnerRig::bearer(rig.creds.mina));
    REQUIRE(res);
    REQUIRE(res->status == 200);

    r.now += 11s;
    r.bus.publish("command-output", "still-authorised");
    auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body == "event: command-output\ndata: still-authorised\n\n" + kHeartbeat);
    CHECK_FALSE(run.done_called);

    rig.revoke_token(rig.creds.mina);
    r.now += 11s;
    r.bus.publish("command-output", "after-revoke");
    run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.find("\"reason\":\"credential_revoked\"") != std::string::npos);
    CHECK(run.body.find("after-revoke") == std::string::npos);
    CHECK(run.done_called);
}

TEST_CASE("a sign-out between the gate and the resolver refuses the legacy attach",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    const auto cookie = rig.cookie_session("mina");
    r.after_gate = [&](int n) {
        if (n == 2) // after the second admission, before the route asks who this is
            rig.sign_out(cookie);
    };
    const auto res = r.sink.Get("/events", yuzu::test::ExecutionOwnerRig::cookie(cookie));
    REQUIRE(res);
    CHECK(r.gate_calls == 2);
    CHECK(res->status == 503);
    CHECK_FALSE(res->content_provider_);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
    CHECK(rig.audit("events.stream.close").empty());
}

TEST_CASE("a stopping server ends the legacy stream with no frame, recheck or audit row",
          "[stream][legacy_events][7815]") {
    LegacyRoute r;
    r.session = make_session("mina", auth::Role::admin);
    {
        const auto res = r.attach();
        REQUIRE(res);
        r.bus.publish("command-output", "queued");
        r.budget.begin_closing();
        const auto run = test::drive_chunked_provider_once(*res);
        CHECK_FALSE(run.returned);
        CHECK(run.body.empty());
        CHECK_FALSE(run.done_called);
        CHECK(r.recheck_count() == 0);
        CHECK(r.audit_rows.empty());
    }
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
}

// -- one credential for the whole attach ----------------------------------------------------

TEST_CASE("the legacy stream refuses an attach whose credential dies between any two lookups",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    const auto second =
        GENERATE(std::string{"same user"}, std::string{"other user"}, std::string{"second token"});
    // 1 = between the two gates, 2 = between the second gate and the resolver.
    const int after = GENERATE(1, 2);
    // Pinned: the request's own state. With the pin lifted, the route's own comparison is what
    // refuses. Pinned and ended between the gates, the second gate finds no session (401).
    const bool pinned = GENERATE(true, false);
    CAPTURE(second, after, pinned);
    auto both = rig.two_credentials(second);
    {
        const auto whole = r.sink.Get("/events", both.headers); // both alive: admitted
        REQUIRE(whole);
        CHECK(whole->status == 200);
    }
    r.gate_calls = 0;
    r.after_gate = [&](int n) {
        if (n == after) {
            both.end_first();
            if (!pinned)
                request_pin::end_request();
        }
    };
    const auto res = r.sink.Get("/events", both.headers);
    REQUIRE(res);
    CHECK(res->status == (pinned && after == 1 ? 401 : 503));
    CHECK_FALSE(res->content_provider_);
    CHECK(r.budget.active() == 0);
    CHECK(r.bus.listener_count() == 0);
}

TEST_CASE("the legacy stream refuses an admit that reports no session",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    rig.on_admit = [](authz::FleetReadGate& gate) {
        gate.session.reset();
    };
    const auto res = r.sink.Get("/events", yuzu::test::ExecutionOwnerRig::bearer(rig.creds.mina));
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(res->content_provider_);
    CHECK(r.budget.active() == 0);
}

TEST_CASE("the legacy stream rechecks only the credential it was admitted on",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    const auto second = GENERATE(std::string{"same user"}, std::string{"second token"});
    CAPTURE(second);
    auto both = rig.two_credentials(second);
    const auto res = r.sink.Get("/events", both.headers);
    REQUIRE(res);
    REQUIRE(res->status == 200);

    both.end_first();
    r.now += 11s;
    r.bus.publish("command-output", "after-end");
    const auto run = test::drive_chunked_provider_once(*res);
    CHECK(run.body.find("\"reason\":\"credential_revoked\"") != std::string::npos);
    CHECK(run.body.find("after-end") == std::string::npos);
    CHECK(run.done_called);
}

TEST_CASE("the legacy scoped refusal row names the admitted session",
          "[pg][stream][legacy_events][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::test::ExecutionOwnerRig rig{db.dsn()};
    RealLegacyRoute r{rig};
    // bob's grant is management-group scoped; mina's token sits behind his cookie.
    const auto cookie = rig.cookie_session("bob");
    auto headers = yuzu::test::ExecutionOwnerRig::cookie(cookie);
    headers["Authorization"] = "Bearer " + rig.creds.mina;
    r.after_gate = [&](int) {
        rig.sign_out(cookie);
    }; // before the route writes its row
    const auto res = r.sink.Get("/events", headers);
    REQUIRE(res);
    CHECK(res->status == 403);

    AuditQuery q;
    q.action = "events.stream.access_denied";
    const auto rows = rig.audit_store.query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().principal == "bob");
}

TEST_CASE("credential_id tells apart every part of a credential and ignores role",
          "[stream][legacy_events][7815]") {
    using yuzu::server::stream_attach::same_credential;
    const auto base = make_session("mina", auth::Role::admin);
    auto changed = base;
    changed.role = auth::Role::user;
    CHECK(same_credential(base, changed));

    for (std::string auth::Session::* field :
         {&auth::Session::username, &auth::Session::auth_source, &auth::Session::api_token_id,
          &auth::Session::mcp_tier, &auth::Session::token_scope_service,
          &auth::Session::principal_kind}) {
        auto other = base;
        other.*field += "x";
        CHECK_FALSE(same_credential(base, other));
    }
    // Length-prefixed: moving a character across two fields is still a different credential.
    auto left = base;
    auto right = base;
    left.mcp_tier = "ab";
    left.token_scope_service = "c";
    right.mcp_tier = "a";
    right.token_scope_service = "bc";
    CHECK_FALSE(same_credential(left, right));
}
