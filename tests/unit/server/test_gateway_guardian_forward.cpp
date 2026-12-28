/**
 * test_gateway_guardian_forward.cpp - what ForwardGuardianMessage ANSWERS, per class of frame.
 *
 * The gateway treats `acknowledged=false` as a counted retry, so the server answers it ONLY for a
 * fault no device can cause (a store or pool failure, no store wired). Everything else, including
 * a frame a device can make unstorable (an event-id collision, an embedded NUL, a mislabelled
 * frame), is acknowledged: otherwise a device could keep the gateway retrying it. The status is
 * always OK (never INVALID_ARGUMENT, never an error status), and every answer is counted on
 * `yuzu_server_guardian_forward_answers_total{result}`.
 *
 * The handler is called directly with a null ServerContext, as test_gateway_peer_guard.cpp does.
 */

#include "gateway_service_impl.hpp"

#include "agent_registry.hpp"
#include "event_bus.hpp"
#include "guaranteed_state_store.hpp"
#include "guardian_ingest.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "guaranteed_state.pb.h"
#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auto_approve.hpp>

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>

using namespace yuzu::server;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::EventBus;
using yuzu::server::detail::GatewayUpstreamServiceImpl;
using yuzu::server::detail::kGuardianEventsRejectedMetric;
using yuzu::server::detail::kGuardianForwardAnswersMetric;
using yuzu::server::pg::PgPool;
namespace gw = ::yuzu::gateway::v1;
namespace gpb = ::yuzu::guardian::v1;
namespace apb = ::yuzu::agent::v1;
namespace pg = yuzu::server::pg;

namespace {

yuzu::test::PgTestTemplate forward_tpl{"guardianstate", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    GuaranteedStateStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("guardianstate template: store failed to migrate");
}};

gw::ForwardGuardianRequest make_request(const std::string& agent, const std::string& event_id,
                                        const std::string& detected = "stopped",
                                        const std::string& rule_id = "rule-fwd",
                                        const std::string& event_type = "service.stopped") {
    gpb::GuaranteedStateEvent ev;
    ev.set_event_id(event_id);
    ev.set_rule_id(rule_id);
    ev.set_event_type(event_type);
    ev.set_severity("high");
    ev.set_detected_value(detected);
    ev.set_expected_value("running");
    ev.mutable_timestamp()->set_seconds(1718000000);
    gw::ForwardGuardianRequest req;
    req.set_agent_id(agent);
    auto* r = req.mutable_response();
    r->set_plugin("__guard__");
    r->set_action("event");
    r->set_payload(ev.SerializeAsString());
    return req;
}

void exec_sql(const std::string& dsn, const std::string& sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

GuaranteedStateRuleRow make_rule(const std::string& rule_id) {
    GuaranteedStateRuleRow r;
    r.rule_id = rule_id;
    r.name = "guard-" + rule_id;
    r.yaml_source = "apiVersion: yuzu.io/v1alpha1\nkind: GuaranteedStateRule\n";
    r.version = 1;
    r.enabled = true;
    r.enforcement_mode = "enforce";
    r.severity = "high";
    r.os_target = "windows";
    r.scope_expr = "tag:workstations";
    r.created_at = "2026-04-19T12:00:00Z";
    r.updated_at = "2026-04-19T12:00:00Z";
    r.created_by = "alice";
    r.updated_by = "alice";
    return r;
}

struct Harness {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    yuzu::server::auth::AuthManager auth_mgr;
    yuzu::server::auth::AutoApproveEngine auto_approve;
    GatewayUpstreamServiceImpl svc{registry, bus, auth_mgr, auto_approve, &metrics};

    Harness() {
        detail::preseed_guardian_forward_answers_metric(metrics);
        detail::preseed_guardian_events_rejected_metric(metrics);
    }

    // Calls the handler and returns {status ok, acknowledged}. Always with a null context.
    std::pair<bool, bool> forward(const gw::ForwardGuardianRequest& req) {
        gw::ForwardGuardianAck ack;
        const grpc::Status s = svc.ForwardGuardianMessage(nullptr, &req, &ack);
        return {s.ok() && s.error_code() == grpc::StatusCode::OK, ack.acknowledged()};
    }
    double answers(const char* result) {
        return metrics.counter(kGuardianForwardAnswersMetric, {{"result", result}}).value();
    }
    double rejected(const char* reason) {
        return metrics.counter(kGuardianEventsRejectedMetric, {{"reason", reason}}).value();
    }
};

} // namespace

TEST_CASE("ForwardGuardianMessage: the answer counter series are pre-seeded at 0",
          "[guardian][gateway][forward][answers]") {
    // A FRESH registry, and only the preseed functions: `counter()` is get-or-create, so reading a
    // series (or a Harness that preseeds) could never tell a missing pre-seed from a present one.
    // The serialised text can: a series that was never created is absent from it.
    yuzu::MetricsRegistry metrics;
    detail::preseed_guardian_forward_answers_metric(metrics);
    detail::preseed_guardian_events_rejected_metric(metrics);
    const std::string text = metrics.serialize();
    for (const char* a : yuzu::server::detail::kGuardianForwardAnswers) {
        INFO(a);
        CHECK(text.find(std::string(kGuardianForwardAnswersMetric) + "{result=\"" + a +
                        "\"} 0\n") != std::string::npos);
    }
    for (const char* r : yuzu::server::detail::kGuardianRejectReasons) {
        INFO(r);
        CHECK(text.find(std::string(kGuardianEventsRejectedMetric) + "{reason=\"" + r +
                        "\"} 0\n") != std::string::npos);
    }
    CHECK(std::size(yuzu::server::detail::kGuardianForwardAnswers) == 4);
    CHECK(std::size(yuzu::server::detail::kGuardianRejectReasons) == 4);
}

TEST_CASE("ForwardGuardianMessage: with no store wired the answer is acknowledged=false",
          "[guardian][gateway][forward][answers]") {
    Harness h; // guaranteed_state_store_ is never set
    const auto [ok, acked] = h.forward(make_request("agent-A", "e1"));
    CHECK(ok);
    CHECK_FALSE(acked);
    CHECK(h.answers("unacknowledged_no_store") == 1.0);
    CHECK(h.answers("acknowledged") == 0.0);
}

TEST_CASE("ForwardGuardianMessage: a mislabelled frame is acknowledged and never ingested",
          "[pg][guardian][gateway][forward][answers]") {
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    Harness h;
    h.svc.set_guaranteed_state_store(&store);

    SECTION("another plugin") {
        auto req = make_request("agent-A", "e1");
        req.mutable_response()->set_plugin("not-guard");
        const auto [ok, acked] = h.forward(req);
        CHECK(ok);
        CHECK(acked);
    }
    SECTION("a solicited reply (command_id set)") {
        auto req = make_request("agent-A", "e1");
        req.mutable_response()->set_command_id("cmd-1");
        const auto [ok, acked] = h.forward(req);
        CHECK(ok);
        CHECK(acked);
    }
    CHECK(h.answers("acknowledged_refused") == 1.0);
    CHECK(h.answers("acknowledged") == 0.0);
    CHECK(store.event_count() == 0); // never reached the store
}

TEST_CASE("ForwardGuardianMessage: every class of frame answers as ruled",
          "[pg][guardian][gateway][forward][answers]") {
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    Harness h;
    h.svc.set_guaranteed_state_store(&store);

    SECTION("a first delivery and its redelivery: acknowledged") {
        const auto req = make_request("agent-A", "e1");
        auto [ok1, ack1] = h.forward(req);
        CHECK(ok1);
        CHECK(ack1);
        auto [ok2, ack2] = h.forward(req);
        CHECK(ok2);
        CHECK(ack2);
        CHECK(h.answers("acknowledged") == 2.0);
        CHECK(h.answers("acknowledged_refused") == 0.0);
        CHECK(store.event_count() == 1);
        CHECK(store.events_redelivered_total() == 1);
    }
    SECTION("an event-id collision with different fields: acknowledged (ruling 123), counted once") {
        REQUIRE(h.forward(make_request("agent-A", "e1", "stopped")).second);
        const auto [ok, acked] = h.forward(make_request("agent-A", "e1", "a different value"));
        CHECK(ok);
        CHECK(acked);
        CHECK(h.answers("acknowledged") == 1.0);
        CHECK(h.answers("acknowledged_refused") == 1.0);
        CHECK(store.events_dropped_total() == 1);
        CHECK(store.event_count() == 1);
    }
    SECTION("an embedded NUL (permanent): acknowledged, counted as a rejection, not an ingest error") {
        const auto [ok, acked] = h.forward(make_request("agent-A", "e-nul", std::string("a\0b", 3)));
        CHECK(ok);
        CHECK(acked);
        CHECK(h.answers("acknowledged_refused") == 1.0);
        CHECK(h.rejected("permanent_store_error") == 1.0);
        CHECK(store.events_ingest_errors_total() == 0);
        CHECK(store.event_count() == 0);
    }
    SECTION("an unparseable payload: acknowledged and counted") {
        auto req = make_request("agent-A", "e1");
        req.mutable_response()->set_payload(
            std::string("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", 11));
        const auto [ok, acked] = h.forward(req);
        CHECK(ok);
        CHECK(acked);
        CHECK(h.answers("acknowledged_refused") == 1.0);
        CHECK(h.rejected("unparseable") == 1.0);
    }
    SECTION("an empty rule id: acknowledged and counted") {
        const auto [ok, acked] = h.forward(make_request("agent-A", "e1", "stopped", ""));
        CHECK(ok);
        CHECK(acked);
        CHECK(h.answers("acknowledged_refused") == 1.0);
        CHECK(h.rejected("empty_rule_id") == 1.0);
    }
    SECTION("a non-event action: acknowledged and counted") {
        auto req = make_request("agent-A", "e1");
        req.mutable_response()->set_action("status");
        const auto [ok, acked] = h.forward(req);
        CHECK(ok);
        CHECK(acked);
        CHECK(h.answers("acknowledged_refused") == 1.0);
        CHECK(h.rejected("not_event_action") == 1.0);
    }
}

TEST_CASE("ForwardGuardianMessage: a store fault is acknowledged=false and a retry then stores once",
          "[pg][guardian][gateway][forward][answers][retry]") {
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    Harness h;
    h.svc.set_guaranteed_state_store(&store);
    const auto req = make_request("agent-A", "e-retry");

    std::atomic<int> reached{0};
    store.set_pre_commit_hook_for_test([&](void* conn) {
        reached.fetch_add(1);
        const pg::PgResult aborted{PQexec(static_cast<PGconn*>(conn), "SELECT 1/0")};
    });
    const auto [ok1, ack1] = h.forward(req);
    REQUIRE(reached.load() == 1); // the abort path was taken
    CHECK(ok1);                   // OK status, never an error status
    CHECK_FALSE(ack1);
    CHECK(h.answers("unacknowledged_store_fault") == 1.0);
    CHECK(store.events_ingest_errors_total() == 1);
    CHECK(store.event_count() == 0);

    // The cause is gone: the gateway's re-send of the SAME frame is stored, once.
    store.set_pre_commit_hook_for_test(nullptr);
    const auto [ok2, ack2] = h.forward(req);
    CHECK(ok2);
    CHECK(ack2);
    CHECK(store.event_count() == 1);
    const auto [ok3, ack3] = h.forward(req); // and a further re-send is a redelivery
    CHECK(ok3);
    CHECK(ack3);
    CHECK(store.event_count() == 1);
    CHECK(store.events_redelivered_total() == 1);
    CHECK(h.answers("acknowledged") == 2.0);
    CHECK(h.answers("unacknowledged_store_fault") == 1.0);
    // A store fault is no refusal of the report: no reason counter moves, on the fault or after it.
    for (const char* r : yuzu::server::detail::kGuardianRejectReasons) {
        INFO(r);
        CHECK(h.rejected(r) == 0.0);
    }
}

TEST_CASE("ForwardGuardianMessage: a pool wait that times out is acknowledged=false",
          "[pg][guardian][gateway][forward][answers][retry]") {
    // Pool exhaustion (the store waits kIngestTimeout, 500 ms, for a connection) is a fault no
    // single device causes: the gateway keeps one send in flight per agent, so it answers false.
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    Harness h;
    h.svc.set_guaranteed_state_store(&store);
    const auto req = make_request("agent-A", "e-pool");
    {
        auto held = pool.acquire(); // the only connection
        REQUIRE(held);
        REQUIRE(pool.in_use() == 1);
        const auto [ok, acked] = h.forward(req);
        CHECK(ok);
        CHECK_FALSE(acked);
    }
    CHECK(h.answers("unacknowledged_store_fault") == 1.0);
    CHECK(h.answers("acknowledged") == 0.0);
    CHECK(store.events_ingest_errors_total() == 1);
    CHECK(store.event_count() == 0);

    // The connection is back: the gateway's re-send of the same frame is stored.
    const auto [ok2, acked2] = h.forward(req);
    CHECK(ok2);
    CHECK(acked2);
    CHECK(store.event_count() == 1);
    CHECK(h.answers("acknowledged") == 1.0);
    CHECK(h.answers("unacknowledged_store_fault") == 1.0);
}

TEST_CASE("ForwardGuardianMessage: a fault in the repair of a stored event is acknowledged (N2)",
          "[pg][guardian][gateway][forward][answers][repair]") {
    // Owner decision N2: a Repair-branch fault leaves the event STORED, so the answer is
    // acknowledged (a re-send could do no better), while the fault still counts as an ingest error.
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    REQUIRE(store.create_rule(make_rule("rule-fwd")));
    Harness h;
    h.svc.set_guaranteed_state_store(&store);
    const auto req = make_request("agent-A", "e-repair", "stopped", "rule-fwd", "drift.detected");

    // First delivery: the census write fails, so the event is stored with pending evidence.
    exec_sql(db.dsn(), "CREATE FUNCTION guaranteed_state_store.yuzu_test_fwd_fail() RETURNS trigger "
                       "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced census failure' "
                       "USING ERRCODE = 'XX000'; END $$");
    exec_sql(db.dsn(), "CREATE TRIGGER yuzu_test_fwd_fail BEFORE INSERT OR UPDATE ON "
                       "guaranteed_state_store.guardian_agent_rule_status FOR EACH ROW EXECUTE "
                       "FUNCTION guaranteed_state_store.yuzu_test_fwd_fail()");
    REQUIRE(h.forward(req).second);
    REQUIRE(store.event_count() == 1);
    CHECK(store.events_ingest_errors_total() == 0); // the failed census write is no ingest error
    exec_sql(db.dsn(), "DROP TRIGGER yuzu_test_fwd_fail ON "
                       "guaranteed_state_store.guardian_agent_rule_status");

    // The re-send reaches the Repair branch, whose commit is aborted.
    std::atomic<int> reached{0};
    store.set_pre_commit_hook_for_test([&](void* conn) {
        reached.fetch_add(1);
        const pg::PgResult aborted{PQexec(static_cast<PGconn*>(conn), "SELECT 1/0")};
    });
    const auto [ok, acked] = h.forward(req);
    store.set_pre_commit_hook_for_test(nullptr);
    REQUIRE(reached.load() == 1); // the Repair abort path was taken
    CHECK(ok);
    CHECK(acked);
    CHECK(h.answers("unacknowledged_store_fault") == 0.0);
    CHECK(h.answers("acknowledged") == 2.0);
    CHECK(store.events_ingest_errors_total() == 1); // still a real store fault, counted
    CHECK(store.event_count() == 1);
}

TEST_CASE("ForwardGuardianMessage: without a metrics registry the answer is unchanged",
          "[pg][guardian][gateway][forward][answers]") {
    // `metrics_` is null when the server wires none: the answer and status must not depend on it.
    YUZU_REQUIRE_PG_DB_TPL(db, forward_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    GuaranteedStateStore store(pool);
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry unused;
    EventBus bus;
    AgentRegistry registry{bus, unused};
    yuzu::server::auth::AuthManager auth_mgr;
    yuzu::server::auth::AutoApproveEngine auto_approve;
    GatewayUpstreamServiceImpl svc{registry, bus, auth_mgr, auto_approve, nullptr};
    const auto call = [&](const gw::ForwardGuardianRequest& req) {
        gw::ForwardGuardianAck ack;
        const grpc::Status s = svc.ForwardGuardianMessage(nullptr, &req, &ack);
        return std::pair{s.ok(), ack.acknowledged()};
    };

    SECTION("no store wired") {
        const auto [ok, acked] = call(make_request("agent-A", "e1"));
        CHECK(ok);
        CHECK_FALSE(acked);
    }
    SECTION("a stored report, a refused report and a store fault") {
        svc.set_guaranteed_state_store(&store);
        const auto stored = call(make_request("agent-A", "e1"));
        CHECK(stored.first);
        CHECK(stored.second);
        auto refused = make_request("agent-A", "e2");
        refused.mutable_response()->set_action("status");
        const auto r = call(refused);
        CHECK(r.first);
        CHECK(r.second);
        store.set_pre_commit_hook_for_test([](void* conn) {
            const pg::PgResult aborted{PQexec(static_cast<PGconn*>(conn), "SELECT 1/0")};
        });
        const auto f = call(make_request("agent-A", "e3"));
        store.set_pre_commit_hook_for_test(nullptr);
        CHECK(f.first);
        CHECK_FALSE(f.second);
    }
}
