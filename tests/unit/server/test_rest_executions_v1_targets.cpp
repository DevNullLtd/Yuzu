/**
 * test_rest_executions_v1_targets.cpp -- HTTP-level coverage of
 * GET /api/v1/executions/{id}/targets: the per-target list of one run, including devices
 * dispatch never reached (offline, not_sent, withheld, quarantined), which have a target row and
 * no agent_exec_status row.
 *
 * Same pattern as test_rest_executions_v1_twins.cpp: register RestApiV1 against an in-process
 * TestRouteSink and dispatch synthesised requests into the captured handler. The gate is the
 * harness's fake fleet-read gate (the real-gate rig drives the same decision elsewhere); what is
 * under test here is the route's own order: owner key, query validation, admission, the single
 * 404, the 503 paths, the paging fields and the audit.
 */

#include "execution_model.hpp"
#include "execution_tracker.hpp"
#include "rest_api_v1.hpp"
#include "test_execution_tracker_pg_helper.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>
#include <catch2/catch_test_macros.hpp>

#include <httplib.h>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include "../test_helpers.hpp"

#include <algorithm>
#include <cctype>
#include <memory>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

struct AuditRecord {
    std::string action, result, target_type, target_id, detail;
};

struct TargetsHarness {
    yuzu::MetricsRegistry metrics;
    yuzu::server::test::TestRouteSink sink;
    std::unique_ptr<ExecutionTracker> execution_tracker;

    bool perm_grant{true};
    authz::VisibleSet fleet_read_scope{std::nullopt}; // nullopt = unrestricted
    std::string session_username{"tester"};
    std::string session_service_scope; // non-empty = a service-scoped credential
    std::vector<AuditRecord> audit_log;
    std::string audit_fail_action;
    // Every (securable, operation) the fleet-read gate was asked for, so a test can pin the pair.
    std::vector<std::pair<std::string, std::string>> gate_calls;

    RestApiV1 api;

    explicit TargetsHarness(PgPool& pool, bool wire_tracker = true, bool wire_fleet_read = true) {
        execution_tracker = std::make_unique<ExecutionTracker>(pool);
        REQUIRE(execution_tracker->is_open());

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = session_username;
            s.token_scope_service = session_service_scope;
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) -> bool {
            if (!perm_grant) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                    const std::string& securable,
                                    const std::string& operation) -> authz::FleetReadGate {
            gate_calls.emplace_back(securable, operation);
            if (!perm_grant) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return {false, authz::deny_all()};
            }
            return {true, fleet_read_scope};
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& ti,
                               const std::string& d) -> bool {
            audit_log.push_back({a, r, tt, ti, d});
            return a != audit_fail_action;
        };

        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr,
                            /*mgmt_store=*/nullptr,
                            /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr,
                            wire_tracker ? execution_tracker.get() : nullptr,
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
                            /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr,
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
                            /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr,
                            /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{},
                            /*fleet_read_fn=*/wire_fleet_read
                                ? RestApiV1::FleetReadFn(std::move(fleet_read_fn))
                                : RestApiV1::FleetReadFn{});
    }

    ~TargetsHarness() { execution_tracker.reset(); }

    /// A run dispatched by `dispatched_by` whose recorded target list is `targets`. It carries a
    /// scope expression and parameter values, which the route must never serve.
    std::string make_run(const std::string& dispatched_by,
                         const std::vector<DispatchTarget>& targets, bool connected_only = false) {
        Execution e;
        e.definition_id = "def-targets";
        e.scope_expression = "SECRET-SCOPE-EXPRESSION";
        e.parameter_values = R"({"k":"SECRET-PARAMETER-VALUE"})";
        e.dispatched_by = dispatched_by;
        e.status = "running";
        auto id = execution_tracker->create_execution(e);
        REQUIRE(id.has_value());
        REQUIRE(execution_tracker->record_dispatch_targets(*id, targets, connected_only));
        return *id;
    }

    nlohmann::json get_json(const std::string& path, int expect_status = 200) {
        auto res = sink.Get(path);
        REQUIRE(res);
        INFO(res->body);
        REQUIRE(res->status == expect_status);
        return nlohmann::json::parse(res->body);
    }
};

std::vector<std::string> agent_ids(const nlohmann::json& body) {
    std::vector<std::string> ids;
    for (const auto& t : body["data"]["targets"])
        ids.push_back(t["agent_id"].get<std::string>());
    return ids;
}

authz::VisibleSet visible(std::initializer_list<const char*> ids) {
    return authz::VisibleSet{std::unordered_set<std::string>(ids.begin(), ids.end())};
}

// The 404 body with its per-request correlation id removed, for byte comparison.
std::string stable_404(const std::string& body) {
    auto j = nlohmann::json::parse(body);
    j["error"].erase("correlation_id");
    return j.dump();
}

// Percent-encodes every byte but unreserved ASCII, so a cursor that is empty or holds a control
// byte travels as a client would send it.
std::string percent_encode(const std::string& s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[c >> 4];
            out += kHex[c & 0x0F];
        }
    }
    return out;
}

bool audited(const TargetsHarness& h, const std::string& action, const std::string& result) {
    return std::any_of(h.audit_log.begin(), h.audit_log.end(), [&](const AuditRecord& r) {
        return r.action == action && r.result == result;
    });
}

} // namespace

TEST_CASE("GET /api/v1/executions/:id/targets: an unrestricted caller sees every disposition",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"d-contacted", TargetDisposition::Contacted},
                                          {"a-offline", TargetDisposition::Offline},
                                          {"b-not-sent", TargetDisposition::NotSent},
                                          {"e-withheld", TargetDisposition::Withheld},
                                          {"c-quarantined", TargetDisposition::Quarantined}});

    const auto body = h.get_json("/api/v1/executions/" + id + "/targets");
    CHECK(agent_ids(body) == std::vector<std::string>{"a-offline", "b-not-sent", "c-quarantined",
                                                      "d-contacted", "e-withheld"});
    const auto& rows = body["data"]["targets"];
    CHECK(rows[0]["disposition"] == "offline");
    CHECK(rows[1]["disposition"] == "not_sent");
    CHECK(rows[2]["disposition"] == "quarantined"); // a contained device is listed, never missing
    CHECK(rows[3]["disposition"] == "contacted");
    CHECK(rows[4]["disposition"] == "withheld");
    CHECK(body["data"]["execution_id"] == id);
    CHECK(body["data"]["population"] == "listed");
    CHECK(body["data"]["targets_state"] == "recorded");
    CHECK(body["data"]["targets_incomplete"] == false);
    CHECK(body["data"]["has_more"] == false);
    CHECK(body["data"]["next_cursor"] == "");

    // A broadcast or filter dispatch sees connected devices only, and says so on every answer.
    const auto connected = h.make_run("tester", {{"a", TargetDisposition::Contacted}},
                                      /*connected_only=*/true);
    CHECK(h.get_json("/api/v1/executions/" + connected + "/targets")["data"]["population"] ==
          "connected_only");
}

TEST_CASE("GET /api/v1/executions/:id/targets: filters narrow the list and unknown tokens are a "
          "400 naming the valid ones",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a", TargetDisposition::Contacted},
                                          {"b", TargetDisposition::Contacted},
                                          {"c", TargetDisposition::Offline},
                                          {"d", TargetDisposition::NotSent}});
    AgentExecStatus s;
    s.agent_id = "a";
    s.status = "success";
    s.completed_at = 1;
    REQUIRE(h.execution_tracker->update_agent_status(id, s));
    const std::string base = "/api/v1/executions/" + id + "/targets";

    CHECK(agent_ids(h.get_json(base + "?disposition=offline,not_sent")) ==
          std::vector<std::string>{"c", "d"});
    CHECK(agent_ids(h.get_json(base + "?outcome=none")) ==
          std::vector<std::string>{"b", "c", "d"}); // undecided rows
    CHECK(agent_ids(h.get_json(base + "?outcome=success")) == std::vector<std::string>{"a"});
    CHECK(agent_ids(h.get_json(base + "?outcome=success,none&disposition=contacted")) ==
          std::vector<std::string>{"a", "b"});

    const auto bad_disposition = h.get_json(base + "?disposition=offline,gone", 400);
    const auto message = bad_disposition["error"]["message"].get<std::string>();
    for (const char* token : kTargetDispositionTokens)
        CHECK(message.find(token) != std::string::npos);
    const auto bad_outcome = h.get_json(base + "?outcome=ok", 400);
    CHECK(bad_outcome["error"]["message"].get<std::string>().find("none") != std::string::npos);
    h.get_json(base + "?disposition=", 400); // present but empty is malformed, not "no filter"
    h.get_json(base + "?limit=abc", 400);
    h.get_json(base + "?limit=99999999999", 400); // too large for a 32-bit integer
    h.get_json(base + "?cursor=" + std::string(kMaxTargetIdBytes + 1, 'x'), 400);
    h.get_json(base + "?cursor=%00", 400); // a NUL byte
    h.get_json(base + "?cursor=%FF", 400); // not valid UTF-8
    h.get_json(base + "?cursor=", 200);    // an empty id is a stored id, so an empty cursor is valid
    h.get_json(base + "?cursor=%01", 200); // so is one holding a control byte
}

TEST_CASE("GET /api/v1/executions/:id/targets: page_size is the clamped limit and the cursor "
          "walks the list with no gap or repeat",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a", TargetDisposition::Offline},
                                          {"b", TargetDisposition::Offline},
                                          {"c", TargetDisposition::Offline},
                                          {"d", TargetDisposition::Offline},
                                          {"e", TargetDisposition::Offline}});
    const std::string base = "/api/v1/executions/" + id + "/targets";

    CHECK(h.get_json(base + "?limit=0")["data"]["page_size"] == 1);
    CHECK(h.get_json(base + "?limit=5000")["data"]["page_size"] == kExecutionTargetPageMax);
    CHECK(h.get_json(base)["data"]["page_size"] == 100);

    std::vector<std::string> walked;
    std::string cursor;
    int pages = 0;
    for (;;) {
        const auto body = h.get_json(base + "?limit=2" + (cursor.empty() ? "" : "&cursor=" + cursor));
        CHECK(body["data"]["page_size"] == 2);
        for (const auto& a : agent_ids(body))
            walked.push_back(a);
        ++pages;
        const bool more = body["data"]["has_more"].get<bool>();
        cursor = body["data"]["next_cursor"].get<std::string>();
        CHECK(more == !cursor.empty()); // a cursor only when more rows exist
        if (!more)
            break;
        REQUIRE(pages < 10);
    }
    CHECK(pages == 3);
    CHECK(walked == std::vector<std::string>{"a", "b", "c", "d", "e"});

    // A page that ends exactly at the last row is not "more".
    const auto exact = h.get_json(base + "?limit=2&cursor=c");
    CHECK(agent_ids(exact) == std::vector<std::string>{"d", "e"});
    CHECK(exact["data"]["has_more"] == false);
}

TEST_CASE("GET /api/v1/executions/:id/targets: a walk at limit=1 reaches every stored id once, "
          "an empty one and one holding a control byte included",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"", TargetDisposition::Offline},
                                          {"a\x01z", TargetDisposition::Offline},
                                          {"b", TargetDisposition::Offline}});
    const std::string base = "/api/v1/executions/" + id + "/targets";

    std::vector<std::string> walked;
    std::optional<std::string> cursor;
    for (int pages = 0;; ++pages) {
        REQUIRE(pages < 10);
        const auto body =
            h.get_json(base + "?limit=1" + (cursor ? "&cursor=" + percent_encode(*cursor) : ""));
        for (const auto& a : agent_ids(body))
            walked.push_back(a);
        if (!body["data"]["has_more"].get<bool>())
            break;
        cursor = body["data"]["next_cursor"].get<std::string>();
    }
    CHECK(walked == std::vector<std::string>{"", "a\x01z", "b"});
}

TEST_CASE("GET /api/v1/executions/:id/targets: a gate denial is a 403 and reads and audits nothing",
          "[pg][rest][executions][v1][targets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a", TargetDisposition::Offline}});
    h.perm_grant = false;

    auto res = h.sink.Get("/api/v1/executions/" + id + "/targets");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("\"a\"") == std::string::npos);
    CHECK(h.audit_log.empty());
}

TEST_CASE("GET /api/v1/executions/:id/targets: a confined caller sees exactly its visible agents, "
          "including a never-reached one with no status row",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1", "a2"});
    // a1 was contacted and answered; a2 was recorded offline (no status row, ever); z1 is
    // outside the caller's scope. The run was dispatched by someone else.
    const auto id = h.make_run("carol", {{"a1", TargetDisposition::Contacted},
                                         {"a2", TargetDisposition::Offline},
                                         {"z1", TargetDisposition::Offline}});
    AgentExecStatus s;
    s.agent_id = "a1";
    s.status = "success";
    s.completed_at = 1;
    REQUIRE(h.execution_tracker->update_agent_status(id, s));

    const auto body = h.get_json("/api/v1/executions/" + id + "/targets");
    CHECK(agent_ids(body) == std::vector<std::string>{"a1", "a2"});
    CHECK(body["data"]["population"].is_null()); // describes the whole run, not the caller's part
    CHECK(body.dump().find("z1") == std::string::npos);

    // The caller's only visible device was never reached: no status row, and the run is not its
    // own. The visible target row is what admits it.
    h.fleet_read_scope = visible({"a2"});
    const auto offline_only = h.make_run("carol", {{"a2", TargetDisposition::Offline},
                                                   {"z1", TargetDisposition::Contacted}});
    CHECK(agent_ids(h.get_json("/api/v1/executions/" + offline_only + "/targets")) ==
          std::vector<std::string>{"a2"});

    // The scope is applied before the page limit: 1 visible row of 30 still fills page one.
    std::vector<DispatchTarget> wide;
    for (int i = 0; i < 29; ++i)
        wide.push_back({"x-" + std::to_string(i), TargetDisposition::Offline});
    wide.push_back({"zz-visible", TargetDisposition::Offline});
    h.fleet_read_scope = visible({"zz-visible"});
    const auto wide_id = h.make_run("carol", wide);
    const auto page = h.get_json("/api/v1/executions/" + wide_id + "/targets?limit=2");
    CHECK(agent_ids(page) == std::vector<std::string>{"zz-visible"});
    CHECK(page["data"]["has_more"] == false);
}

TEST_CASE("GET /api/v1/executions/:id/targets: a confined dispatcher who can see none of the "
          "targets gets an empty page, not another device's id",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1"});
    // bob dispatched the run, so it is his to read, but every target is outside his scope.
    const auto id = h.make_run("bob", {{"z1", TargetDisposition::Offline},
                                       {"z2", TargetDisposition::Withheld}});

    const auto body = h.get_json("/api/v1/executions/" + id + "/targets");
    CHECK(body["data"]["targets"].empty());
    CHECK(body["data"]["has_more"] == false);
    CHECK(body["data"]["population"].is_null());
    CHECK(body["data"]["targets_state"] == "recorded");
    CHECK(body.dump().find("z1") == std::string::npos);
    CHECK(body.dump().find("z2") == std::string::npos);
    CHECK(h.audit_log.size() == 1);
    CHECK(audited(h, "execution.targets.fetch", "success"));
}

TEST_CASE("GET /api/v1/executions/:id/targets: not found and out of scope are one byte-identical "
          "404, and only a confined caller leaves a denied row",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto hidden = h.make_run("carol", {{"z1", TargetDisposition::Offline}});

    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1"});
    auto missing = h.sink.Get("/api/v1/executions/no-such-run/targets");
    auto out_of_scope = h.sink.Get("/api/v1/executions/" + hidden + "/targets");
    REQUIRE(missing);
    REQUIRE(out_of_scope);
    CHECK(missing->status == 404);
    CHECK(out_of_scope->status == 404);
    CHECK(stable_404(missing->body) == stable_404(out_of_scope->body));
    CHECK(out_of_scope->body.find("z1") == std::string::npos);
    CHECK(audited(h, "execution.targets.fetch", "denied"));
    CHECK_FALSE(audited(h, "execution.targets.fetch", "success"));

    // An unrestricted caller's unknown id is an ordinary 404 with no audit row.
    h.audit_log.clear();
    h.fleet_read_scope = std::nullopt;
    auto unrestricted = h.sink.Get("/api/v1/executions/no-such-run/targets");
    REQUIRE(unrestricted);
    CHECK(unrestricted->status == 404);
    CHECK(h.audit_log.empty());
}

TEST_CASE("GET /api/v1/executions/:id/targets: a service-scoped credential is never admitted "
          "by ownership of its minting account",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    h.session_username = "mina"; // the MINTING account
    h.session_service_scope = "A";
    h.fleet_read_scope = visible({"a1"});
    // Dispatched under the minting account, targeting only a device outside the credential's
    // scope: ownership must not admit it.
    const auto minters_run = h.make_run("mina", {{"z1", TargetDisposition::Offline}});
    CHECK(h.sink.Get("/api/v1/executions/" + minters_run + "/targets")->status == 404);

    // A run with a visible target is served, and only that target.
    const auto mixed = h.make_run("mina", {{"a1", TargetDisposition::Offline},
                                           {"z1", TargetDisposition::Offline}});
    CHECK(agent_ids(h.get_json("/api/v1/executions/" + mixed + "/targets")) ==
          std::vector<std::string>{"a1"});

    // A service scope with no tagged agent is admitted with an empty scope: it sees nothing.
    h.fleet_read_scope = authz::deny_all();
    CHECK(h.sink.Get("/api/v1/executions/" + mixed + "/targets")->status == 404);
}

TEST_CASE("GET /api/v1/executions/:id/targets: an unresolved identity under a confined scope "
          "is a 503",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("bob", {{"a1", TargetDisposition::Offline}});
    h.session_username.clear();
    h.fleet_read_scope = visible({"a1"});

    auto res = h.sink.Get("/api/v1/executions/" + id + "/targets");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.audit_log.empty());
}

TEST_CASE("GET /api/v1/executions/:id/targets: the body never carries the scope expression or "
          "the parameter values",
          "[pg][rest][executions][v1][targets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("bob", {{"a1", TargetDisposition::Offline}});

    for (const bool confined : {false, true}) {
        h.session_username = "bob";
        h.fleet_read_scope = confined ? visible({"a1"}) : authz::VisibleSet{std::nullopt};
        auto res = h.sink.Get("/api/v1/executions/" + id + "/targets");
        REQUIRE(res);
        INFO("confined=" << confined);
        CHECK(res->status == 200);
        CHECK(res->body.find("scope_expression") == std::string::npos);
        CHECK(res->body.find("parameter_values") == std::string::npos);
        CHECK(res->body.find("SECRET-") == std::string::npos);
    }
}

TEST_CASE("GET /api/v1/executions/:id/targets: a degraded read is a 503 with retry_after_ms, "
          "never an empty 200",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a", TargetDisposition::Offline}});

    // Break ONLY the target read: the run row and the gate stay healthy.
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.execution_target RENAME TO target_hidden");
    auto res = h.sink.Get("/api/v1/executions/" + id + "/targets");
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.target_hidden RENAME TO execution_target");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"] == 5000);
    CHECK_FALSE(audited(h, "execution.targets.fetch", "success"));
    CHECK_FALSE(audited(h, "execution.targets.fetch", "denied"));
}

TEST_CASE("GET /api/v1/executions/:id/targets: an unwired tracker is a 503",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool, /*wire_tracker=*/false);
    auto res = h.sink.Get("/api/v1/executions/any-run/targets");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"] == 5000);
}

TEST_CASE("GET /api/v1/executions/:id/targets: an unwired fleet-read gate is a 503 and reads and "
          "audits nothing",
          "[pg][rest][executions][v1][targets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool, /*wire_tracker=*/true, /*wire_fleet_read=*/false);
    const auto id = h.make_run("tester", {{"agent-secret", TargetDisposition::Offline}});

    auto res = h.sink.Get("/api/v1/executions/" + id + "/targets");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("agent-secret") == std::string::npos);
    CHECK(h.audit_log.empty());
}

TEST_CASE("GET /api/v1/executions/:id/targets: a served page is audited, and a failed audit "
          "serves no rows",
          "[pg][rest][executions][v1][targets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"agent-secret", TargetDisposition::Offline}});

    auto ok = h.sink.Get("/api/v1/executions/" + id + "/targets");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "execution.targets.fetch");
    CHECK(h.audit_log[0].result == "success");
    CHECK(h.audit_log[0].target_type == "Execution");
    CHECK(h.audit_log[0].target_id == id);
    CHECK(h.audit_log[0].detail.find("agent-secret") == std::string::npos); // ids stay out of it

    h.audit_log.clear();
    h.audit_fail_action = "execution.targets.fetch";
    auto failed = h.sink.Get("/api/v1/executions/" + id + "/targets");
    REQUIRE(failed);
    CHECK(failed->status == 503);
    CHECK(failed->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(failed->body.find("agent-secret") == std::string::npos);
}

TEST_CASE("GET /api/v1/executions/:id/targets: a run with no recorded list reads by its state, "
          "apart from a filter that matched nothing",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);

    Execution e;
    e.definition_id = "def-untracked";
    e.dispatched_by = "tester";
    e.status = "running";
    auto untracked = h.execution_tracker->create_execution(e);
    REQUIRE(untracked.has_value());
    const auto none = h.get_json("/api/v1/executions/" + *untracked + "/targets");
    CHECK(none["data"]["targets"].empty());
    CHECK(none["data"]["targets_state"] == ""); // no list was saved: not "nobody was targeted"
    CHECK(none["data"]["population"].is_null());

    const auto recorded = h.make_run("tester", {{"a", TargetDisposition::Offline}});
    const auto filtered =
        h.get_json("/api/v1/executions/" + recorded + "/targets?disposition=withheld");
    CHECK(filtered["data"]["targets"].empty());
    CHECK(filtered["data"]["targets_state"] == "recorded"); // a list exists; the filter matched none
    CHECK(filtered["data"]["targets_incomplete"] == false);

    // A later send that is not saved yet makes the saved list read as possibly partial.
    REQUIRE(h.execution_tracker->mark_targets_expected(recorded));
    const auto reopened = h.get_json("/api/v1/executions/" + recorded + "/targets");
    CHECK(reopened["data"]["targets_state"] == "recorded");
    CHECK(reopened["data"]["targets_incomplete"] == true);
}

TEST_CASE("GET /api/v1/executions/:id/targets: the gate is asked for Execution:Read, and a "
          "refusal audits nothing and serves nothing",
          "[pg][rest][executions][v1][targets][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a", TargetDisposition::Offline}});

    h.get_json("/api/v1/executions/" + id + "/targets");
    REQUIRE(h.gate_calls.size() == 1);
    CHECK(h.gate_calls[0] == std::make_pair(std::string("Execution"), std::string("Read")));
}

TEST_CASE("GET /api/v1/executions/:id/targets: a hidden run and an unknown run answer alike for "
          "a bad parameter and for an unreadable target table",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto hidden = h.make_run("carol", {{"z1", TargetDisposition::Offline}});
    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1"});

    // Parameters are validated before the run is looked at, so a bad one is a 400 for both.
    for (const std::string id : {hidden, std::string("no-such-run")}) {
        auto res = h.sink.Get("/api/v1/executions/" + id + "/targets?disposition=gone");
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    CHECK(h.audit_log.empty()); // nothing was served, so a malformed request writes no row

    // With the target table unreadable the two still answer alike.
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.execution_target RENAME TO target_hidden");
    auto hidden_res = h.sink.Get("/api/v1/executions/" + hidden + "/targets");
    auto unknown_res = h.sink.Get("/api/v1/executions/no-such-run/targets");
    exec_sql(db.dsn(), "ALTER TABLE execution_tracker.target_hidden RENAME TO execution_target");
    REQUIRE(hidden_res);
    REQUIRE(unknown_res);
    CHECK(hidden_res->status == 503);
    CHECK(unknown_res->status == 503);
}

TEST_CASE("GET /api/v1/executions/:id/targets: has_more ignores rows outside the caller's scope "
          "after its last visible row",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1", "a2"});
    const auto id = h.make_run("carol", {{"a1", TargetDisposition::Offline},
                                         {"a2", TargetDisposition::Offline},
                                         {"z1", TargetDisposition::Offline},
                                         {"z2", TargetDisposition::Offline}});

    const auto page = h.get_json("/api/v1/executions/" + id + "/targets?limit=2");
    CHECK(agent_ids(page) == std::vector<std::string>{"a1", "a2"});
    CHECK(page["data"]["has_more"] == false); // z1 and z2 are not the caller's to count
    CHECK(page["data"]["next_cursor"] == "");
}

TEST_CASE("GET /api/v1/executions/:id/targets: disposition and outcome filters apply before the "
          "page limit",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    std::vector<DispatchTarget> targets;
    for (int i = 0; i < 5; ++i)
        targets.push_back({"a-" + std::to_string(i), TargetDisposition::Contacted});
    targets.push_back({"z-offline", TargetDisposition::Offline});
    const auto id = h.make_run("tester", targets);
    AgentExecStatus s;
    s.agent_id = "a-0";
    s.status = "success";
    s.completed_at = 1;
    REQUIRE(h.execution_tracker->update_agent_status(id, s));
    const std::string base = "/api/v1/executions/" + id + "/targets";

    // The only offline row sorts last behind five others: a post-limit filter would return none.
    const auto offline = h.get_json(base + "?disposition=offline&limit=1");
    CHECK(agent_ids(offline) == std::vector<std::string>{"z-offline"});
    CHECK(offline["data"]["has_more"] == false);
    // The only decided row sorts first, the only offline row last; one page of one row each.
    CHECK(agent_ids(h.get_json(base + "?outcome=success&limit=1")) ==
          std::vector<std::string>{"a-0"});
    const auto undecided = h.get_json(base + "?outcome=none&limit=1");
    CHECK(agent_ids(undecided) == std::vector<std::string>{"a-1"});
    CHECK(undecided["data"]["has_more"] == true);
}

TEST_CASE("GET /api/v1/executions/:id/targets: a refused lookup writes exactly one denied row "
          "and a failed one marks the 404",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    h.session_username = "bob";
    h.fleet_read_scope = visible({"a1"});

    auto first = h.sink.Get("/api/v1/executions/no-such-run/targets");
    REQUIRE(first);
    CHECK(first->status == 404);
    REQUIRE(h.audit_log.size() == 1);
    CHECK(h.audit_log[0].action == "execution.targets.fetch");
    CHECK(h.audit_log[0].result == "denied");
    CHECK(h.audit_log[0].target_id == "no-such-run");
    CHECK(first->get_header_value("Sec-Audit-Failed").empty());

    h.audit_fail_action = "execution.targets.fetch";
    auto second = h.sink.Get("/api/v1/executions/no-such-run/targets");
    REQUIRE(second);
    CHECK(second->status == 404); // the refusal stands
    CHECK(second->get_header_value("Sec-Audit-Failed") == "true");
}

TEST_CASE("GET /api/v1/executions/:id/targets: an over-long stored id reads as a stand-in no "
          "enrolled device can match",
          "[pg][rest][executions][v1][targets][confinement][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("carol", {{std::string(kMaxTargetIdBytes + 1, 'x'),
                                          TargetDisposition::Offline}});

    h.session_username = "bob";
    h.fleet_read_scope = visible({"invalid-id:0", "invalid-id"});
    CHECK(h.sink.Get("/api/v1/executions/" + id + "/targets")->status == 404);

    h.fleet_read_scope = std::nullopt;
    const auto rows = agent_ids(h.get_json("/api/v1/executions/" + id + "/targets"));
    REQUIRE(rows.size() == 1);
    CHECK_FALSE(auth::is_valid_new_agent_id(rows[0]));
}

TEST_CASE("GET /api/v1/executions/:id/targets: the body is the shared page builder's output, "
          "with an outcome beside its disposition and for an engine session",
          "[pg][rest][executions][v1][targets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::execution_tracker_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    TargetsHarness h(pool);
    const auto id = h.make_run("tester", {{"a-contacted", TargetDisposition::Contacted},
                                          {"b-offline", TargetDisposition::Offline},
                                          {"c-contacted", TargetDisposition::Contacted}});
    AgentExecStatus answered;
    answered.agent_id = "a-contacted";
    answered.status = "success";
    answered.completed_at = 1735689660;
    REQUIRE(h.execution_tracker->update_agent_status(id, answered));

    // The route serves what the builder builds from the same page, whole: no field added,
    // renamed or dropped on either side of the move onto the shared builder.
    const auto page = h.execution_tracker->get_targets_checked(id, ExecutionTargetQuery{}, std::nullopt);
    REQUIRE(page.has_value());
    CHECK(h.get_json("/api/v1/executions/" + id + "/targets")["data"] ==
          execution_targets_page_json(id, *page, /*page_size=*/100, /*confined=*/false));
    CHECK(h.get_json("/api/v1/executions/" + id + "/targets")["data"]["targets"][0]["outcome"] ==
          "success");

    // A disposition and an outcome together keep only the rows that carry both.
    const auto both = h.get_json("/api/v1/executions/" + id +
                                 "/targets?disposition=contacted&outcome=success");
    CHECK(agent_ids(both) == std::vector<std::string>{"a-contacted"});
    CHECK(both["data"]["targets"][0]["disposition"] == "contacted");
    CHECK(both["data"]["targets"][0]["outcome"] == "success");
    CHECK(agent_ids(h.get_json("/api/v1/executions/" + id +
                               "/targets?disposition=offline&outcome=success"))
              .empty());

    // An engine principal is an ordinary confined session keyed on its own name: its own run is
    // admitted with no visible device, and carries a null population like any confined answer.
    h.session_username = "engine:planner";
    h.fleet_read_scope = visible({});
    const auto engines = h.make_run("engine:planner", {{"z1", TargetDisposition::Offline}});
    const auto own = h.get_json("/api/v1/executions/" + engines + "/targets");
    CHECK(own["data"]["targets"].empty());
    CHECK(own["data"]["population"].is_null());
    CHECK(h.sink.Get("/api/v1/executions/" + id + "/targets")->status == 404);
}
