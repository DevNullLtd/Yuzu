/**
 * test_compliance_legacy_real_gate_authz.cpp -- GET /api/compliance/{policy_id} (the LEGACY
 * per-policy route) over the REAL AuthRoutes gates, a real Postgres RbacStore,
 * ManagementGroupStore, ApiTokenStore, TagStore, PolicyStore and AuditStore (#4041).
 *
 * Why a new file and not the ComplianceHarness in test_compliance_routes.cpp: that harness wires a
 * FAKE fleet-read gate and a fake perm_fn, so it cannot show which gate a route is on, what a
 * group-only caller gets, or which denial row is written. Every case here asserts the exact row
 * set served (or the exact refusal), never just that a scope object was handed over -- a
 * confinement test that only observes the scope stays green while the filter is deleted
 * (docs/authz-model.md). Pattern: test_workflow_executions_real_gate_authz.cpp.
 *
 * Disclosed fakes, and only these: the registry (`agents_json_fn` returns "[]"; this route never
 * reads it) and the audit SEAM -- `audit_fn` records every raw call it is handed AND persists it
 * to the real AuditStore, so a case can assert both what the route passed (before the store
 * sanitises it) and what was stored. `audit_ok = false` models a sink that cannot persist.
 * `TestRouteSink` does not percent-decode the path and runs none of the pre-routing pipeline
 * (test_route_sink.hpp), so the control-byte case hands the handler the decoded path httplib
 * would route on.
 *
 * Before #4041 the route sat on the bare global `perm_fn_`: a group-only caller was refused, no
 * audit row was written, and the denial row for a caller with no grant had the action
 * `auth.permission_required`. Cases marked PIN held before the change too and exist so a later
 * change cannot move them by accident.
 */

#include "audit_store.hpp"
#include <yuzu/server/auth.hpp>
#include "compliance_api.hpp"
#include "compliance_api_local.hpp"
#include "compliance_model.hpp"
#include "compliance_routes.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "policy_restricted_verdict.hpp"
#include "policy_store.hpp"
#include "tag_store.hpp"
#include "test_policy_fragment_helper.hpp"
#include "test_response_execution_authz_pg_helper.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

namespace {

// RbacStore + PolicyStore + TagStore + AuditStore pre-migrated into one clone (the rig opens its
// ManagementGroup and ApiToken stores on their own template databases).
yuzu::test::PgTestTemplate s3_compliance_tpl{
    "s3_compliance_authz", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore rbac{pool};
        PolicyStore policy{pool};
        TagStore tags{pool};
        AuditStore audit{pool};
        if (!rbac.is_open() || !policy.is_open() || !tags.is_open() || !audit.is_open())
            throw std::runtime_error("s3_compliance_authz template: a store failed to migrate");
    }};

// Same shapes as test_compliance_routes.cpp's file-local helpers (they live in an anonymous
// namespace there, so they cannot be shared).
const std::string kFragmentYaml = R"(
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
displayName: Check Service Running S3
description: Verify a service is running
spec:
  check:
    instruction: get_service_status
    compliance: "result.status == 'running'"
)";

std::string make_policy_yaml(const std::string& fragment_id, const std::string& name) {
    return R"(
apiVersion: yuzu.io/v1alpha1
kind: Policy
displayName: )" +
           name + R"(
description: A test policy
fragment: )" +
           fragment_id + R"(
scope: "tags.env == 'production'"
)";
}

// Markers planted in check_result: a body that serves a row it must not carries its marker.
constexpr const char* kBobMarker = "IN-SCOPE-BOB-RESULT";
constexpr const char* kAliceMarker = "OUT-OF-SCOPE-ALICE-SECRET";
constexpr const char* kFrankDeniedMarker = "DENIED-FRANK-SECRET";
constexpr const char* kCarlMarker = "OUT-OF-SCOPE-CARL-BLOCKED";

struct RawAuditCall {
    std::string action, result, target_type, target_id, detail;
};

struct Rig {
    yuzu::test::ResponseExecutionAuthzPgRig rig;
    PolicyStore policy;
    TagStore tags;
    pg::PgPool audit_pool;
    AuditStore audit_store;
    std::unique_ptr<AuthRoutes> auth; // real stores + a real AuditStore: denial rows are written
    std::shared_ptr<ComplianceApi> api;
    ComplianceRoutes routes;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    std::string dsn;
    std::string policy_id;
    std::string bob_child_group, empty_group, frank_group, frank_deny_group;
    bool audit_ok{true};
    std::vector<RawAuditCall> audit_calls; // what the ROUTE handed the audit seam, pre-sanitise

    explicit Rig(const std::string& dsn_in, bool wire_gate = true)
        : rig{dsn_in}, policy{rig.pool}, tags{rig.pool}, audit_pool{{.conninfo = dsn_in, .size = 2}},
          audit_store{audit_pool}, dsn{dsn_in} {
        REQUIRE(policy.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit_store.is_open());

        // gary: GLOBAL Policy:Read. bob: Policy:Read only through his management group (and the
        // child group beneath it). erin: through a group with NO members (engaged-empty).
        // frank: allow through frank_group, subtracted by a deny role through frank_deny_group.
        // dave: no Policy grant at all.
        REQUIRE(rig.rbac.create_role({"PolicyReaderS3", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"PolicyReaderS3", "Policy", "Read", "allow"}).has_value());
        REQUIRE(rig.rbac.create_role({"PolicyDenierS3", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"PolicyDenierS3", "Policy", "Read", "deny"}).has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "PolicyReaderS3"}).has_value());
        REQUIRE(rig.mgmt.assign_role({rig.bob_group, "user", "bob", "PolicyReaderS3"}).has_value());

        ManagementGroup child;
        child.name = "Bob-Child-S3";
        child.parent_id = rig.bob_group;
        child.membership_type = "static";
        auto child_id = rig.mgmt.create_group(child);
        REQUIRE(child_id.has_value());
        bob_child_group = *child_id;
        REQUIRE(rig.mgmt.add_member(bob_child_group, "bob-child-agent").has_value());

        empty_group = rig.make_group("Empty-S3");
        REQUIRE(rig.mgmt.assign_role({empty_group, "user", "erin", "PolicyReaderS3"}).has_value());

        frank_group = rig.make_group("Frank-S3");
        frank_deny_group = rig.make_group("Frank-Deny-S3");
        REQUIRE(rig.mgmt.add_member(frank_group, "frank-a").has_value());
        REQUIRE(rig.mgmt.add_member(frank_group, "frank-denied").has_value());
        REQUIRE(rig.mgmt.add_member(frank_deny_group, "frank-denied").has_value());
        REQUIRE(rig.mgmt.assign_role({frank_group, "user", "frank", "PolicyReaderS3"}).has_value());
        REQUIRE(rig.mgmt.assign_role({frank_deny_group, "user", "frank", "PolicyDenierS3"}).has_value());

        for (const char* u : {"gary", "dave", "erin", "frank"})
            REQUIRE(rig.auth_mgr.upsert_user(u, "correct-horse-battery-staple", auth::Role::user));
        REQUIRE(tags.set_tag("bob-agent", "service", "printers").has_value());

        auth = std::make_unique<AuthRoutes>(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                                            &audit_store, &rig.mgmt, &tags, nullptr, rig.oidc_mu,
                                            rig.oidc_provider);
        api = make_local_compliance_api(policy);
        register_routes(wire_gate);
        seed();
    }

    void register_routes(bool wire_gate) {
        auto auth_fn = [this](const httplib::Request& req,
                              httplib::Response& res) -> std::optional<auth::Session> {
            return auth->require_auth(req, res);
        };
        // Production's perm_fn is exactly `require_permission` (server.cpp).
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            return auth->require_permission(req, res, type, op);
        };
        auto audit_fn = [this](const httplib::Request& req, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            if (!audit_ok)
                return false;
            httplib::Response scratch;
            auto session = auth->require_auth(req, scratch);
            AuditEvent ev;
            ev.principal = session ? session->username : std::string{};
            ev.action = action;
            ev.result = result;
            ev.target_type = target_type;
            ev.target_id = target_id;
            ev.detail = detail;
            return audit_store.log(ev);
        };
        auto fleet_read_fn = [this](const httplib::Request& req, httplib::Response& res,
                                    const std::string& type,
                                    const std::string& op) -> authz::FleetReadGate {
            auto result = auth->require_fleet_read(req, res, type, op);
            if (!result)
                return {};
            return {true, result->visible_for_query()};
        };
        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, api,
                               []() -> std::string { return "[]"; },
                               wire_gate ? ComplianceRoutes::FleetReadFn{fleet_read_fn}
                                         : ComplianceRoutes::FleetReadFn{});
    }

    // Seven devices, one policy. Fleet totals: compliant 2 (bob-agent, frank-a), non_compliant 2
    // (alice-agent, frank-denied), error 1 (bob-child-agent), blocked 1 (carl-agent), and ONE row
    // with a status the model has no bucket for (future-agent) -- so total is 7 and the buckets
    // sum to 6.
    void seed() {
        auto frag = yuzu::test::create_fragment_for_test(policy, kFragmentYaml);
        REQUIRE(frag.has_value());
        auto pid = policy.create_policy(make_policy_yaml(frag.value(), "S3 Legacy Policy"));
        REQUIRE(pid.has_value());
        policy_id = pid.value();
        REQUIRE(policy.update_agent_status(policy_id, "bob-agent", "compliant", kBobMarker).has_value());
        REQUIRE(policy.update_agent_status(policy_id, "bob-child-agent", "error").has_value());
        REQUIRE(policy.update_agent_status(policy_id, "alice-agent", "non_compliant", kAliceMarker).has_value());
        REQUIRE(policy.update_agent_status(policy_id, "frank-a", "compliant").has_value());
        REQUIRE(policy.update_agent_status(policy_id, "frank-denied", "non_compliant", kFrankDeniedMarker).has_value());
        auto marked = policy.mark_blocked(policy_id, {"carl-agent"}, "check", "content_dist",
                                          "execute_staged", kCarlMarker);
        REQUIRE(marked.has_value());
        REQUIRE(marked->changed == 1);

        pg::PgConn conn{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r = pg::exec_params(
            conn.get(),
            "INSERT INTO policy_store.policy_status (policy_id, agent_id, status) VALUES ($1, $2, $3)",
            std::vector<std::string>{policy_id, "future-agent", "quarantined-future"});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }

    std::string mint(const std::string& user, const std::string& service = {}) {
        const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count() +
                             3600;
        auto t = rig.api_tokens->create_token("s3-legacy", user, expires, service);
        REQUIRE(t.has_value());
        return *t;
    }

    struct Resp {
        int status{0};
        std::string body;
        json j;
        std::vector<std::string> agent_ids; // sorted
        bool audit_failed_header{false};    // `Sec-Audit-Failed: true` present
    };
    Resp get(const std::string& token, const std::string& path) {
        std::unordered_map<std::string, std::string> hdrs;
        if (!token.empty())
            hdrs = {{"Authorization", "Bearer " + token}};
        auto res = sink.dispatch("GET", path, {}, "application/json", hdrs);
        REQUIRE(res);
        Resp r;
        r.status = res->status;
        r.body = res->body;
        r.audit_failed_header = res->get_header_value("Sec-Audit-Failed") == "true";
        r.j = json::parse(res->body, nullptr, false);
        if (r.status == 200 && r.j.is_object() && r.j.contains("agents"))
            for (const auto& a : r.j["agents"])
                r.agent_ids.push_back(a["agent_id"].get<std::string>());
        std::sort(r.agent_ids.begin(), r.agent_ids.end());
        return r;
    }
    Resp get_policy(const std::string& token) { return get(token, "/api/compliance/" + policy_id); }

    std::vector<AuditEvent> audit_rows(const std::string& action) {
        std::vector<AuditEvent> out;
        AuditQuery q;
        q.action = action;
        q.limit = 1000;
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        for (const auto& row : *rows)
            if (row.action == action)
                out.push_back(row);
        return out;
    }

    size_t view_calls() const {
        return static_cast<size_t>(std::count_if(
            audit_calls.begin(), audit_calls.end(),
            [](const RawAuditCall& c) { return c.action == "compliance.agent_statuses.view"; }));
    }
};

using Ids = std::vector<std::string>;

bool has_none_of(const std::string& body, std::initializer_list<const char*> needles) {
    return std::none_of(needles.begin(), needles.end(),
                        [&](const char* n) { return body.find(n) != std::string::npos; });
}

} // namespace

// C1. Before #4041: 403 (the bare gate was a global-only check).
TEST_CASE("legacy /api/compliance/{id}: a group-only caller gets exactly its own devices",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("bob"));
    REQUIRE(res.status == 200);
    // bob's group plus the child group beneath it; nothing else.
    CHECK(res.agent_ids == Ids{"bob-agent", "bob-child-agent"});
    // The summary is the CONFINED tally over exactly those rows, never the store aggregate.
    REQUIRE(res.j.contains("summary"));
    CHECK(res.j["summary"]["total"] == 2);
    CHECK(res.j["summary"]["compliant"] == 1);
    CHECK(res.j["summary"]["error"] == 1);
    CHECK(res.j["summary"]["non_compliant"] == 0);
    CHECK(res.j["summary"]["blocked"] == 0);
    CHECK(res.j["policy_id"] == r.policy_id);
    CHECK(res.body.find(kBobMarker) != std::string::npos);
    CHECK(has_none_of(res.body, {kAliceMarker, kFrankDeniedMarker, kCarlMarker, "alice-agent",
                                 "frank-a", "frank-denied", "carl-agent", "future-agent"}));
}

// ADR-0017 scope resolution: an agent that is only in a CHILD group is visible.
TEST_CASE("legacy /api/compliance/{id}: an agent only in a child group is visible",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("bob"));
    REQUIRE(res.status == 200);
    CHECK(std::find(res.agent_ids.begin(), res.agent_ids.end(), "bob-child-agent") !=
          res.agent_ids.end());
}

// A deny role held through another group subtracts from the allow.
TEST_CASE("legacy /api/compliance/{id}: a deny role subtracts from an allow",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("frank"));
    REQUIRE(res.status == 200);
    CHECK(res.agent_ids == Ids{"frank-a"});
    CHECK(res.j["summary"]["total"] == 1);
    CHECK(res.j["summary"]["compliant"] == 1);
    CHECK(res.j["summary"]["non_compliant"] == 0); // the denied device's row is not counted either
    CHECK(has_none_of(res.body, {"frank-denied", kFrankDeniedMarker}));
}

// #9402: a restricted check row is served as its status and the fixed token.
TEST_CASE("legacy /api/compliance/{id}: a restricted check row serves the fixed token only",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    REQUIRE(r.policy
                .update_agent_status(r.policy_id, "gary-restricted", "non_compliant",
                                     std::string(yuzu::server::kRestrictedCheckResult))
                .has_value());

    auto res = r.get_policy(r.mint("gary"));
    REQUIRE(res.status == 200);
    bool seen = false;
    for (const auto& a : res.j["agents"]) {
        if (a["agent_id"] != "gary-restricted")
            continue;
        seen = true;
        CHECK(a["status"] == "non_compliant");
        CHECK(a["check_result"] == R"({"reason":"restricted_answer"})");
        CHECK(a.size() == 5); // agent_id, status, last_check_at, last_fix_at, check_result
    }
    CHECK(seen);
}

// C2. Engaged-empty (a group role whose groups hold no agents) is deny-all, never the fleet.
TEST_CASE("legacy /api/compliance/{id}: an engaged-empty scope serves zero rows and a zero tally",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("erin"));
    REQUIRE(res.status == 200);
    CHECK(res.agent_ids.empty());
    CHECK(res.j["summary"]["total"] == 0);
    CHECK(res.j["summary"]["compliant"] == 0);
    CHECK(res.j["summary"]["non_compliant"] == 0);
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, kCarlMarker, "bob-agent", "alice-agent"}));
}

// C3a. PIN (holds before and after #4041): for an unfiltered caller the body is the store aggregate, including the
// `blocked` bucket and a status the model has no bucket for (counted in `total` only).
TEST_CASE("legacy /api/compliance/{id}: PIN - a global caller's summary equals the store aggregate, "
          "unknown-status row included",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("gary"));
    REQUIRE(res.status == 200);
    CHECK(res.agent_ids == Ids{"alice-agent", "bob-agent", "bob-child-agent", "carl-agent",
                               "frank-a", "frank-denied", "future-agent"});

    auto aggregate = r.api->compliance_summary(r.policy_id);
    REQUIRE(aggregate.has_value());
    CHECK(res.j["summary"] == compliance_summary_json(*aggregate));
    CHECK(res.j["summary"]["blocked"] == 1);
    CHECK(res.j["summary"]["total"] == 7);
    // The unrecognised status is in `total` and in no bucket: today's behaviour, pinned. The
    // follow-up (whether a later-added status should surface in some bucket) is filed separately.
    const int64_t buckets = res.j["summary"]["compliant"].get<int64_t>() +
                            res.j["summary"]["non_compliant"].get<int64_t>() +
                            res.j["summary"]["unknown"].get<int64_t>() +
                            res.j["summary"]["fixing"].get<int64_t>() +
                            res.j["summary"]["error"].get<int64_t>() +
                            res.j["summary"]["blocked"].get<int64_t>();
    CHECK(buckets == 6);
    // The legacy key set is unchanged.
    CHECK(res.j.contains("policy_id"));
    CHECK(res.j["agents"][0].contains("check_result"));
    CHECK(res.j["agents"][0].contains("last_check_at"));
    CHECK(res.j["agents"][0].contains("last_fix_at"));
}

// C3b. Before #4041 the legacy route wrote no audit row at all.
TEST_CASE("legacy /api/compliance/{id}: a served read writes one compliance.agent_statuses.view row",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    SECTION("global caller: every row counted") {
        REQUIRE(r.get_policy(r.mint("gary")).status == 200);
        auto rows = r.audit_rows("compliance.agent_statuses.view");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].principal == "gary");
        CHECK(rows[0].result == "success");
        CHECK(rows[0].target_type == "Policy");
        CHECK(rows[0].target_id == r.policy_id);
        CHECK(rows[0].detail.find("agents=7") != std::string::npos);
        CHECK(rows[0].detail.find("surface=rest-legacy") != std::string::npos);
    }
    SECTION("group-only caller: only its own rows counted") {
        REQUIRE(r.get_policy(r.mint("bob")).status == 200);
        auto rows = r.audit_rows("compliance.agent_statuses.view");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].principal == "bob");
        CHECK(rows[0].detail.find("agents=2") != std::string::npos);
        CHECK(rows[0].detail.find("surface=rest-legacy") != std::string::npos);
    }
}

// C4. Before #4041: 200 with the whole fleet's rows. FAIL CLOSED: 503, retryable, and no
// row data in the body.
TEST_CASE("legacy /api/compliance/{id}: an audit-persist failure is a retryable 503 with no row data",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    r.audit_ok = false;

    auto res = r.get_policy(r.mint("gary"));
    CHECK(res.status == 503);
    CHECK(res.audit_failed_header);
    CHECK(res.body.find("\"retry_after_ms\":5000") != std::string::npos);
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, kCarlMarker, "alice-agent", "bob-agent",
                                 "\"agents\""}));
}

// C5. Before #4041 the bare gate wrote `auth.permission_required`; the fleet-read gate's action is
// `auth.fleet_read_required` (precedent #6936).
TEST_CASE("legacy /api/compliance/{id}: a caller with no grant is refused with the fleet-read "
          "denial row",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("dave"));
    CHECK(res.status == 403);
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, "bob-agent", "alice-agent"}));
    auto denied = r.audit_rows("auth.fleet_read_required");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].principal == "dave");
    CHECK(denied[0].result == "denied");
    CHECK(r.view_calls() == 0); // a refusal is not a served read
}

// C6. PIN (holds before and after #4041): a service-scoped token stays refused (`deny_service_scoped_`
// stays in front), even though bob's scope would admit it through the fleet-read gate.
TEST_CASE("legacy /api/compliance/{id}: PIN - a service-scoped token is refused and sees no rows",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("bob", "printers"));
    CHECK(res.status == 403);
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, "bob-agent", "\"agents\""}));
    CHECK(r.view_calls() == 0);
}

// C7. Before #4041 the legacy-open fleet was served with no audit row.
TEST_CASE("legacy /api/compliance/{id}: RBAC off serves the fleet and still audits the read",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    r.rig.rbac.set_rbac_enabled(false);

    auto res = r.get_policy(r.mint("bob")); // bob's legacy role is admin
    REQUIRE(res.status == 200);
    CHECK(res.agent_ids.size() == 7);
    auto rows = r.audit_rows("compliance.agent_statuses.view");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("agents=7") != std::string::npos);
}

// C8. PIN (holds before and after #4041): the aggregate siblings stay global-only, so a group-only caller is
// refused there. A change that widens them has to be a deliberate one.
TEST_CASE("compliance siblings: PIN - a group-only caller is refused on the fleet summary routes",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    for (const char* path : {"/api/compliance", "/fragments/compliance/summary"}) {
        INFO(path);
        auto res = r.get(bob, path);
        CHECK(res.status == 403);
    }
}

// The route regex accepts `[^/]+`, so a policy id reaches the
// new audit row. The fix answers a 400 at the audit-trail floor (`auth::agent_id_is_audit_safe`)
// before any store read or audit write, so a refused id leaves no row at all and no request data
// in the refusal. Pinned strictly: a served read, or any control byte at the audit seam, fails.
TEST_CASE("legacy /api/compliance/{id}: a control byte in the policy id never reaches the audit seam",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    const std::string hostile = std::string("pol") + '\x01' + "evil";
    auto res = r.get(r.mint("gary"), "/api/compliance/" + hostile);

    auto has_control = [](const std::string& s) {
        return std::any_of(s.begin(), s.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; });
    };
    for (const auto& c : r.audit_calls) {
        INFO(c.action);
        CHECK_FALSE(has_control(c.target_id));
        CHECK_FALSE(has_control(c.detail));
    }
    CHECK(res.status == 400);
    CHECK(r.audit_calls.empty()); // no row of any kind, not only no view row
    CHECK(res.body.find("evil") == std::string::npos); // never echoes the id back
    CHECK(res.body.find('\x01') == std::string::npos);
}

// The audit-safe id floor runs BEFORE every row the route can write, the
// service-scoped denial row included: a service-scoped token used to reach `deny_service_scoped_`
// first, whose denial detail carries the decoded path, so a CR/LF in the id reached the audit
// store. Every caller class is driven, because each one reaches a different first row.
TEST_CASE("legacy /api/compliance/{id}: an unsafe id is refused before ANY audit row, for every caller",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    // What httplib routes on after decoding `x%0D%0AINJECTED-ROW`.
    const std::string hostile = std::string("x") + "\r\n" + "INJECTED-ROW";

    auto check_refused = [&](const Rig::Resp& res) {
        CHECK(res.status == 400);
        CHECK(r.audit_calls.empty());
        CHECK(res.body.find("INJECTED-ROW") == std::string::npos);
        CHECK(has_none_of(res.body, {kBobMarker, "bob-agent", "\"agents\""}));
    };

    SECTION("service-scoped token (still refused, now before its denial row)") {
        check_refused(r.get(r.mint("bob", "printers"), "/api/compliance/" + hostile));
        CHECK(r.audit_rows("compliance.fragment.access_denied").empty());
    }
    SECTION("group-only caller") {
        check_refused(r.get(r.mint("bob"), "/api/compliance/" + hostile));
    }
    SECTION("caller with no grant") {
        check_refused(r.get(r.mint("dave"), "/api/compliance/" + hostile));
        CHECK(r.audit_rows("auth.fleet_read_required").empty());
    }
}

// A safe id from a service-scoped token is still refused with the fragment denial row.
TEST_CASE("legacy /api/compliance/{id}: PIN - a safe id from a service-scoped token keeps its denial row",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};

    auto res = r.get_policy(r.mint("bob", "printers"));
    CHECK(res.status == 403);
    auto denied = r.audit_rows("compliance.fragment.access_denied");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].result == "denied");
}

// The length floor is 256 bytes, inclusive.
TEST_CASE("legacy /api/compliance/{id}: a 256-byte id is served, a 257-byte id is refused",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");

    auto at = r.get(gary, "/api/compliance/" + std::string(256, 'p'));
    CHECK(at.status == 200); // an unknown id: no rows, and the read is audited
    CHECK(at.agent_ids.empty());
    CHECK(r.view_calls() == 1);

    r.audit_calls.clear();
    auto over = r.get(gary, "/api/compliance/" + std::string(257, 'p'));
    CHECK(over.status == 400);
    CHECK(r.audit_calls.empty());
}

// An unwired read gate is a 503 in the standard error envelope, never an ungated read.
TEST_CASE("legacy /api/compliance/{id}: an unwired fleet-read gate is an A4 503 with no row data",
          "[compliance][rest][authz][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn(), /*wire_gate=*/false};

    auto res = r.get_policy(r.mint("gary"));
    CHECK(res.status == 503);
    REQUIRE(res.j.is_object());
    CHECK(res.j["error"]["code"] == 503);
    CHECK(res.j["error"].contains("correlation_id"));
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, "bob-agent", "\"agents\""}));
    CHECK(r.view_calls() == 0);
}

// A policy store that cannot answer is a retryable A4 503, with no view row (nothing
// was read) and no row data.
TEST_CASE("legacy /api/compliance/{id}: a degraded policy store is an A4 503 with no view row",
          "[compliance][rest][authz][audit][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, s3_compliance_tpl);
    Rig r{db.dsn()};
    {
        pg::PgConn conn{PQconnectdb(r.dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult rn = pg::exec_params(
            conn.get(), "ALTER TABLE policy_store.policy_status RENAME TO policy_status_gone_s3",
            std::vector<std::string>{});
        REQUIRE(rn.status() == PGRES_COMMAND_OK);
    }

    auto res = r.get_policy(r.mint("gary"));
    CHECK(res.status == 503);
    REQUIRE(res.j.is_object());
    CHECK(res.j["error"]["code"] == 503);
    CHECK(res.j["error"].contains("correlation_id"));
    CHECK(res.j["error"]["retry_after_ms"].is_number());
    CHECK(has_none_of(res.body, {kBobMarker, kAliceMarker, "bob-agent", "\"agents\""}));
    CHECK(r.view_calls() == 0);
}

// PIN (no database): a status the model has no bucket for is counted in `total` and
// in no bucket. Decision for the unknown-status tally: pin today's behaviour, which
// is also the store aggregate's, so a global caller's body stays byte-identical to the aggregate;
// whether such a status should surface somewhere is a follow-up, not part of this change.
TEST_CASE("confined_policy_compliance: PIN - an unrecognised status is in total and in no bucket",
          "[compliance][model]") {
    std::vector<PolicyAgentStatus> rows(3);
    rows[0].agent_id = "a";
    rows[0].status = "compliant";
    rows[1].agent_id = "b";
    rows[1].status = "quarantined-future";
    rows[2].agent_id = "c";
    rows[2].status = "blocked";

    const authz::VisibleSet top{}; // unfiltered
    auto out = confined_policy_compliance(rows, top, "p");
    CHECK(out.visible.size() == 3);
    CHECK(out.summary.total == 3);
    CHECK(out.summary.compliant == 1);
    CHECK(out.summary.blocked == 1);
    CHECK(out.summary.non_compliant + out.summary.unknown + out.summary.fixing + out.summary.error == 0);
}
