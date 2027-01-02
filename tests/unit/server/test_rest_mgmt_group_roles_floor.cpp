/**
 * test_rest_mgmt_group_roles_floor.cpp — #2376, the THIRD surface found emitting
 * authorization topology under a securable outside the floor.
 *
 * `GET /api/v1/management-groups/{id}/roles` returns, for every assignment in the
 * group, `{group_id, principal_type, principal_id, role_name}` — i.e. who holds
 * what role. That is authorization topology in exactly the sense the #2376 floor
 * exists to protect, and the whole body is topology: unlike
 * `/api/v1/discover/permissions` there is no taxonomy half to preserve.
 *
 * It was gated ONLY on `ManagementGroup:Read`, which is deliberately NOT floored
 * (it gates ordinary group metadata and member lists; flooring it would be the
 * too-coarse mistake the floor avoids with `Security:Read`). So on an RBAC-off
 * install — the default — the legacy Read-allow handed the scoped role-assignment
 * graph to any authenticated session.
 *
 * Found by Hermes (pre-submission security pass) AFTER a 14-agent governance run
 * and a two-model adversarial panel had both passed the change. It is the third
 * instance of one shape: the floor SET was derived from "which securables gate the
 * routes this change touches" rather than "which routes emit authorization
 * topology". The fix is a second REQUIRED permission — the floored
 * `UserManagement:Read`, which already gates the equivalent `/api/v1/rbac/roles`.
 *
 * PG-gated: ManagementGroupStore is a Postgres store (ADR-0042), so the helper
 * SKIPs when YUZU_TEST_POSTGRES_DSN is unset and FAILs when it is set but broken.
 */

#include "management_group_store.hpp"
#include "mgmt_group_body_shape.hpp"
#include "mgmt_group_error.hpp"
#include "rbac_store.hpp"
#include "rest_api_v1.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePgShared
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp" // PG-backed RbacStore (ADR-0041)
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <array>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <regex>
#include <sstream>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

struct GroupRolesHarness {
    yuzu::test::ManagementGroupStorePg mgmt_bundle; // SKIPs without a PG DSN
    yuzu::test::RbacStorePg rbac_bundle;             // SKIPs without a PG DSN
    RbacStore& rbac = *rbac_bundle;
    /// Only the token-mint cases wire a token store (CRUD-only, so the process-wide shared clone
    /// is enough); every other case leaves the route's token_store null as before.
    std::optional<yuzu::test::ApiTokenStorePgShared> api_tokens;
    yuzu::MetricsRegistry metrics;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;

    /// Deny a specific (securable, operation) while leaving every other gate
    /// intact — `grant everything` cannot express "route gate yes, second gate no".
    std::function<bool(const std::string&, const std::string&)> perm_override{};

    /// guardian-confinement-2298 PR3 §3e sweep finding: empty ⇒ an ordinary
    /// session; a test sets this to prove a service-scoped token is refused
    /// even when it holds a leftover group row.
    std::string mock_token_scope_service;

    /// The MCP tier and the principal class the mock session carries. Defaults are an
    /// ordinary human session.
    std::string mock_mcp_tier;
    std::string mock_principal_kind{"human"};

    /// Rows the audit callback refuses to store, as "action|result" (the callback answers false).
    std::set<std::string> fail_audit;
    /// From the moment an `attempted` row is stored: the next resolution names another principal,
    /// or the permission gate denies (the post-attempted re-check of an audit-first write).
    bool other_principal_after_attempted = false;
    bool perm_revoked_after_attempted = false;
    /// How many times the route asked the fleet-wide `ManagementGroup:Write` permission.
    std::size_t write_probes = 0;
    /// Runs ONCE, at the first session resolution after an `attempted` row is stored (the
    /// re-check): the deterministic point for a change that lands between the route's checks and
    /// its write, e.g. deleting the group.
    std::function<void()> after_attempted_hook{};

    /// Every audit row the routes wrote, in order. The callbacks report success unless
    /// `fail_audit` names the row. `bound` is true for a row written through the session-bound
    /// writer (as production wires it) and `principal` is the session it named.
    struct AuditRow {
        std::string action;
        std::string result;
        std::string target_id;
        std::string detail;
        bool bound{false};
        std::string principal;
    };
    std::vector<AuditRow> audits;

    /// Number of recorded rows for `action` with the given `result`.
    [[nodiscard]] std::size_t audit_count(const std::string& action,
                                          const std::string& result) const {
        std::size_t n = 0;
        for (const auto& a : audits)
            if (a.action == action && a.result == result)
                ++n;
        return n;
    }

    [[nodiscard]] bool attempted_stored() const {
        for (const auto& a : audits)
            if (a.result == "attempted")
                return true;
        return false;
    }

    explicit GroupRolesHarness(bool with_token_store = false) {
        REQUIRE(rbac.is_open());
        if (with_token_store)
            api_tokens.emplace();

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            if (after_attempted_hook && attempted_stored()) {
                auto hook = std::move(after_attempted_hook);
                after_attempted_hook = nullptr;
                hook();
            }
            auth::Session s;
            s.username = (other_principal_after_attempted && attempted_stored()) ? "intruder"
                                                                                  : "tester";
            s.role = auth::Role::user;
            s.token_scope_service = mock_token_scope_service;
            s.mcp_tier = mock_mcp_tier;
            s.principal_kind = mock_principal_kind;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            if (type == "ManagementGroup" && op == "Write")
                ++write_probes;
            if ((perm_override && !perm_override(type, op)) ||
                (perm_revoked_after_attempted && attempted_stored())) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return false;
            }
            return true;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&,
                               const std::string& target_id, const std::string& detail) -> bool {
            if (fail_audit.contains(action + "|" + result))
                return false;
            audits.push_back({action, result, target_id, detail});
            return true;
        };

        // The session-bound writer, as `AuthRoutes::audit_as_session_fn()` is wired in
        // production: the row names the session it is handed, whatever the request resolves to.
        api.set_audit_as_session_fn(
            [this](const httplib::Request&, const auth::Session& session, const std::string&,
                   const std::string& action, const std::string& result, const std::string&,
                   const std::string& target_id, const std::string& detail) -> bool {
                if (fail_audit.contains(action + "|" + result))
                    return false;
                audits.push_back({action, result, target_id, detail, /*bound=*/true,
                                  session.username});
                return true;
            });

        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/&rbac,
                            /*mgmt_store=*/&*mgmt_bundle,
                            /*token_store=*/api_tokens ? api_tokens->get() : nullptr,
                            /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr,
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
                            /*directory_sync=*/nullptr);
    }
};

} // namespace

TEST_CASE("GET /management-groups/{id}/roles requires the floored UserManagement:Read",
          "[pg][rest][mgmt_group][authz][floor]") {
    GroupRolesHarness h;

    // A group id must match the route's [a-f0-9]+ pattern.
    ManagementGroup g;
    g.name = "floor-test";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;

    SECTION("denied without UserManagement:Read, even holding ManagementGroup:Read") {
        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "UserManagement" && op == "Read");
        };
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        // This is the assertion that closes the leak: the route's own
        // ManagementGroup:Read is satisfied, and it still refuses.
        CHECK(res->status == 403);
    }

    SECTION("allowed when the caller holds both") {
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        CHECK(res->status == 200);
    }

    SECTION("a leftover ITServiceOwner row on THIS group does not admit without UserManagement:Read") {
        // The group-scoped read route is gone: the only authority is the fleet-wide, floored
        // UserManagement:Read on top of ManagementGroup:Read, so a caller who holds a leftover
        // row (planted by SQL: the store refuses a group-scoped ITServiceOwner) is refused.
        yuzu::test::plant_group_role_row_confirmed(
            h.mgmt_bundle.dsn(), *h.mgmt_bundle,
            GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});

        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "UserManagement" && op == "Read");
        };
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("forbidden") != std::string::npos);
        for (const auto& a : h.audits)
            CHECK(a.action.rfind("management_group.", 0) != 0);
    }

    SECTION("a non-owner is still denied even when someone ELSE holds a leftover row") {
        // The caller's own authority decides, never the group's rows: a leftover row held by
        // another principal changes nothing for this caller.
        yuzu::test::plant_group_role_row_confirmed(
            h.mgmt_bundle.dsn(), *h.mgmt_bundle,
            GroupRoleAssignment{gid, "user", "someone-else", "ITServiceOwner"});

        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "UserManagement" && op == "Read");
        };
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        CHECK(res->status == 403);
    }

    SECTION("still denied when the route's OWN gate fails — the first gate is unchanged") {
        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "ManagementGroup" && op == "Read");
        };
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        CHECK(res->status == 403);
    }

    SECTION("guardian-confinement-2298 §3e: a leftover ITServiceOwner row does NOT "
             "save a service-scoped token") {
        // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
        yuzu::test::plant_group_role_row_confirmed(
            h.mgmt_bundle.dsn(), *h.mgmt_bundle,
            GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});

        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "UserManagement" && op == "Read");
        };
        h.mock_token_scope_service = "printers";
        auto res = h.sink.Get("/api/v1/management-groups/" + gid + "/roles");
        REQUIRE(res);
        CHECK(res->status == 403);
    }
}

// ---------------------------------------------------------------------------
// #7858: the roles listing is the remediation read for a leftover row, so a degraded store must
// answer a retryable 503, never a 200 with an empty list that reads as "this group has no roles".
// A genuinely empty group still answers 200 with an empty list, and a populated one is unchanged.
// ---------------------------------------------------------------------------

TEST_CASE("GET /management-groups/{id}/roles: an empty group is 200 [], a populated one lists "
          "every row including a leftover ITServiceOwner row",
          "[pg][rest][mgmt_group][roles][degrade]") {
    GroupRolesHarness h;

    ManagementGroup g;
    g.name = "roles-listing";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    auto empty = h.sink.Get(path);
    REQUIRE(empty);
    CHECK(empty->status == 200);
    auto empty_body = nlohmann::json::parse(empty->body);
    REQUIRE(empty_body.contains("data"));
    CHECK(empty_body["data"].is_array());
    CHECK(empty_body["data"].empty());

    REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "alice", "Viewer"}).has_value());
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "bob", "ITServiceOwner"});

    auto full = h.sink.Get(path);
    REQUIRE(full);
    CHECK(full->status == 200);
    auto full_body = nlohmann::json::parse(full->body);
    REQUIRE(full_body["data"].is_array());
    REQUIRE(full_body["data"].size() == 2);
    CHECK(full_body["data"][0]["role_name"] == "ITServiceOwner");
    CHECK(full_body["data"][0]["principal_id"] == "bob");
    CHECK(full_body["data"][1]["role_name"] == "Viewer");
}

TEST_CASE("GET /management-groups/{id}/roles: a degraded store is a retryable 503, never an empty "
          "200",
          "[rest][mgmt_group][roles][degrade]") {
    // No database: a construct-invalid pool leaves the store closed, so every read degrades.
    yuzu::server::pg::PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore closed_store{pool};
    REQUIRE_FALSE(closed_store.is_open());

    yuzu::MetricsRegistry metrics;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink;
    auto auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "tester";
        s.role = auth::Role::user;
        s.principal_kind = "human";
        return s;
    };
    auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) { return true; };
    auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&) { return true; };
    api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                        /*rbac_store=*/nullptr,
                        /*mgmt_store=*/&closed_store,
                        /*token_store=*/nullptr,
                        /*quarantine_store=*/nullptr,
                        /*response_store=*/nullptr,
                        /*instruction_store=*/nullptr,
                        /*execution_tracker=*/nullptr,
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
                        /*directory_sync=*/nullptr);

    auto res = sink.Get("/api/v1/management-groups/deadbeef0000/roles");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    auto body = nlohmann::json::parse(res->body);
    CHECK_FALSE(body.contains("data"));
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == 503);
    CHECK(body["error"]["message"] == "management group store read degraded");
    CHECK(body["error"]["retry_after_ms"] == 2000);
    // The store's own text is never echoed.
    CHECK(res->body.find("yuzu_invalid_keyword") == std::string::npos);
}

// ---------------------------------------------------------------------------
// guardian-confinement-2298 PR3 §3e sweep finding: POST/DELETE on this same
// path had ZERO existing test coverage and used a direct
// rbac_store->check_permission call bypassing require_permission (the §3a
// flip) entirely. Fixed to route through perm_fn's probe-response form
// (matching the GET handler above); a service-scoped token is refused at the gate
// (same reasoning as GET's section above).
// ---------------------------------------------------------------------------

TEST_CASE("POST /management-groups/{id}/roles: fleet-wide ManagementGroup:Write "
          "grant is sufficient (regression)",
          "[pg][rest][mgmt_group][authz][security_scope]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-post";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;

    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 201);
}

TEST_CASE("POST /management-groups/{id}/roles: an over-long principal_id is a 400 and writes no "
          "grant (#6969)",
          "[pg][rest][mgmt_group][6969]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-cap";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    auto over = h.sink.Post(path, R"({"principal_id":")" + std::string(1025, 'x') +
                                      R"(","role_name":"Viewer"})");
    REQUIRE(over);
    CHECK(over->status == 400);
    CHECK(over->body.find("principal_type, principal_id and role_name must be 1-1024 bytes") !=
          std::string::npos);
    CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
    // The rule is applied before the `attempted` row: a value that can never be stored burns none.
    CHECK(h.audits.empty());

    auto at_cap = h.sink.Post(path, R"({"principal_id":")" + std::string(1024, 'x') +
                                        R"(","role_name":"Viewer"})");
    REQUIRE(at_cap);
    CHECK(at_cap->status == 201);
}

TEST_CASE("DELETE /management-groups/{id}/roles: a row over the assign cap is still removable, and "
          "the audit detail is bounded (#6969)",
          "[pg][rest][mgmt_group][6969]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-del-cap";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    // A 5000-byte id matches nothing, so the delete is a no-op, but the route answers and audits it.
    h.audits.clear();
    auto res = h.sink.dispatch("DELETE", path,
                               R"({"principal_id":")" + std::string(5000, 'x') +
                                   R"(","role_name":")" + std::string(3000, 'r') + R"("})",
                               "application/json");
    REQUIRE(res);
    CHECK(res->status == 200);
    // Audit-first: the `attempted` row carries the bounded pair, the outcome row adds the tail.
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == "management_group.unassign_role");
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].detail == std::string(1024, 'x') + "~:" + std::string(1024, 'r') + "~");
    CHECK(h.audits[1].detail ==
          std::string(1024, 'x') + "~:" + std::string(1024, 'r') + "~; removed=false");

    // A value that fits is recorded whole, byte for byte, as before.
    h.audits.clear();
    auto small = h.sink.dispatch("DELETE", path, R"({"principal_id":"jane","role_name":"Viewer"})",
                                 "application/json");
    REQUIRE(small);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].detail == "jane:Viewer; removed=false");

    // The cut never splits a multi-byte character: 1023 ASCII bytes then a 2-byte character puts
    // byte 1024 inside the character, so the cut backs up to 1023.
    h.audits.clear();
    auto split = h.sink.dispatch("DELETE", path,
                                 R"({"principal_id":")" + std::string(1023, 'x') + "\xC3\xA9" +
                                     std::string(10, 'y') + R"(","role_name":"Viewer"})",
                                 "application/json");
    REQUIRE(split);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].detail == std::string(1023, 'x') + "~:Viewer; removed=false");

    // A 3-byte character (U+20AC) and a 4-byte one (U+1F600) straddling the cap back up over
    // two and three continuation bytes, and a character that ends exactly at the cap is kept
    // whole with the cut after it. A value of exactly 1024 bytes is recorded whole, no marker.
    struct CutCase {
        std::string value;
        std::string expected;
        const char* what;
    };
    const std::vector<CutCase> cut_cases = {
        {std::string(1022, 'x') + "\xE2\x82\xAC" + "yy", std::string(1022, 'x') + "~",
         "3-byte character straddling the cap"},
        {std::string(1021, 'x') + "\xF0\x9F\x98\x80" + "yy", std::string(1021, 'x') + "~",
         "4-byte character straddling the cap"},
        {std::string(1022, 'x') + "\xC3\xA9" + "yy", std::string(1022, 'x') + "\xC3\xA9" + "~",
         "2-byte character ending exactly at the cap"},
        {std::string(1024, 'x'), std::string(1024, 'x'), "exactly 1024 bytes, whole"},
    };
    for (const auto& c : cut_cases) {
        INFO(c.what);
        h.audits.clear();
        auto r = h.sink.dispatch("DELETE", path,
                                 R"({"principal_id":")" + c.value + R"(","role_name":"Viewer"})",
                                 "application/json");
        REQUIRE(r);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].detail == c.expected + ":Viewer"); // the attempted row, same bounded key
        CHECK(h.audits[1].detail == c.expected + ":Viewer; removed=false");
    }
}

TEST_CASE("POST /management-groups/{id}/roles: ForensicsAnalyst is refused at group scope exactly "
          "like the other fleet-only roles (#4990)",
          "[pg][rest][mgmt_group][authz][security_scope][forensics_analyst]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-fa";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;

    // The refusal is the same status as every other non-delegable role, and nothing is stored.
    for (const char* role : {"ForensicsAnalyst", "Reviewer", "Administrator"}) {
        INFO(role);
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                               std::string(R"({"principal_id":"someone","role_name":")") + role +
                                   R"("})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("only Operator and Viewer roles can be delegated") != std::string::npos);
    }
    CHECK(h.mgmt_bundle->get_group_roles(gid).empty());

    // Operator is still delegable, so the refusal above is the role and not the route.
    auto ok = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                          R"({"principal_id":"someone","role_name":"Operator"})");
    REQUIRE(ok);
    CHECK(ok->status == 201);
}

// The group-scope allow-list keeps a management-group-scoped Forensics:Read grant from being
// authored through this route (the store also refuses the two built-in roles that hold it, #7858,
// but not a custom role carrying it). The Forensics response-read resolver has no scoped branch
// (#4990), so this pin guards the older per-device scoped Forensics gate (app_usage_routes.cpp and
// the MCP get_agent_app_usage tool), a different consumer outside that finding. This case derives
// the answer from the real handler and the real seeded role list, so widening the list fails here
// by name rather than passing because a hand-copied list in a test moved with it.
TEST_CASE("POST /management-groups/{id}/roles: the group-scope allow-list is exactly "
          "{Operator, Viewer}; widening it makes the per-device scoped Forensics:Read gate reachable "
          "(re-review that gate, #4990)",
          "[pg][rest][mgmt_group][authz][security_scope][forensics_analyst]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-allowlist";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;

    // Every seeded role, plus names that are not roles at all.
    std::set<std::string> names;
    for (const auto& r : h.rbac.list_roles())
        names.insert(r.name);
    REQUIRE(names.contains("ForensicsAnalyst"));
    REQUIRE(names.contains("Administrator"));
    names.insert({"NoSuchRole", "operator", "VIEWER"});

    std::set<std::string> accepted;
    int n = 0;
    for (const auto& role : names) {
        INFO(role);
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"p)" + std::to_string(n++) +
                                   R"(","role_name":")" + role + R"("})");
        REQUIRE(res);
        if (res->status == 201)
            accepted.insert(role);
        else
            CHECK(res->status == 403);
    }
    CHECK(accepted == std::set<std::string>{"Operator", "Viewer"});
    CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 2);
}

TEST_CASE("POST /management-groups/{id}/roles: a leftover ITServiceOwner row does NOT admit "
          "without ManagementGroup:Write",
          "[pg][rest][mgmt_group][authz][security_scope]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-post2";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});

    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write");
    };
    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("forbidden") != std::string::npos);
    CHECK(h.write_probes == 1); // the first gate only; no re-check ran
    CHECK(h.audits.empty());    // no management_group.* row: the gate refused first
    CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1); // only the planted row
}

TEST_CASE("POST /management-groups/{id}/roles: a service-scoped token is denied "
          "even holding a leftover ITServiceOwner row",
          "[pg][rest][mgmt_group][authz][security_scope]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-post3";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});

    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write");
    };
    h.mock_token_scope_service = "printers";
    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("DELETE /management-groups/{id}/roles: fleet-wide ManagementGroup:Write "
          "grant is sufficient (regression)",
          "[pg][rest][mgmt_group][authz][security_scope]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-del";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    auto assigned = h.mgmt_bundle->assign_role(
        GroupRoleAssignment{gid, "user", "someone", "Viewer"});
    REQUIRE(assigned.has_value());

    // TestRouteSink's Delete() convenience wrapper takes no body; the
    // handler parses one, so dispatch() is called directly (mirrors Post/Put).
    auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"someone","role_name":"Viewer"})",
                               "application/json");
    REQUIRE(res);
    CHECK(res->status == 200);
}

TEST_CASE("DELETE /management-groups/{id}/roles: a service-scoped token is denied "
          "even holding a leftover ITServiceOwner row",
          "[pg][rest][mgmt_group][authz][security_scope]") {
    GroupRolesHarness h;
    ManagementGroup g;
    g.name = "floor-test-del3";
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    const std::string gid = *grp;
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});

    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write");
    };
    h.mock_token_scope_service = "printers";
    auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"tester","role_name":"ITServiceOwner"})",
                               "application/json");
    REQUIRE(res);
    CHECK(res->status == 403);
}

// ---------------------------------------------------------------------------
// A leftover group-scoped ITServiceOwner row (the store refuses to author one; only a direct database
// write leaves it behind) confers no authority at any role route or at the
// service-token mint. Authority is the fleet-wide permission alone: GET roles needs
// ManagementGroup:Read and UserManagement:Read, POST and DELETE roles and the mint need
// ManagementGroup:Write. Every case plants the row through the SQL seam and confirms the
// LISTING read sees it first, so a refusal cannot pass because the row was never stored.
// ---------------------------------------------------------------------------

namespace {

struct StaleOwnerRowFixture {
    GroupRolesHarness h;
    std::string gid;

    StaleOwnerRowFixture(const char* group_name, bool caller_holds_row = true,
                         bool with_token_store = false)
        : h(with_token_store) {
        ManagementGroup g;
        g.name = group_name;
        g.membership_type = "static";
        g.created_by = "tester";
        auto grp = h.mgmt_bundle->create_group(g);
        REQUIRE(grp.has_value());
        gid = *grp;
        if (caller_holds_row) {
            // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
            yuzu::test::plant_group_role_row_confirmed(
                h.mgmt_bundle.dsn(), *h.mgmt_bundle,
                GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});
        }
    }

    // The fleet-wide permissions are denied for every case below: only the leftover row is left,
    // and it must admit nothing.
    void deny_fleet_wide() {
        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !((securable == "ManagementGroup" && op == "Write") ||
                     (securable == "UserManagement" && op == "Read"));
        };
    }

    std::unique_ptr<httplib::Response> del(const std::string& body) {
        return h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles", body,
                               "application/json");
    }
};

constexpr const char* kViewerRow = R"({"principal_id":"someone","role_name":"Viewer"})";

} // namespace

TEST_CASE("management-group roles routes: a leftover owner row admits no session kind on GET, POST "
          "or DELETE (nine cells)",
          "[pg][rest][mgmt_group][authz][owner_gate]") {
    struct Kind {
        const char* label;
        const char* tier;
        const char* principal_kind;
    };
    // An ordinary human session (admitted by the row before), an MCP-tier session and an
    // engine-classed session: all refused now, by the missing fleet-wide permission.
    for (const Kind& kind : {Kind{"human", "", "human"}, Kind{"readonly tier", "readonly", "human"},
                             Kind{"engine", "", "engine"}}) {
        INFO(kind.label);
        StaleOwnerRowFixture f((std::string("owner-gate-") + kind.label).c_str());
        f.deny_fleet_wide();
        f.h.mock_mcp_tier = kind.tier;
        f.h.mock_principal_kind = kind.principal_kind;

        auto get = f.h.sink.Get("/api/v1/management-groups/" + f.gid + "/roles");
        REQUIRE(get);
        CHECK(get->status == 403);
        CHECK(get->body.find("forbidden") != std::string::npos);

        f.h.write_probes = 0;
        auto post = f.h.sink.Post("/api/v1/management-groups/" + f.gid + "/roles", kViewerRow);
        REQUIRE(post);
        CHECK(post->status == 403);
        CHECK(post->body.find("forbidden") != std::string::npos);
        CHECK(f.h.write_probes == 1);

        f.h.write_probes = 0;
        auto del = f.del(kViewerRow);
        REQUIRE(del);
        CHECK(del->status == 403);
        CHECK(del->body.find("forbidden") != std::string::npos);
        CHECK(f.h.write_probes == 1);

        CHECK(f.h.mgmt_bundle->get_group_roles(f.gid).size() == 1); // only the leftover row
        for (const auto& a : f.h.audits)
            CHECK(a.action.rfind("management_group.", 0) != 0);
    }
}

TEST_CASE("DELETE /management-groups/{id}/roles: a caller holding only a leftover owner row can "
          "remove no row at all",
          "[pg][rest][mgmt_group][authz][owner_gate]") {
    StaleOwnerRowFixture f("owner-gate-delete");
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        f.h.mgmt_bundle.dsn(), *f.h.mgmt_bundle,
        GroupRoleAssignment{f.gid, "user", "peer", "ITServiceOwner"});
    REQUIRE(f.h.mgmt_bundle->assign_role(GroupRoleAssignment{f.gid, "user", "op1", "Operator"})
                .has_value());
    f.deny_fleet_wide();

    // An Operator row, a peer owner row and the caller's own row: one refusal each, one text.
    for (const char* body : {R"({"principal_id":"op1","role_name":"Operator"})",
                             R"({"principal_id":"peer","role_name":"ITServiceOwner"})",
                             R"({"principal_id":"tester","role_name":"ITServiceOwner"})"}) {
        INFO(body);
        auto res = f.del(body);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("forbidden") != std::string::npos);
        CHECK(res->body.find("can remove only") == std::string::npos);
        CHECK(res->body.find("can be delegated") == std::string::npos);
    }
    CHECK(f.h.mgmt_bundle->get_group_roles(f.gid).size() == 3); // nothing removed
    CHECK(f.h.audits.empty());
}

TEST_CASE("DELETE /management-groups/{id}/roles: a fleet-wide ManagementGroup:Write holder may "
          "still remove an ITServiceOwner row",
          "[pg][rest][mgmt_group][authz][owner_gate]") {
    StaleOwnerRowFixture f("owner-gate-delete-fleet", /*caller_holds_row=*/false);
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner (the DELETE path stays
    // unrestricted so an existing row is removable).
    yuzu::test::plant_group_role_row(f.h.mgmt_bundle.dsn(),
                                     GroupRoleAssignment{f.gid, "user", "peer", "ITServiceOwner"});

    auto res = f.del(R"({"principal_id":"peer","role_name":"ITServiceOwner"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.h.mgmt_bundle->get_group_roles(f.gid).empty());
}

TEST_CASE("DELETE /management-groups/{id}/roles: removing an ITServiceOwner row writes the "
          "audit-first rows",
          "[pg][rest][mgmt_group][authz][owner_gate]") {
    StaleOwnerRowFixture f("owner-gate-delete-fleet-audit", /*caller_holds_row=*/false);
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        f.h.mgmt_bundle.dsn(), *f.h.mgmt_bundle,
        GroupRoleAssignment{f.gid, "user", "peer", "ITServiceOwner"});

    auto res = f.del(R"({"principal_id":"peer","role_name":"ITServiceOwner"})");
    REQUIRE(res);
    CHECK(res->status == 200);

    // Audit-first, as for any removal: the `attempted` row, then the outcome row, both keyed on
    // the removed pair.
    REQUIRE(f.h.audits.size() == 2);
    CHECK(f.h.audits[0].action == "management_group.unassign_role");
    CHECK(f.h.audits[0].result == "attempted");
    CHECK(f.h.audits[0].detail == "peer:ITServiceOwner");
    CHECK(f.h.audits[1].action == "management_group.unassign_role");
    CHECK(f.h.audits[1].result == "success");
    CHECK(f.h.audits[1].detail == "peer:ITServiceOwner; removed=true");
}

TEST_CASE("DELETE /management-groups/{id}/roles: a fleet-wide ManagementGroup:Write holder removes "
          "a row of any role name",
          "[pg][rest][mgmt_group][authz][owner_gate]") {
    StaleOwnerRowFixture f("owner-gate-delete-any-role", /*caller_holds_row=*/false);
    // Planted by SQL: a role name the routes would never delegate.
    yuzu::test::plant_group_role_row_confirmed(
        f.h.mgmt_bundle.dsn(), *f.h.mgmt_bundle,
        GroupRoleAssignment{f.gid, "user", "peer", "SomeCustomRole"});

    auto res = f.del(R"({"principal_id":"peer","role_name":"SomeCustomRole"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("\"removed\":true") != std::string::npos);
    CHECK(f.h.mgmt_bundle->get_group_roles(f.gid).empty());
}

// ---------------------------------------------------------------------------
// The REST service-scoped token mint (POST /api/v1/tokens with scope_service) needs the
// fleet-wide ManagementGroup:Write and nothing else: a role row held on the "Service: <name>"
// group does not admit. The check is reached only with RBAC enabled.
// ---------------------------------------------------------------------------

namespace {

constexpr const char* kServiceGroup = "Service: payroll";
constexpr const char* kMintDeniedText =
    "minting a service-scoped token requires the ManagementGroup:Write permission";

struct MintFixture : StaleOwnerRowFixture {
    explicit MintFixture(bool caller_holds_row = true, bool fleet_wide = false)
        : StaleOwnerRowFixture(kServiceGroup, caller_holds_row, /*with_token_store=*/true) {
        REQUIRE(h.rbac.set_rbac_enabled(true).has_value());
        if (!fleet_wide)
            deny_fleet_wide();
    }
};

auto mint_service_token(MintFixture& f) {
    const auto expires_at = static_cast<std::int64_t>(std::time(nullptr)) + 3600;
    return f.h.sink.Post("/api/v1/tokens",
                         R"({"name":"owner-gate-mint","scope_service":"payroll","expires_at":)" +
                             std::to_string(expires_at) + "}");
}

} // namespace

TEST_CASE("POST /tokens: a leftover owner row on the service group does not mint a service-scoped "
          "token",
          "[pg][rest][token][authz][owner_gate]") {
    MintFixture f;
    auto res = mint_service_token(f);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find(kMintDeniedText) != std::string::npos);
    CHECK(res->body.find("ITServiceOwner") == std::string::npos);
    CHECK(res->body.find("payroll") == std::string::npos); // the service name is not echoed
    const auto tokens = f.h.api_tokens.value()->list_tokens();
    REQUIRE(tokens.has_value());
    CHECK(tokens->empty());
}

TEST_CASE("POST /tokens: a fleet-wide ManagementGroup:Write holder mints a service-scoped token",
          "[pg][rest][token][authz][owner_gate]") {
    MintFixture f(/*caller_holds_row=*/false, /*fleet_wide=*/true);
    auto res = mint_service_token(f);
    REQUIRE(res);
    CHECK(res->status == 201);
    const auto tokens = f.h.api_tokens.value()->list_tokens();
    REQUIRE(tokens.has_value());
    CHECK(tokens->size() == 1);
}

TEST_CASE("POST /tokens: a caller without the permission and without a row is refused",
          "[pg][rest][token][authz][owner_gate]") {
    MintFixture f(/*caller_holds_row=*/false);
    auto res = mint_service_token(f);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find(kMintDeniedText) != std::string::npos);
    const auto tokens = f.h.api_tokens.value()->list_tokens();
    REQUIRE(tokens.has_value());
    CHECK(tokens->empty());
}

TEST_CASE("POST /tokens: a leftover owner row admits neither an MCP-tier nor an engine-classed "
          "session, and the no-tier human is refused too",
          "[pg][rest][token][authz][owner_gate]") {
    {
        MintFixture f;
        f.h.mock_mcp_tier = "readonly";
        auto res = mint_service_token(f);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find(kMintDeniedText) != std::string::npos);

        // The same caller without a tier is refused as well: there is no arm to carry it.
        f.h.mock_mcp_tier.clear();
        auto again = mint_service_token(f);
        REQUIRE(again);
        CHECK(again->status == 403);
        CHECK(again->body.find(kMintDeniedText) != std::string::npos);
    }
    {
        MintFixture f;
        f.h.mock_principal_kind = "engine";
        auto res = mint_service_token(f);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find(kMintDeniedText) != std::string::npos);
    }
}

TEST_CASE("POST /tokens: a service-scoped session is refused by the route's own ApiToken:Write "
          "gate, not by the ManagementGroup:Write check",
          "[pg][rest][token][authz][owner_gate]") {
    MintFixture f(/*caller_holds_row=*/true, /*fleet_wide=*/true);
    f.h.mock_token_scope_service = "payroll";
    f.h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ApiToken" && op == "Write"); // the default-deny a scoped token meets
    };
    auto res = mint_service_token(f);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find(kMintDeniedText) == std::string::npos);
    const auto tokens = f.h.api_tokens.value()->list_tokens();
    REQUIRE(tokens.has_value());
    CHECK(tokens->empty());
}

// Member and role writes: text validation first, then the store result decides the answer.
// A NUL or other control byte in an identifier is a 400 with a denied audit row and no change;
// a store error is a 503 with a failure audit row; the success row and the 2xx body appear only
// after the store call reported success.
// ---------------------------------------------------------------------------

namespace {

/// Create a static group for a test and return its id.
std::string make_group(GroupRolesHarness& h, const std::string& name) {
    ManagementGroup g;
    g.name = name;
    g.membership_type = "static";
    g.created_by = "tester";
    auto grp = h.mgmt_bundle->create_group(g);
    REQUIRE(grp.has_value());
    return *grp;
}

/// Drop one table of the per-test management-group schema so the next write to it fails.
void drop_mgmt_table(GroupRolesHarness& h, const char* qualified_table) {
    yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult d{
        PQexec(conn.get(), (std::string("DROP TABLE ") + qualified_table).c_str())};
    REQUIRE(d.ok());
}

} // namespace

TEST_CASE("POST /management-groups/{id}/members: a control byte in agent_id is refused 400 with a "
          "denied row and no member added",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-add");

    for (const char* body : {R"({"agent_id":"a\u0000b"})", R"({"agent_id":"a\tb"})",
                             R"({"agent_id":"a\u001bb"})", R"({"agent_id":"a\u007fb"})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/members", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"added\":true") == std::string::npos);
        CHECK(h.mgmt_bundle->get_members(gid).empty());

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.add_member");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "invalid_agent_id");
    }
}

TEST_CASE("POST /management-groups/{id}/members: a clean agent_id is added and audited as success",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-add-ok");

    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/members",
                           R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->body.find("\"added\":true") != std::string::npos);
    CHECK(h.mgmt_bundle->get_members(gid).size() == 1);
    // Audit-first (#7074): an `attempted` row precedes the success row.
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == "management_group.add_member");
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == "management_group.add_member");
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "agent-1 agent_known=unreadable"); // this harness wires no AuthDB
}

TEST_CASE("POST /management-groups/{id}/members: a store error answers 503 with a failure row, "
          "never the added body or a success row",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-add-fault");
    drop_mgmt_table(h, "management_group_store.management_group_members");

    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/members",
                           R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"added\":true") == std::string::npos);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());

    CHECK(h.audit_count("management_group.add_member", "success") == 0);
    // Audit-first (#7074): an `attempted` row precedes the failure row.
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == "management_group.add_member");
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == "management_group.add_member");
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error agent-1");
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: a control byte in the agent id is "
          "refused 400 with a denied row and the member is kept",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-remove");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    const std::vector<std::string> ids = {
        std::string("agent") + '\0' + "x" + "1",
        std::string("agent") + '\t' + "1",
        std::string("agent") + '\x1b' + "1",
        std::string("agent") + '\x7f' + "1",
    };
    for (const auto& id : ids) {
        INFO("agent id length " << id.size());
        h.audits.clear();
        auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/members/" + id);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"removed\":true") == std::string::npos);
        CHECK(h.mgmt_bundle->get_members(gid).size() == 1);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.remove_member");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "invalid_agent_id");
    }

    // A clean id removes the member and audits success.
    h.audits.clear();
    auto ok = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/members/agent-1");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(ok->body.find("\"removed\":true") != std::string::npos);
    CHECK(h.mgmt_bundle->get_members(gid).empty());
    // Audit-first (#7074): an `attempted` row precedes the success row.
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].result == "success");
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: a store error answers 503 with a "
          "failure row, never the removed body or a success row",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-remove-fault");
    drop_mgmt_table(h, "management_group_store.management_group_members");

    auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/members/agent-1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"removed\":true") == std::string::npos);

    CHECK(h.audit_count("management_group.remove_member", "success") == 0);
    // Audit-first (#7074): an `attempted` row precedes the failure row.
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].action == "management_group.remove_member");
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == "management_group.remove_member");
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error agent-1");
}

TEST_CASE("DELETE /management-groups/{id}/roles: a control byte in a field is refused 400 with a "
          "denied row and the grant is kept",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-unassign");
    REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "someone", "Viewer"})
                .has_value());

    struct Case {
        const char* body;
        const char* detail;
    };
    const Case cases[] = {
        {R"({"principal_id":"someone","role_name":"View\u0000er"})", "invalid_role_name"},
        {R"({"principal_id":"someone","role_name":"View\ter"})", "invalid_role_name"},
        {R"({"principal_id":"some\u0000one","role_name":"Viewer"})", "invalid_principal_id"},
        {R"({"principal_id":"some\u001bone","role_name":"Viewer"})", "invalid_principal_id"},
        {R"({"principal_type":"us\u0000er","principal_id":"someone","role_name":"Viewer"})",
         "invalid_principal_type"},
    };
    for (const auto& c : cases) {
        INFO(c.body);
        h.audits.clear();
        auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles", c.body,
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"unassigned\":true") == std::string::npos);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.unassign_role");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == c.detail);
    }

    // A clean request removes the grant and audits success.
    h.audits.clear();
    auto ok = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                              R"({"principal_id":"someone","role_name":"Viewer"})",
                              "application/json");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(ok->body.find("\"unassigned\":true") != std::string::npos);
    CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].detail == "someone:Viewer");
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "someone:Viewer; removed=true");
}

TEST_CASE("DELETE /management-groups/{id}/roles: a store error answers 503 with a failure row, "
          "never the unassigned body or a success row",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-unassign-fault");
    drop_mgmt_table(h, "management_group_store.management_group_roles");

    auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"someone","role_name":"Viewer"})",
                               "application/json");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"unassigned\":true") == std::string::npos);

    CHECK(h.audit_count("management_group.unassign_role", "success") == 0);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == "management_group.unassign_role");
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error someone:Viewer");
}

TEST_CASE("POST /management-groups/{id}/roles: a control byte in principal_id is refused 400 with "
          "a denied row and nothing is stored",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-assign");

    for (const char* body : {R"({"principal_id":"some\u0000one","role_name":"Viewer"})",
                             R"({"principal_id":"some\tone","role_name":"Viewer"})",
                             R"({"principal_id":"some\u007fone","role_name":"Operator"})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"assigned\":true") == std::string::npos);
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.assign_role");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "invalid_principal_id");
    }

    // The clean control still assigns and audits success.
    h.audits.clear();
    auto ok = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                          R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(ok);
    CHECK(ok->status == 201);
    CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "someone:Viewer");
}

// ---------------------------------------------------------------------------
// A well-formed id that names no group is a 404 (the caller's mistake), not a retryable 503,
// and it writes no failure row. Ids that are not valid UTF-8 are refused 400 before the store.
// ---------------------------------------------------------------------------

TEST_CASE("POST /management-groups/{id}/members: a group id naming no group answers 404 with no "
          "audit row and no retry hint",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;

    auto res = h.sink.Post("/api/v1/management-groups/deadbeef0000/members",
                           R"({"agent_id":"agent-1"})");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->body.find("\"added\":true") == std::string::npos);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"] == "group not found");
    CHECK_FALSE(body["error"]["retry_after_ms"].is_number());

    CHECK(h.audits.empty());
    CHECK(h.mgmt_bundle->get_members("deadbeef0000").empty());
}

TEST_CASE("POST /management-groups/{id}/roles: a group id naming no group answers 404 with no "
          "audit row and no retry hint",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;

    auto res = h.sink.Post("/api/v1/management-groups/deadbeef0000/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->body.find("\"assigned\":true") == std::string::npos);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"] == "group not found");
    CHECK_FALSE(body["error"]["retry_after_ms"].is_number());

    CHECK(h.audits.empty());
    CHECK(h.mgmt_bundle->get_group_roles("deadbeef0000").empty());
}

TEST_CASE("POST /management-groups/{id}/roles: a store error on an existing group still answers "
          "503 with a failure row",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-assign-fault");
    drop_mgmt_table(h, "management_group_store.management_group_roles");

    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("\"assigned\":true") == std::string::npos);
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_number());

    CHECK(h.audit_count("management_group.assign_role", "success") == 0);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[1].action == "management_group.assign_role");
    CHECK(h.audits[1].result == "failure");
    CHECK(h.audits[1].target_id == gid);
    CHECK(h.audits[1].detail == "store_error someone:Viewer");
}

TEST_CASE("POST /management-groups/{id}/roles: a role name with a control byte is refused 400 "
          "with a denied row, not a 403",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-assign-role");

    for (const char* body : {R"({"principal_id":"someone","role_name":"View\u0000er"})",
                             R"({"principal_id":"someone","role_name":"View\ter"})",
                             R"({"principal_id":"someone","role_name":"View\u001ber"})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("role name must be valid text without control characters") !=
              std::string::npos);
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.assign_role");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "invalid_role_name");
    }
}

TEST_CASE("POST /management-groups/{id}/members: a body that is not valid UTF-8 JSON is refused "
          "400 and nothing is added",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-add-utf8");

    const std::string body = std::string(R"({"agent_id":"a)") + "\xff" + R"(b"})";
    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/members", body);
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("\"added\":true") == std::string::npos);
    CHECK(h.mgmt_bundle->get_members(gid).empty());
    CHECK(h.audit_count("management_group.add_member", "success") == 0);
    CHECK(h.audit_count("management_group.add_member", "failure") == 0);
}

TEST_CASE("DELETE /management-groups/{id}/members/{agent}: an agent id that is not valid UTF-8 is "
          "refused 400 with a denied row and the member is kept",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-validate-remove-utf8");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());

    const std::vector<std::string> ids = {
        std::string("agent") + "\xff" + "1",         // stray byte
        std::string("agent") + "\xc0\x80" + "1",     // overlong NUL
        std::string("agent") + "\xed\xa0\x80" + "1", // surrogate
        std::string("agent") + "\xf4\x90\x80\x80",   // above U+10FFFF
    };
    for (const auto& id : ids) {
        INFO("agent id length " << id.size());
        h.audits.clear();
        auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/members/" + id);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("\"removed\":true") == std::string::npos);
        CHECK(h.mgmt_bundle->get_members(gid).size() == 1);

        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].action == "management_group.remove_member");
        CHECK(h.audits[0].result == "denied");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "invalid_agent_id");
    }
}

// Dave's review of #7376, item 1: the audit write for a refused value comes AFTER the permission
// gate on every management-group mutation, so a caller with no rights on the group adds no
// audit rows for it. Each case sends a value the handler would otherwise refuse and audit.
TEST_CASE("management-group mutations: a caller without ManagementGroup:Write gets 403 and no "
          "audit row, whatever the field values hold (a body that is not an object of strings is "
          "400 first)",
          "[pg][rest][mgmt_group][validation][authz]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-gate-before-audit");
    REQUIRE(h.mgmt_bundle->add_member(gid, "agent-1").has_value());
    REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "someone", "Viewer"})
                .has_value());
    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write");
    };

    SECTION("assign role: a role name with a control byte") {
        for (const char* body : {R"({"principal_id":"someone","role_name":"View\u0000er"})",
                                 R"({"principal_id":"some\u0000one","role_name":"Viewer"})",
                                 R"({"principal_type":"us\u0000er","principal_id":"someone",)"
                                 R"("role_name":"Viewer"})"}) {
            INFO(body);
            auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", body);
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.audits.empty());
        }
    }

    SECTION("unassign role: a field with a control byte") {
        for (const char* body : {R"({"principal_id":"someone","role_name":"View\u0000er"})",
                                 R"({"principal_id":"some\u0000one","role_name":"Viewer"})"}) {
            INFO(body);
            auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                                       body, "application/json");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.audits.empty());
        }
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    }

    SECTION("unassign role: a body that is not an object of strings is 400 before the permission "
            "check, with no row") {
        // The shape check runs after the session is resolved and before the permission check, as
        // the POST body check does: pinned here so the order cannot drift unnoticed.
        for (const char* body :
             {R"([])", R"({"principal_id":1,"role_name":"Viewer"})"}) {
            INFO(body);
            auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/roles",
                                       body, "application/json");
            REQUIRE(res);
            CHECK(res->status == 400);
            CHECK(h.audits.empty());
        }
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    }

    SECTION("add member: an agent id with a control byte") {
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/members",
                               R"({"agent_id":"a\u0000b"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.audits.empty());
    }

    SECTION("remove member: an agent id that is not valid UTF-8") {
        auto res = h.sink.dispatch("DELETE", "/api/v1/management-groups/" + gid + "/members/agent" +
                                                 std::string("\xff") + "1");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.audits.empty());
        CHECK(h.mgmt_bundle->get_members(gid).size() == 1);
    }

    SECTION("a holder of a leftover ITServiceOwner row gets the permission answer too") {
        // Planted by SQL: the store refuses a group-scoped ITServiceOwner. The row admits
        // nothing, so the caller is refused at the gate like any other caller without Write.
        yuzu::test::plant_group_role_row_confirmed(
            h.mgmt_bundle.dsn(), *h.mgmt_bundle,
            GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"someone","role_name":"View\u0000er"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.audits.empty()); // no management_group.* row for a refused caller
    }
}

// Dave's review of #7376, item 2: RbacStore::validate_assignment echoes the caller's
// principal_type, so a value holding the word "failed" must be a 400 with no store-fault row.
TEST_CASE("POST /management-groups/{id}/roles: a principal_type containing 'failed' is a 400, "
          "never a retryable 503 with a failure row",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-classifier");

    for (const char* type : {"failed", "unfailed", "login failed"}) {
        INFO(type);
        h.audits.clear();
        const std::string body = std::string(R"({"principal_type":")") + type +
                                 R"(","principal_id":"someone","role_name":"Viewer"})";
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        // The route's own closed-set check answered, not the store's echo of the value.
        CHECK(res->body.find("principal_type must be user or group") != std::string::npos);
        CHECK(res->body.find(type) == std::string::npos);
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
        CHECK(h.audits.empty());
    }

    SECTION("engine passes the route's check and is refused by the store with a 400") {
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_type":"engine","principal_id":"engine:x",)"
                               R"("role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("engine principals cannot hold scoped role assignments") !=
              std::string::npos);
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
        // The store's refusal is an outcome of an audited attempt: a `failure` row with a fixed
        // token and the key, paired with the `attempted` row (never the store's text).
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "validation_refused engine:x:Viewer");
    }
}

// The classifier REST and MCP share. Pure (no database).
TEST_CASE("mgmt_group_error: store faults are the fixed messages, matched at the start",
          "[rest][mcp][mgmt_group][validation][mgmt_group_error]") {
    using yuzu::server::mgmt_group_error_is_store_fault;

    SECTION("every store fault message is a fault") {
        for (const char* msg : {"database not open", "pool acquire timed out",
                                "failed to resolve ancestor chain (store degraded)",
                                "failed to create group: connection lost", "query failed: boom",
                                "update failed: boom", "delete failed: boom",
                                "add_member failed: boom", "remove_member failed: boom",
                                "assign_role failed: boom", "unassign_role failed: boom"}) {
            INFO(msg);
            CHECK(mgmt_group_error_is_store_fault(msg));
        }
    }

    SECTION("a validation message is not, even when it echoes the word failed") {
        for (const char* msg : {"unrecognized principal_type 'failed'",
                                "unrecognized principal_type 'assign_role failed: x'",
                                "unrecognized principal_type 'database not open'",
                                "group name cannot be empty", "parent group not found",
                                "maximum hierarchy depth (5) exceeded",
                                "re-parenting would create a cycle",
                                "engine principals cannot hold scoped role assignments in this "
                                "release",
                                "principal_id in the reserved 'engine:' namespace may only be "
                                "assigned under principal_type=\"engine\"",
                                "engine principals cannot be granted the admin/full-access role "
                                "'failed' — no admin, ever (design §4.2)",
                                "group not found", "a group with that name already exists",
                                "this role cannot be assigned at management-group scope", ""}) {
            INFO(msg);
            CHECK_FALSE(mgmt_group_error_is_store_fault(msg));
        }
    }
}

// Tripwire, closed-world: every string literal handed to std::unexpected in
// management_group_store.cpp is either classified as a store fault by the shared classifier or is
// named below as a validation message / a read-path fault no classifier call site reaches. A new
// message of ANY wording written as a literal here therefore forces a decision. (A message built another way,
// std::format or a named constant, is not seen by the scan; the floors below fail the test if
// the literal shapes change enough to drop the scan's coverage.)
TEST_CASE("mgmt_group_error: every std::unexpected literal in management_group_store.cpp is "
          "classified or named",
          "[rest][mcp][mgmt_group][validation][mgmt_group_error]") {
    namespace fs = std::filesystem;
    std::ifstream in(fs::path(YUZU_SERVER_SRC_DIR) / "management_group_store.cpp",
                     std::ios::binary);
    REQUIRE(in);
    std::ostringstream ss;
    ss << in.rdbuf();
    const std::string src = ss.str();

    // Validation answers: the caller's mistake, never retryable.
    const std::set<std::string> validation = {
        "group name cannot be empty",
        "group cannot be its own parent",
        "parent group not found",
        "maximum hierarchy depth (5) exceeded",
        "re-parenting would create a cycle",
        "group not found",
        "cannot delete root group",
        "engine principals cannot hold scoped role assignments in this release",
        "a group with that name already exists",
        "group changed since it was read; read it again and retry",
        "this role cannot be assigned at management-group scope",
    };
    // Faults of the read paths (get_assignments_for_principal, get_member_agents_in_subtrees),
    // which count their own degrade metric and never reach the REST/MCP write classifier.
    const std::set<std::string> read_path_faults = {
        "management group store not open",
        "management group store: pool acquire timed out",
    };

    const std::regex re(R"re(std::unexpected\(\s*(?:std::string\()?\s*"((?:[^"\\]|\\.)*)")re");
    std::size_t seen = 0, faults = 0, validations = 0, reads = 0;
    for (std::sregex_iterator it(src.begin(), src.end(), re), end; it != end; ++it) {
        const std::string lit = (*it)[1].str();
        ++seen;
        INFO("literal: " << lit);
        if (yuzu::server::mgmt_group_error_is_store_fault(lit)) {
            ++faults;
        } else if (validation.count(lit) != 0) {
            ++validations;
        } else if (read_path_faults.count(lit) != 0) {
            ++reads;
        } else {
            FAIL_CHECK("an unclassified store message: add its prefix to mgmt_group_error.hpp "
                       "or name it in this test");
        }
    }
    // The file holds 54 literals today (32 faults, 18 validation occurrences of 11 distinct
    // messages, 4 read-path; #8703 folded remove_member's "pool acquire timed out" into its one
    // "remove_member failed: " literal, so one fault literal fewer than before), counted with this test's own pattern. Minimum floors equal to those
    // counts, so a change in literal shape cannot silently shrink what the scan sees. Messages
    // RbacStore::validate_assignment returns through `v.error()` are not literals in this file
    // and are outside the scan.
    CHECK(seen >= 54);
    CHECK(faults >= 32);
    CHECK(validations >= 18);
    CHECK(reads >= 4);
}

// Dave's review of #7376, item 2 (the REST pre-validation of principal_type): a body field of
// the wrong JSON type must answer 400 before the gate, never throw out of the accessor as a 500,
// and never degrade to the default (a numeric principal_type must not become "user").
TEST_CASE("POST /management-groups/{id}/roles: a wrong-typed or non-object body is a 400 with no "
          "audit row and nothing assigned",
          "[pg][rest][mgmt_group][validation]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-body-types");

    for (const char* body : {R"({"principal_type":5,"principal_id":"someone","role_name":"Viewer"})",
                             R"({"principal_type":null,"principal_id":"someone","role_name":"Viewer"})",
                             R"({"principal_type":["user"],"principal_id":"someone",)"
                             R"("role_name":"Viewer"})",
                             R"({"principal_id":7,"role_name":"Viewer"})",
                             R"({"principal_id":"someone","role_name":{"a":1}})",
                             R"(["user"])", R"("user")", "5", "null"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", body);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
        CHECK(h.audits.empty());
    }

    SECTION("a caller without rights gets the same 400 for a body that is not an object") {
        h.perm_override = [](const std::string& securable, const std::string& op) {
            return !(securable == "ManagementGroup" && op == "Write");
        };
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles", R"(["user"])");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(h.audits.empty());
    }

    SECTION("a well-typed body is unchanged") {
        auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                               R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    }
}

TEST_CASE("DELETE /management-groups/{id}/roles: the response and the audit row tell a removal "
          "from a no-op (#6969)",
          "[pg][rest][mgmt_group][6969]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-unassign-removed-flag");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    REQUIRE(h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})")->status == 201);

    // A grant that is not held: still a success (idempotent), but it says nothing was removed and
    // the held grant is untouched.
    h.audits.clear();
    auto noop = h.sink.dispatch("DELETE", path, R"({"principal_id":"nobody","role_name":"Viewer"})",
                                "application/json");
    REQUIRE(noop);
    CHECK(noop->status == 200);
    CHECK(noop->body.find("\"unassigned\":true") != std::string::npos);
    CHECK(noop->body.find("\"removed\":false") != std::string::npos);
    CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].result == "success");
    CHECK(h.audits[1].detail == "nobody:Viewer; removed=false");

    // The held grant: removed.
    h.audits.clear();
    auto gone = h.sink.dispatch("DELETE", path, R"({"principal_id":"someone","role_name":"Viewer"})",
                                "application/json");
    REQUIRE(gone);
    CHECK(gone->status == 200);
    CHECK(gone->body.find("\"removed\":true") != std::string::npos);
    CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[1].detail == "someone:Viewer; removed=true");
}

TEST_CASE("DELETE /management-groups/{id}/roles: a body that is not an object of strings answers "
          "400, not a bare 500, and writes no row (#6969)",
          "[pg][rest][mgmt_group][6969]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-unassign-body-shape");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    for (const char* body : {R"([])", R"("x")", R"(7)", R"({"principal_id":1,"role_name":"Viewer"})",
                             R"({"principal_id":"a","role_name":null})",
                             R"({"principal_type":5,"principal_id":"a","role_name":"Viewer"})"}) {
        INFO(body);
        h.audits.clear();
        auto res = h.sink.dispatch("DELETE", path, body, "application/json");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("principal_type, principal_id and role_name are strings") !=
              std::string::npos);
        CHECK(h.audits.empty());
    }
}

// ---------------------------------------------------------------------------
// The role writes are audit-first (ADR-0033 section 9, "no audit row, no mutation"; #6969): an
// `attempted` row is stored before the change, a row that cannot be stored refuses the change
// with 503 + Sec-Audit-Failed, the session and the permission are decided again after it, and an
// outcome row follows. The member routes were made audit-first in #7074.
// ---------------------------------------------------------------------------

TEST_CASE("POST and DELETE /management-groups/{id}/roles: a lost attempted row refuses the change "
          "with 503 and Sec-Audit-Failed (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-attempted-lost");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    SECTION("assign role: nothing is assigned") {
        h.fail_audit.insert("management_group.assign_role|attempted");
        auto res = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
        CHECK(h.audits.empty());
    }

    SECTION("unassign role: nothing is removed") {
        REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "someone", "Viewer"})
                    .has_value());
        h.fail_audit.insert("management_group.unassign_role|attempted");
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"someone","role_name":"Viewer"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
        CHECK(h.audits.empty());
    }
}

TEST_CASE("POST and DELETE /management-groups/{id}/roles: a lost outcome row keeps the result and "
          "marks the response Sec-Audit-Failed (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-outcome-lost");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    SECTION("assign role: the 201 stands") {
        h.fail_audit.insert("management_group.assign_role|success");
        auto res = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
        REQUIRE(h.audits.size() == 1); // the attempted row stands as "started, outcome unknown"
        CHECK(h.audits[0].result == "attempted");
    }

    SECTION("unassign role: the 200 stands") {
        REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "someone", "Viewer"})
                    .has_value());
        h.fail_audit.insert("management_group.unassign_role|success");
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"someone","role_name":"Viewer"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(h.mgmt_bundle->get_group_roles(gid).empty());
        REQUIRE(h.audits.size() == 1);
        CHECK(h.audits[0].result == "attempted");
    }
}

TEST_CASE("POST and DELETE /management-groups/{id}/roles: a session or permission lost after the "
          "attempted row changes nothing and writes a failure row (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-recheck");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "held", "Viewer"})
                .has_value());

    SECTION("assign role, another principal resolves") {
        h.other_principal_after_attempted = true;
        auto res = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1); // only the held one
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].action == "management_group.assign_role");
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "someone:Viewer");
        CHECK(h.audits[1].action == "management_group.assign_role");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].target_id == gid);
        CHECK(h.audits[1].detail == "session_revoked someone:Viewer");
        // The row names the session that STARTED the call, not the one the re-check resolved.
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
    }

    SECTION("assign role, the permission is gone") {
        h.perm_revoked_after_attempted = true;
        auto res = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked someone:Viewer");
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
    }

    SECTION("unassign role, another principal resolves") {
        h.other_principal_after_attempted = true;
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"held","role_name":"Viewer"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1); // not removed
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "session_revoked held:Viewer");
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
    }

    SECTION("unassign role, the permission is gone") {
        h.perm_revoked_after_attempted = true;
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"held","role_name":"Viewer"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.mgmt_bundle->get_group_roles(gid).size() == 1); // not removed
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked held:Viewer");
        CHECK(h.audits[1].bound);
        CHECK(h.audits[1].principal == "tester");
    }
}

// The re-check asks the fleet-wide permission AGAIN and nothing else (security review of #6969):
// a caller admitted through ManagementGroup:Write who also holds a leftover owner row, and who
// loses the permission after the `attempted` row, is refused whatever the row says: the row is
// not a second route to finish the write. This is the fail-open tripwire for the re-check.
TEST_CASE("DELETE /management-groups/{id}/roles: a permission lost after the attempted row is "
          "refused even for a holder of a leftover owner row (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-owner-downgrade");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "peer", "ITServiceOwner"});
    REQUIRE(h.mgmt_bundle->assign_role(GroupRoleAssignment{gid, "user", "viewer1", "Viewer"})
                .has_value());
    h.perm_revoked_after_attempted = true; // the fleet-wide permission admits first, then is lost

    SECTION("a peer owner's ITServiceOwner row is refused and kept") {
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"peer","role_name":"ITServiceOwner"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        bool peer_kept = false;
        for (const auto& r : h.mgmt_bundle->get_group_roles(gid))
            peer_kept = peer_kept || (r.principal_id == "peer" && r.role_name == "ITServiceOwner");
        CHECK(peer_kept);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked peer:ITServiceOwner");
    }

    SECTION("a Viewer row is refused and kept too: the row is not a second route") {
        auto res = h.sink.dispatch("DELETE", path,
                                   R"({"principal_id":"viewer1","role_name":"Viewer"})",
                                   "application/json");
        REQUIRE(res);
        CHECK(res->status == 403);
        bool viewer_kept = false;
        for (const auto& r : h.mgmt_bundle->get_group_roles(gid))
            viewer_kept = viewer_kept || (r.principal_id == "viewer1" && r.role_name == "Viewer");
        CHECK(viewer_kept);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked viewer1:Viewer");
    }

    SECTION("an assignment is refused and nothing is written") {
        auto res = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        for (const auto& r : h.mgmt_bundle->get_group_roles(gid))
            CHECK(r.principal_id != "someone");
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].detail == "permission_revoked someone:Viewer");
    }
}

TEST_CASE("DELETE /management-groups/{id}/roles: a group id longer than any group's is 404 with no "
          "row, and an absent group within the bound is an idempotent 200 (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string body = R"({"principal_id":"someone","role_name":"Viewer"})";

    auto long_id = h.sink.dispatch("DELETE",
                                   "/api/v1/management-groups/" + std::string(257, 'a') + "/roles",
                                   body, "application/json");
    REQUIRE(long_id);
    CHECK(long_id->status == 404);
    CHECK(h.audits.empty());

    // Exactly the bound is accepted: the cap is "over 256", not "256 or more".
    auto at_bound = h.sink.dispatch("DELETE",
                                    "/api/v1/management-groups/" + std::string(256, 'a') + "/roles",
                                    body, "application/json");
    REQUIRE(at_bound);
    CHECK(at_bound->status == 200);
    CHECK(h.audits.size() == 2); // the idempotent call writes its attempted and success rows
    h.audits.clear();

    // The route has no group-exists answer on purpose: a row naming a group that is gone must
    // stay removable, so this is the same idempotent call as an absent grant.
    auto absent = h.sink.dispatch("DELETE", "/api/v1/management-groups/deadbeefdead/roles", body,
                                  "application/json");
    REQUIRE(absent);
    CHECK(absent->status == 200);
    CHECK(absent->body.find("\"removed\":false") != std::string::npos);
    REQUIRE(h.audits.size() == 2);
    CHECK(h.audits[0].result == "attempted");
    CHECK(h.audits[0].target_id == "deadbeefdead");
    CHECK(h.audits[1].detail == "someone:Viewer; removed=false");
}

TEST_CASE("POST /management-groups/{id}/roles: the attempted row, a group that vanishes after it, "
          "an unreadable group and a lost failure row (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-post-paths");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    const std::string body = R"({"principal_id":"someone","role_name":"Viewer"})";

    SECTION("the attempted row names the group and carries the key") {
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        CHECK(res->status == 201);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].action == "management_group.assign_role");
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[0].target_id == gid);
        CHECK(h.audits[0].detail == "someone:Viewer");
    }

    SECTION("the group is deleted after the attempted row: 404 and a group_not_found failure row") {
        h.after_attempted_hook = [&h, gid] { (void)h.mgmt_bundle->delete_group(gid); };
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        CHECK(res->status == 404);
        REQUIRE(h.audits.size() == 2);
        CHECK(h.audits[0].result == "attempted");
        CHECK(h.audits[1].result == "failure");
        CHECK(h.audits[1].target_id == gid);
        CHECK(h.audits[1].detail == "group_not_found someone:Viewer");
    }

    SECTION("an unreadable group is 503 before any row") {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.mgmt_bundle.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(
            conn.get(), "DROP TABLE management_group_store.management_groups CASCADE")};
        REQUIRE(d.ok());
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.audits.empty());
    }

    SECTION("a lost failure row marks the response Sec-Audit-Failed") {
        drop_mgmt_table(h, "management_group_store.management_group_roles");
        h.fail_audit.insert("management_group.assign_role|failure");
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->has_header("Sec-Audit-Failed"));
        REQUIRE(h.audits.size() == 1); // the attempted row only
    }
}

TEST_CASE("POST and DELETE /management-groups/{id}/roles: every row of a call is written through "
          "the session-bound writer and names the session that started it (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-bound-writer");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    auto post = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(post);
    REQUIRE(post->status == 201);
    auto del = h.sink.dispatch("DELETE", path, R"({"principal_id":"someone","role_name":"Viewer"})",
                               "application/json");
    REQUIRE(del);
    REQUIRE(del->status == 200);
    REQUIRE(h.audits.size() == 4);
    for (const auto& row : h.audits) {
        INFO(row.action << " " << row.result);
        CHECK(row.bound);
        CHECK(row.principal == "tester");
    }

    // A refusal decided before any row goes through the plain writer, not the bound one.
    h.audits.clear();
    auto bad = h.sink.Post(path, R"({"principal_id":"some\u0000one","role_name":"Viewer"})");
    REQUIRE(bad);
    REQUIRE(bad->status == 400);
    REQUIRE(h.audits.size() == 1);
    CHECK(h.audits[0].result == "denied");
    CHECK_FALSE(h.audits[0].bound);
}

TEST_CASE("POST and DELETE /management-groups/{id}/roles: a caller holding only a leftover owner "
          "row is refused at the first gate, asked for the permission once (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-owner-probe-count");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner.
    yuzu::test::plant_group_role_row_confirmed(
        h.mgmt_bundle.dsn(), *h.mgmt_bundle,
        GroupRoleAssignment{gid, "user", "tester", "ITServiceOwner"});
    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write"); // no fleet-wide permission
    };

    h.write_probes = 0;
    auto post = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(post);
    CHECK(post->status == 403);
    CHECK(h.write_probes == 1); // the first gate only: no `attempted` row, so no re-check

    h.write_probes = 0;
    auto del = h.sink.dispatch("DELETE", path, R"({"principal_id":"someone","role_name":"Viewer"})",
                               "application/json");
    REQUIRE(del);
    CHECK(del->status == 403);
    CHECK(h.write_probes == 1);
    CHECK(h.audits.empty());
}

TEST_CASE("POST /management-groups/{id}/roles: a group id longer than any group's is 404 with no "
          "row, even when the body would be refused (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string path = "/api/v1/management-groups/" + std::string(257, 'a') + "/roles";
    for (const char* body : {R"({"principal_id":"someone","role_name":"Viewer"})",
                             R"({"principal_id":"some\u0000one","role_name":"Viewer"})",
                             R"({"principal_id":"someone","role_name":"View\u0000er"})"}) {
        INFO(body);
        auto res = h.sink.Post(path, body);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(h.audits.empty());
    }
}

// The two orderings audit-log.md states for an over-256-byte group id (in production the HTTP
// router answers 404 first for any path over 256 bytes; these are the handlers' own orders): POST
// checks the permission first, DELETE bounds the id first.
TEST_CASE("POST and DELETE /management-groups/{id}/roles: a caller without the permission and an "
          "over-256-byte group id: POST is 403, DELETE is 404, neither writes a management_group "
          "row (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    h.perm_override = [](const std::string& securable, const std::string& op) {
        return !(securable == "ManagementGroup" && op == "Write");
    };
    const std::string path = "/api/v1/management-groups/" + std::string(257, 'a') + "/roles";
    const std::string body = R"({"principal_id":"someone","role_name":"Viewer"})";

    auto post = h.sink.Post(path, body);
    REQUIRE(post);
    CHECK(post->status == 403);
    auto del = h.sink.dispatch("DELETE", path, body, "application/json");
    REQUIRE(del);
    CHECK(del->status == 404);
    for (const auto& row : h.audits) {
        INFO(row.action << " " << row.result);
        CHECK_FALSE(row.action.starts_with("management_group."));
    }
}

TEST_CASE("POST and DELETE /management-groups/{id}/roles: a fleet-wide caller is asked for the "
          "fleet-wide permission twice, at the first gate and again at the re-check (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-fleet-probe-count");
    const std::string path = "/api/v1/management-groups/" + gid + "/roles";

    h.write_probes = 0;
    auto post = h.sink.Post(path, R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(post);
    CHECK(post->status == 201);
    CHECK(h.write_probes == 2);

    h.write_probes = 0;
    auto del = h.sink.dispatch("DELETE", path, R"({"principal_id":"someone","role_name":"Viewer"})",
                               "application/json");
    REQUIRE(del);
    CHECK(del->status == 200);
    CHECK(h.write_probes == 2);
}

TEST_CASE("POST /management-groups/{id}/roles: a lost group_not_found failure row marks the "
          "response Sec-Audit-Failed (#6969)",
          "[pg][rest][mgmt_group][6969][audit-first]") {
    GroupRolesHarness h;
    const std::string gid = make_group(h, "mg-roles-vanished-lost-row");
    h.after_attempted_hook = [&h, gid] { (void)h.mgmt_bundle->delete_group(gid); };
    h.fail_audit.insert("management_group.assign_role|failure");
    auto res = h.sink.Post("/api/v1/management-groups/" + gid + "/roles",
                           R"({"principal_id":"someone","role_name":"Viewer"})");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->has_header("Sec-Audit-Failed"));
    REQUIRE(h.audits.size() == 1); // the attempted row only
}

// ── mgmt_group_body_shape.hpp: the one body-shape check (no database) ───────────

TEST_CASE("mgmt_group_body_is_object_of_strings: the type table", "[mgmt_group][body_shape]") {
    using yuzu::server::kMgmtGroupMemberBodyFields;
    using yuzu::server::kMgmtGroupRoleBodyFields;
    using yuzu::server::kMgmtGroupWriteBodyFields;
    using yuzu::server::mgmt_group_body_is_object_of_strings;
    using nlohmann::json;

    // An empty object, a named string and an UNNAMED wrong-typed field are all accepted.
    CHECK(mgmt_group_body_is_object_of_strings(json::object(), kMgmtGroupWriteBodyFields));
    CHECK(mgmt_group_body_is_object_of_strings(json{{"name", "x"}}, kMgmtGroupWriteBodyFields));
    CHECK(mgmt_group_body_is_object_of_strings(json{{"unrelated", 5}}, kMgmtGroupWriteBodyFields));

    // Every wrong JSON kind in a named field is refused, null included (present, not a string).
    for (const json& bad : {json(5), json(nullptr), json(true), json::array(), json::object()}) {
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(json{{"name", bad}}, kMgmtGroupWriteBodyFields));
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(json{{"scope_expression", bad}},
                                                         kMgmtGroupWriteBodyFields));
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(json{{"agent_id", bad}},
                                                         kMgmtGroupMemberBodyFields));
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(json{{"principal_type", bad}},
                                                         kMgmtGroupRoleBodyFields));
    }

    // A body that is not an object is refused for every field set.
    for (const json& bad : {json(5), json(nullptr), json("s"), json::array(), json(true)}) {
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(bad, kMgmtGroupWriteBodyFields));
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(bad, kMgmtGroupMemberBodyFields));
        CHECK_FALSE(mgmt_group_body_is_object_of_strings(bad, kMgmtGroupRoleBodyFields));
    }
}

TEST_CASE("mgmt_group_update_fields_ok: names a writable field, carries no stranger",
          "[mgmt_group][body_shape][sg5]") {
    using yuzu::server::mgmt_group_update_fields_ok;
    using nlohmann::json;
    // One writable field is enough, each of the five, with or without the read-only echoes.
    for (const char* f : {"name", "description", "parent_id", "membership_type", "scope_expression"})
        CHECK(mgmt_group_update_fields_ok(json{{f, "x"}}));
    CHECK(mgmt_group_update_fields_ok(
        json{{"name", "x"}, {"id", "g"}, {"created_by", "u"}, {"created_at", 1}, {"updated_at", 2}, {"members", json::array()}}));
    // An empty body, a typo, a read-only echo alone and an unknown member beside a good one all fail.
    CHECK_FALSE(mgmt_group_update_fields_ok(json::object()));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"membership", "dynamic"}}));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"id", "g"}, {"updated_at", 2}}));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"name", "x"}, {"nmae", "y"}}));
    // Not an object.
    for (const json& bad : {json(5), json(nullptr), json("s"), json::array(), json(true)})
        CHECK_FALSE(mgmt_group_update_fields_ok(bad));
    // The MCP tool names its own extra members, and only those.
    static constexpr std::array<const char*, 2> kExtra = {"group_id", "approval_id"};
    CHECK(mgmt_group_update_fields_ok(json{{"group_id", "g"}, {"name", "x"}}, kExtra));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"group_id", "g"}}, kExtra));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"group_id", "g"}, {"name", "x"}, {"other", 1}}, kExtra));
    CHECK_FALSE(mgmt_group_update_fields_ok(json{{"name", "x"}, {"group_id", "g"}}));
}

TEST_CASE("mgmt_group_body_shape: each fixed text names every field of its set",
          "[mgmt_group][body_shape]") {
    using namespace yuzu::server;
    const auto names_all = [](std::string_view text, auto fields) {
        for (const char* f : fields)
            if (text.find(f) == std::string_view::npos)
                return false;
        return true;
    };
    CHECK(names_all(kMgmtGroupWriteBodyShapeText, kMgmtGroupWriteBodyFields));
    CHECK(names_all(kMgmtGroupMemberBodyShapeText, kMgmtGroupMemberBodyFields));
    CHECK(names_all(kMgmtGroupRoleBodyShapeText, kMgmtGroupRoleBodyFields));
}
