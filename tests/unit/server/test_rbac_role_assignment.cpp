/**
 * test_rbac_role_assignment.cpp — HTTP-level (and MCP-twin) coverage for the
 * A2 global human role assignment surface (`.claude/plans/rbac-industry-
 * leading-DELIVERY-PLAN.md` §2): `POST/DELETE
 * /api/v1/rbac/roles/{name}/assignments[/{principal_id}]` + MCP twins
 * `assign_rbac_role`/`unassign_rbac_role`.
 *
 * Pattern: register both `RestApiV1::register_routes(HttpRouteSink&, ...)`
 * (TestRouteSink, mirrors test_rest_engine_principal_roles.cpp) AND
 * `McpServer::build_handler(...)` (mirrors test_mcp_engine_principal_roles.cpp)
 * against the SAME underlying RbacStore/AuthDB from one harness. UNLIKE
 * McpEngineRolesHarness's "not an MCP token" convention (empty `mcp_tier`,
 * which makes `tier_allows()`/`requires_approval()` both no-op): both MCP
 * tools here carry the empty-`mcp_tier` deny-outright guard (#4309,
 * adversarial-review PR1/A2 round-2), so the harness's DEFAULT MCP-transport
 * session tier (`session_mcp_tier`) is `"supervised"` (matching what the tool
 * descriptions claim) and a real PG-backed `ApprovalManager` IS wired in.
 * Every MCP call that is meant to reach the tool handler goes through the
 * full ticket-then-recall dance (`RbacRoleHarness::mcp_call_tool_approved`/
 * `mcp_mint_and_approve` — mint, approve as "reviewer-bob", recall with
 * `approval_id`), mirroring `test_mcp_server.cpp`'s `SchemaGateHarness`
 * pattern; the two dedicated empty-tier tests explicitly reset
 * `session_mcp_tier` to `""` to exercise the new guard directly, bypassing
 * C8's ticket flow entirely (an empty tier is still a no-op for
 * `tier_allows()`/`requires_approval()` — that has not changed, only the NEW
 * per-handler guard has been added on top).
 *
 * REST sessions carry their OWN, SEPARATE `rest_session_mcp_tier` member
 * (default `""`) — #520/Doomgoose external review, PR #4985 round-2,
 * CRITICAL/BLOCKING: before this fix, REST and MCP sessions shared ONE
 * `session_mcp_tier` field (default `"supervised"`), so every REST
 * happy-path test in this file was unknowingly exercising an MCP-tiered
 * session against the REST route — exactly the credential-confusion gap
 * `is_rbac_administrator(..., RbacAdminSurface::kRest)` now structurally
 * denies. `is_rbac_administrator(..., RbacAdminSurface::kRest)` DOES read
 * `session.mcp_tier` now (unlike before this fix) — REST's own
 * `deny_mcp_token_session` helper pre-empts the predicate on the same field
 * for the identical reason, so a REST test wanting the MCP-token-on-REST
 * denial path sets `rest_session_mcp_tier` directly (see the two new
 * "REST: MCP-tier-token denial" tests below).
 *
 * Covers: the is_rbac_administrator gate on both transports (RBAC-off
 * durable-AuthDB-reread AND RBAC-on principal_roles-reread), the
 * ITServiceOwner/non-"user"/unknown-role rejections (M1 uniform message;
 * on MCP, an out-of-enum `role` is now actually caught by the tool's own
 * input schema before the handler's M1 logic runs at all — see that test's
 * own comment), the self-target and last-Administrator guards, service-scope
 * structural denial, the REST-surface MCP-tier-token structural denial, the
 * empty-`mcp_tier` deny-outright guard (MCP surface only), and
 * audit-fail-closed on both mutations.
 *
 * PG-gated: RbacStore, AuthDB, AND ApprovalManager are all born-on-Postgres
 * (ADR-0006/ADR-0065). Skips when YUZU_TEST_POSTGRES_DSN is unset, fails
 * when set but broken.
 */

#include "mcp_input_schema.hpp"     // compile_input_schema: the served-schema differential test
#include "mcp_server_testonly.hpp" // input_schemas_for_test — SHOULD #3's schema<->header sync test
#include "mfa_step_up.hpp"          // StepUpFn, the step-up seam the REST routes call
#include "openapi_spec_access.hpp" // openapi_spec_json: the served spec the DELETE schema is pinned to
#include "pg/pg_raii.hpp"           // PgConn/PgResult — the list-route query-failure test
#include "pg/pg_exec.hpp"           // exec_params: direct grant-row insert for over-length ids
#include "rbac_admin_predicate.hpp" // kRbacAdminGateUnavailableAuditReason
#include "rbac_assignable_principal.hpp" // the ONE principal_id validator under test
#include "rbac_assignable_roles.hpp"
#include "web_utils.hpp" // audit_token — C5's expected-neutralization oracle

#include "test_principal_lock_gate.hpp" // SessionWipeFault: a forced durable session-store failure
#include "test_rbac_admin_surface_harness.hpp" // AuditRecord, RbacStoreOnAuthPool, RbacRoleHarness (A1 Step 6.1 extraction)

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;

// ── REST: happy path ────────────────────────────────────────────────────────

TEST_CASE("REST POST .../rbac/roles/{name}/assignments: RBAC-off durable admin "
          "grants Operator to a user",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->body.find("\"assigned\":true") != std::string::npos);
    // Doomgoose external review, PR #4985 (IMPORTANT #3): "jane" has no
    // auth.users row at all — the "false" leg of the target_provisioned
    // three-state field.
    CHECK(res->body.find(R"("target_provisioned":"false")") != std::string::npos);

    auto roles = h.rbac->get_principal_roles("user", "jane");
    REQUIRE(roles.size() == 1);
    CHECK(roles[0].role_name == "Operator");

    bool found = false;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.role.assigned" && a.result == "success")
            found = true;
    CHECK(found);
}

TEST_CASE("REST POST .../rbac/roles/{name}/assignments: RBAC-on durable admin "
          "grants Viewer to a user",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    auto res = h.assign_rest("Viewer",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
}

// MINOR (Doomgoose external review, PR #4985): the enum-sync test
// (kRbacAssignableRoles matches the MCP schema's role enum) covers the
// ALLOW-LIST itself, but only 3 of the then-6 names were ever exercised via a
// REAL assign call anywhere in this file (Administrator/Operator/Viewer) —
// PlatformEngineer/ApiTokenManager/Reviewer never went through the actual
// route. Small, direct coverage for those 3 (ForensicsAnalyst, added later by
// #4990, has its own cases at the end of this file).
TEST_CASE("REST POST .../rbac/roles/{name}/assignments: the remaining 3 "
          "allow-listed roles (PlatformEngineer/ApiTokenManager/Reviewer) "
          "assign successfully too",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const std::string role : {"PlatformEngineer", "ApiTokenManager", "Reviewer"}) {
        const std::string principal = "user-" + role;
        auto res = h.assign_rest(
            role, R"({"principal_type":"user","principal_id":")" + principal + R"("})");
        REQUIRE(res);
        CHECK(res->status == 201);
        auto roles = h.rbac->get_principal_roles("user", principal);
        REQUIRE(roles.size() == 1);
        CHECK(roles[0].role_name == role);
    }
}

// Doomgoose external review, PR #4985 (IMPORTANT #3): the target_provisioned
// three-state field ("true"/"false"/"unknown") had zero test coverage
// despite docs/test-coverage.md claiming otherwise. Three cases below cover
// all three states through the real REST assign route.

TEST_CASE("REST POST .../rbac/roles/{name}/assignments: target_provisioned is "
          "\"true\" for an existing ACTIVE auth.users row",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true); // RBAC-on: the admin gate never touches auth.users
    REQUIRE(h.auth_db->upsert_user("jane", "hash", "salt", auth::Role::user).has_value());

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->body.find(R"("target_provisioned":"true")") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
}

TEST_CASE("REST POST .../rbac/roles/{name}/assignments: target_provisioned is "
          "\"unknown\" when the AuthDB read genuinely degrades (never "
          "conflated with \"false\")",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true); // RBAC-on: the admin gate never touches auth.users

    // Break ONLY get_user()'s own SELECT column list (a column the authenticatable-administrator
    // join does not read: that one reads `identity_source`, so dropping it would degrade the
    // regime check too) (mirrors
    // test_auth_db_pg.cpp's break_load_mfa_row_only fault-injection idiom —
    // DROP a column that ONE specific statement selects, leaving every
    // other query against the same table, including the RBAC-on admin gate
    // and assign_role's own write, completely unaffected). Each TEST_CASE
    // gets its own cloned database, so the DDL is contained.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult alter{
            PQexec(conn.get(), "ALTER TABLE auth.users DROP COLUMN salt_hex")};
        REQUIRE(alter.ok());
    }

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    // The degraded read must never block the assignment itself (A2
    // explicitly permits pre-provisioning even when the read to CONFIRM
    // provisioning state fails) — only the reported state is affected.
    CHECK(res->status == 201);
    CHECK(res->body.find(R"("target_provisioned":"unknown")") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
}

TEST_CASE("REST DELETE .../rbac/roles/{name}/assignments/{id}: removes a "
          "non-Administrator grant",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})")
               ->status == 201);

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// ── REST: rejections ────────────────────────────────────────────────────────

TEST_CASE("REST assign: ITServiceOwner is rejected 400, never assigned",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("ITServiceOwner",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("REST assign: a malformed JSON body is rejected 400 (governance "
          "SHOULD #13)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("Operator", "not json");
    REQUIRE(res);
    CHECK(res->status == 400);
}

TEST_CASE("REST assign: a JSON body missing principal_id is rejected 400 "
          "(governance SHOULD #13)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("Operator", R"({"principal_type":"user"})");
    REQUIRE(res);
    CHECK(res->status == 400);
}

TEST_CASE("REST assign: an empty JSON body ({}) is rejected 400, missing "
          "principal_id (governance SHOULD #13)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("Operator", "{}");
    REQUIRE(res);
    CHECK(res->status == 400);
}

// ── REST: wrong-typed body fields (Doomgoose external review, PR #4985
// IMPORTANT finding #4) — body.value(key, default) THREW nlohmann's
// type_error.302/.306 on a present-but-wrong-typed field or a non-object
// top-level body, producing an uncaught exception instead of the documented
// 400 and skipping this route's denial audit entirely. Fixed via the
// established, non-throwing access_review_str_field extractor
// (#4623/#2146 A2-R1) plus an explicit body.is_object() guard. ─────────────

TEST_CASE("REST assign: a non-object top-level body (array/scalar) is "
          "rejected 400, never an uncaught exception (PR #4985 finding #4)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const std::string bad_body : {"[1,2,3]", "42", "\"just a string\"", "true"}) {
        auto res = h.assign_rest("Operator", bad_body);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("assign: a hand-made non-built-in role holding the ForensicsAnalyst name is refused "
          "on REST and MCP, never attached as the built-in role (#4990)",
          "[pg][rest][mcp][rbac][a2][forensics_analyst]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    // The collision state: the seeded (system) row is gone and a site-authored role holds the
    // name. The closed assignable list checks the NAME, so without the is_system check the
    // assignment below would succeed and report the grant-less custom role as the built-in one.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DELETE FROM rbac_store.roles WHERE name = 'ForensicsAnalyst'")};
        REQUIRE(d.ok());
    }
    REQUIRE(h.rbac->create_role({"ForensicsAnalyst", "site-authored", false, 0}).has_value());

    SECTION("REST: 409, audited, nothing assigned") {
        auto res = h.assign_rest("ForensicsAnalyst",
                                 R"({"principal_type":"user","principal_id":"jane"})");
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
        bool found = false;
        for (const auto& a : h.audit_log)
            if (a.action == "rbac.role.assigned" && a.result == "denied" &&
                a.detail.find("name collision") != std::string::npos)
                found = true;
        CHECK(found);
    }
    SECTION("MCP: invalid params, audited, nothing assigned") {
        auto res = h.mcp_call_tool_approved(
            "assign_rbac_role",
            {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "ForensicsAnalyst"}});
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
        bool found = false;
        for (const auto& a : h.audit_log)
            if (a.action == "rbac.role.assigned" && a.result == "denied" &&
                a.detail.find("name collision") != std::string::npos)
                found = true;
        CHECK(found);
    }
    SECTION("the built-in row is still assignable once it is the system role") {
        REQUIRE(h.rbac->delete_role("ForensicsAnalyst").has_value());
        yuzu::server::RbacStore adopt{h.auth_db.pool()};
        REQUIRE(adopt.is_open());
        auto res = h.assign_rest("ForensicsAnalyst",
                                 R"({"principal_type":"user","principal_id":"jane"})");
        REQUIRE(res);
        CHECK(res->status == 201);
    }
}

TEST_CASE("REST assign: a wrong-typed principal_type (number/bool/object/"
          "array) is rejected 400 with an audited denial, never an uncaught "
          "exception (PR #4985 finding #4)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (nlohmann::json bad_type : {nlohmann::json(123), nlohmann::json(true),
                                    nlohmann::json::object(), nlohmann::json::array()}) {
        h.audit_log.clear();
        nlohmann::json body = {{"principal_type", bad_type}, {"principal_id", "jane"}};
        auto res = h.assign_rest("Operator", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        // access_review_str_field degrades the wrong-typed value to "" (the
        // default), which then fails the EXISTING, already-audited
        // `principal_type != "user"` check — never a client crash, never a
        // silently-skipped audit.
        bool found = false;
        for (const auto& a : h.audit_log) {
            if (a.action == "rbac.role.assigned" && a.result == "denied")
                found = true;
        }
        CHECK(found);
    }
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("REST assign: a wrong-typed principal_id (number/bool/object/"
          "array) is rejected 400, never an uncaught exception (PR #4985 "
          "finding #4)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    // access_review_str_field degrades the wrong-typed value to "" (the
    // default), which then fails the EXISTING `principal_id.empty()` check
    // — the SAME 400 a genuinely-missing principal_id gets (see "a JSON
    // body missing principal_id is rejected 400" above), which is
    // deliberately left UNAUDITED, matching the pre-existing unaudited
    // "invalid JSON" 400 branch a few lines above it (both are
    // pre-validation rejections). This is NOT a CWE-117 necessity —
    // `audit_token()`/`log_token()` are order-independent and safe to call
    // on any string at any point, including empty, so this branch COULD be
    // audited if a future change wants it to be (Gate 8 re-review, PR
    // #4985 pass 13: an earlier version of this comment incorrectly
    // claimed the ordering was forced by CWE-117 safety). This test's
    // point is "no uncaught exception, no 500" — not that this specific
    // branch is, or must stay, unaudited.
    for (nlohmann::json bad_id : {nlohmann::json(123), nlohmann::json(false),
                                  nlohmann::json::object(), nlohmann::json::array()}) {
        nlohmann::json body = {{"principal_type", "user"}, {"principal_id", bad_id}};
        auto res = h.assign_rest("Operator", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
    }
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("REST assign: unknown role rejected 400 with the SAME message as "
          "ITServiceOwner (M1 uniform reject)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto its = h.assign_rest("ITServiceOwner",
                             R"({"principal_type":"user","principal_id":"jane"})");
    auto unk = h.assign_rest("NoSuchRole",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(its);
    REQUIRE(unk);
    CHECK(its->status == 400);
    CHECK(unk->status == 400);
    // Both land on the SAME uniform client-facing phrase (M1 — no role-
    // catalog oracle): the specific reason (ITServiceOwner-vs-unknown) is
    // never distinguishable from the response body, only from the audit log.
    const bool its_uniform = its->body.find("cannot be assigned") != std::string::npos;
    const bool unk_uniform = unk->body.find("cannot be assigned") != std::string::npos;
    CHECK(its_uniform);
    CHECK(unk_uniform);
}

TEST_CASE("REST assign: non-\"user\" principal_type rejected 400",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"group","principal_id":"engineers"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.rbac->get_principal_roles("group", "engineers").empty());
}

// ── REST: C5 — audit-log-injection neutralization (governance BLOCKING #2,
// CWE-117, full-pipeline review on 765bc7ec1). A CRLF/ANSI-escape payload in
// a JSON-body field must never reach the audit trail raw — every site is
// wrapped in audit_token()/log_token() (web_utils.hpp). Both cases here are
// DENIED rows: principal_id fails is_valid_username's charset check before
// ever reaching the store, and principal_type is free-text (only equality-
// checked, never charset-validated) so the injection surfaces in the
// principal_type-rejection detail instead. ─────────────────────────────────

TEST_CASE("REST assign C5: a CRLF/ANSI-escape principal_id is rejected and "
          "its audit target_id is neutralized, never embedded raw",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    const std::string evil_id = "carol\r\nrbac.role.assigned result=success\x1B[31mFAKE\x1B[0m";
    nlohmann::json body = {{"principal_type", "user"}, {"principal_id", evil_id}};
    auto res = h.assign_rest("Operator", body.dump());
    REQUIRE(res);
    CHECK(res->status == 400);

    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action != "rbac.role.assigned" || a.result != "denied")
            continue;
        found = true;
        CHECK(a.target_id == yuzu::server::audit_token(evil_id));
        CHECK(a.target_id.find('\r') == std::string::npos);
        CHECK(a.target_id.find('\n') == std::string::npos);
        CHECK(a.target_id.find('\x1B') == std::string::npos);
    }
    CHECK(found);
}

TEST_CASE("REST assign C5: a CRLF/ANSI-escape principal_type is rejected and "
          "the audit detail's embedded copy is neutralized, never raw",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    const std::string evil_type = "user\r\nrbac.role.assigned result=success\x1B[31mFAKE\x1B[0m";
    nlohmann::json body = {{"principal_type", evil_type}, {"principal_id", "jane"}};
    auto res = h.assign_rest("Operator", body.dump());
    REQUIRE(res);
    CHECK(res->status == 400);

    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action != "rbac.role.assigned" || a.result != "denied")
            continue;
        if (a.detail.find("not supported") == std::string::npos)
            continue; // the principal_type-rejection row specifically
        found = true;
        CHECK(a.detail.find(yuzu::server::audit_token(evil_type)) != std::string::npos);
        CHECK(a.detail.find('\r') == std::string::npos);
        CHECK(a.detail.find('\n') == std::string::npos);
        CHECK(a.detail.find('\x1B') == std::string::npos);
    }
    CHECK(found);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// ── REST: durable-admin gate (not perm_fn) ──────────────────────────────────

TEST_CASE("REST assign: a non-admin caller is denied 403 (RBAC off, no durable "
          "admin row)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    REQUIRE(h.auth_db->upsert_user("plainuser", "hash", "salt", auth::Role::user).has_value());
    h.session_user = "plainuser";

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("REST assign: a non-admin caller is denied 403 (RBAC on, no "
          "principal_roles Administrator row)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.rbac->assign_role({"user", "vieweronly", "Viewer"}).has_value());
    h.session_user = "vieweronly";

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("REST assign: a service-scoped token is denied even for a durable "
          "admin user",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.session_token_scope_service = "some-service";

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// ── REST: MCP-tier-token denial (#520/Doomgoose external review, PR #4985 ──
// ── round-2, CRITICAL/BLOCKING) ──────────────────────────────────────────────

TEST_CASE("REST assign: an MCP-tier bearer token of any tier is denied 403, "
          "even a durable admin — nothing assigned, audit names the reason",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const std::string& tier : {"readonly", "supervised"}) {
        h.rest_session_mcp_tier = tier;
        INFO("mcp_tier = " << tier);
        auto res = h.assign_rest(
            "Operator", R"({"principal_type":"user","principal_id":"jane-)" + tier + R"("})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.rbac->get_principal_roles("user", "jane-" + tier).empty());

        // `mcp_tier='<tier>'` (not just "MCP token") so iteration 2 cannot be
        // silently satisfied by iteration 1's accumulated audit row — each
        // iteration proves its OWN denial fired for its OWN tier.
        bool found = false;
        for (const auto& a : h.audit_log)
            if (a.action == "rbac.role.assigned" && a.result == "denied" &&
                a.detail.find("mcp_tier='" + tier + "'") != std::string::npos)
                found = true;
        CHECK(found);
    }
}

TEST_CASE("REST unassign: an MCP-tier bearer token of any tier is denied 403, "
          "even a durable admin — the pre-seeded grant is NOT removed, audit "
          "names the reason",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    // Pre-seed via the store directly (never through the REST route under
    // test) so "the grant was not removed" is provable rather than assumed.
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    for (const std::string& tier : {"readonly", "supervised"}) {
        h.rest_session_mcp_tier = tier;
        INFO("mcp_tier = " << tier);
        auto res = h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);

        // See the assign test's identical comment above.
        bool found = false;
        for (const auto& a : h.audit_log)
            if (a.action == "rbac.role.unassigned" && a.result == "denied" &&
                a.detail.find("mcp_tier='" + tier + "'") != std::string::npos)
                found = true;
        CHECK(found);
    }
}

// Gate 8 HIGH (security-guardian): assign_role/unassign_role share
// set_rbac_enforcement's exact cross-replica cache-staleness root cause —
// is_rbac_administrator's branch selection is driven by a replica-local
// cached rbac_enabled_ view that can lag a real commit, and (unlike the
// toggle's transient window) a grant minted through a stale-regime read
// persists indefinitely. Fixed via RbacStore::check_caller_authorized_
// under_current_regime, called at the REST/MCP handler level right after
// is_rbac_administrator and before assign_role/unassign_role.
//
// A "local admin, no RBAC grant, while RBAC is durably on" caller (the
// scenario one might reach for first) is actually denied by the PRE-
// EXISTING outer is_rbac_administrator gate already — its RBAC-on branch
// requires a principal_roles Administrator row before ever reaching this
// NEW check, so that shape doesn't exercise it. The only way for a caller
// to pass the outer gate on the ON regime is to already hold that row —
// the divergence this NEW check closes is the SAME one Fix 1's REST tests
// use: a real principal_roles Administrator grant belonging to a
// DEACTIVATED account. is_rbac_administrator's ON branch checks bare
// principal_roles membership (no auth.users join) and admits; this NEW
// check reads list_authenticatable_admin_grants fresh (which DOES join on
// auth.users.is_active) and refuses.
TEST_CASE("REST assign: refused 403 (fresh regime check) when the caller's fleet-wide grant "
          "belongs to a DEACTIVATED account — the outer admin gate admits, the fresh check "
          "does not",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user(h.session_user).has_value()); // deactivate

    auto res = h.assign_rest("Viewer", R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("REST unassign: refused 403 (fresh regime check) when the caller's fleet-wide grant "
          "belongs to a DEACTIVATED account",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Viewer"}).has_value());
    REQUIRE(h.auth_db->remove_user(h.session_user).has_value()); // deactivate

    auto res = h.unassign_rest("Viewer", "jane");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1); // unchanged
}

// ── REST: self-target + last-Administrator guards ───────────────────────────

TEST_CASE("REST unassign: a caller may not remove their own Administrator "
          "assignment",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "admin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "otheradmin", "Administrator"}).has_value());

    auto res = h.unassign_rest("Administrator", "admin"); // session_user == "admin"
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "admin").size() == 1);
}

TEST_CASE("REST unassign: removing the fleet's last remaining Administrator "
          "grant is refused 409",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    // "soleadmin" MUST have a genuine, active auth.users row — a bare
    // principal_roles grant with no matching active account is a GHOST
    // admin, never counted as a survivor in the first place (Doomgoose
    // external review, PR #4985 IMPORTANT #1), so removing ONLY a ghost
    // grant would no longer be refused. This test is about a REAL last
    // administrator.
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());

    auto res = h.unassign_rest("Administrator", "soleadmin");
    REQUIRE(res);
    CHECK(res->status == 409);
    // The refusal keeps its business-rule message; only store faults return the
    // constant client message.
    CHECK(res->body.find("zero administrators") != std::string::npos);
    CHECK(res->body.find("role unassignment store fault") == std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "soleadmin").size() == 1);
    // Governance follow-up (item 3): the metric fires exactly once, under
    // the "rest" transport label.
    CHECK(h.metrics.counter("yuzu_server_rbac_last_admin_guard_refused_total",
                            {{"transport", "rest"}})
             .value() == 1);
    CHECK(h.metrics.counter("yuzu_server_rbac_last_admin_guard_refused_total",
                            {{"transport", "mcp"}})
             .value() == 0);
}

// ── REST: C1 — last-admin guard counts AUTHENTICATABLE admins, not bare
// principal_roles rows (governance BLOCKING #1, full-pipeline review on
// 765bc7ec1). Store-level coverage of the guard itself lives in
// test_rbac_store.cpp's "RbacStore C1(a/b/c)" cases; these three prove the
// SAME refusal surfaces correctly through the REST transport (409, not a
// raw 503/500 from an unqualified guard).  ───────────────────────────────

TEST_CASE("REST unassign C1(a): removing the fleet's real Administrator is "
          "refused when the only OTHER Administrator row names a NONEXISTENT "
          "username",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    // "ghostadmin" holds an Administrator grant but NO auth.users row at
    // all — exactly the pre-fix false "surviving admin".
    REQUIRE(h.rbac->assign_role({"user", "ghostadmin", "Administrator"}).has_value());

    auto res = h.unassign_rest("Administrator", "realadmin");
    REQUIRE(res);
    CHECK(res->status == 409);
    // Negative control: the row a naive unjoined count would have counted
    // as "one other admin remaining" is still there, unaffected by the
    // refusal — proving the refusal came from the JOIN excluding it, not
    // from it having been removed by some other path.
    CHECK(h.rbac->get_principal_roles("user", "ghostadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

TEST_CASE("REST unassign C1(b): removing the fleet's real Administrator is "
          "refused when the only OTHER Administrator row names a "
          "DEACTIVATED account",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->upsert_user("deactivatedadmin", "hash", "salt", auth::Role::user)
               .has_value());
    REQUIRE(h.rbac->assign_role({"user", "deactivatedadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user("deactivatedadmin").has_value());

    auto res = h.unassign_rest("Administrator", "realadmin");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(h.rbac->get_principal_roles("user", "deactivatedadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

TEST_CASE("REST unassign C1(c): removing the fleet's real Administrator is "
          "refused when the only OTHER Administrator row names a DELETED "
          "account",
          "[pg][rest][rbac][a2]") {
    // This codebase has no hard-delete/cascade path for a user account
    // (AuthDB::remove_user is a soft delete — `is_active = FALSE`), so
    // "deleted" and C1(b)'s "deactivated" are mechanically the identical
    // case here; kept as its own test because the finding named it as a
    // separate sub-case and a future hard-delete path must not silently
    // stop being covered by SOME test named after it.
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->upsert_user("deletedadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "deletedadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user("deletedadmin").has_value());

    auto res = h.unassign_rest("Administrator", "realadmin");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(h.rbac->get_principal_roles("user", "deletedadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

// ── REST/MCP: the admin gate's own kUnavailable outcome (Doomgoose external
// review, PR #4985 IMPORTANT finding #2) — a genuinely degraded-but-open
// RBAC store reaching is_rbac_administrator's RBAC-on branch (as opposed to
// a null/closed store, already covered elsewhere) must log AND audit the
// denial. Closes a2-p7-doomgoose-11's own gap ("is_rbac_administrator's
// kUnavailable outcome was exercised only via null-pointer inputs"). ───────

TEST_CASE("REST assign: the admin gate's own kUnavailable outcome (RBAC-on and "
          "genuinely degraded store) is 503 with an audited denial (PR "
          "#4985 finding #2)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    // RBAC-on: the gate re-reads principal_roles for durable Administrator
    // authority, unlike the RBAC-off branch (a durable AuthDB re-read),
    // which the DROP below would not affect.
    h.make_caller_admin(/*rbac_on=*/true);

    // DROP TABLE on a second connection — rbac_enforcement_label() reads
    // ONLY rbac_meta (untouched), so enforcement still reads as ON; but
    // get_principal_roles_checked's own query against principal_roles now
    // fails, which the gate maps to kUnavailable rather than kDenied.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.assigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacAdminGateUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

TEST_CASE("MCP assign_rbac_role: the admin gate's own kUnavailable outcome "
          "(RBAC-on and genuinely degraded store) is kInternalError with an "
          "audited denial (PR #4985 finding #2)",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    // Full ticket-then-recall, matching every other admin-gate test in this
    // file: the mint/approve dance itself has no notion of admin status —
    // only the RECALL reaches is_rbac_administrator (see "MCP
    // assign_rbac_role: a non-admin caller is denied" above for the same
    // reasoning).
    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.assigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacAdminGateUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

// ── REST/MCP: the Gate 8 HIGH regime check's OWN kUnavailable outcome
// (governance re-verification, post A1/A2 rebase) — the SECOND, independent
// degradable check on these routes (RbacAdminAuthorityOwner::regime_authority,
// via RbacStore::check_caller_authorized_under_current_regime) never had this
// same audit+log treatment carried over when it was added during the rebase —
// the exact invisible-to-operators shape the two tests above already close
// for the FIRST check (is_rbac_administrator). Distinguished from those tests
// by degrading ONLY `auth.users` (never `rbac_store.principal_roles`):
// is_rbac_administrator's own RBAC-on branch reads bare `principal_roles`
// (no join) and still succeeds, admitting the caller — regime_authority's
// `list_authenticatable_admin_grants` JOINs `auth.users`, so ONLY its read
// fails, isolating the SECOND check's own degradation from the first. ───────

TEST_CASE("REST assign: the Gate 8 HIGH regime check's own kUnavailable "
          "outcome (RBAC-on, is_rbac_administrator passes but the fresh "
          "regime read degrades) is 503 with an audited denial",
          "[pg][rest][rbac][a1]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    // DROP auth.users only — is_rbac_administrator's RBAC-on branch never
    // touches it (bare principal_roles read) and still admits the caller;
    // regime_authority's list_authenticatable_admin_grants JOINs auth.users,
    // so its read — and only its read — now fails.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(conn.get(), "DROP TABLE auth.users CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.assigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacRegimeAuthorityUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

TEST_CASE("MCP assign_rbac_role: the Gate 8 HIGH regime check's own "
          "kUnavailable outcome (RBAC-on, is_rbac_administrator passes but "
          "the fresh regime read degrades) is kInternalError with an "
          "audited denial",
          "[pg][mcp][rbac][a1]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(conn.get(), "DROP TABLE auth.users CASCADE")};
        REQUIRE(d.ok());
    }

    // Full ticket-then-recall, matching the sibling kUnavailable test above:
    // the mint/approve dance itself has no notion of admin status — only the
    // RECALL reaches is_rbac_administrator/regime_authority.
    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.assigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacRegimeAuthorityUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

// ── REST: the MFA step-up gate (Doomgoose external review, PR #4985 round 3):
// the OpenAPI 401 text says "MFA step-up required (stale/absent proof)". The harness
// used to pass no step-up gate at all, so that claim had no test. These prove the
// ROUTE contract only: when the gate returns false (it has already written its own
// response) the route stops before mutating, and it consulted the gate with the right
// label. The stub's 401 body carries no `meta`, so nothing here can regress
// meta.challenge_url; the real gate's 401/challenge_url, stale-proof, OIDC and SAML
// behaviour is tested in test_mfa_step_up.cpp.
TEST_CASE("REST assign: a failing MFA step-up gate stops the route with its "
          "own 401 before any mutation",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.step_up = [](const httplib::Request&, httplib::Response& res, const auth::Session&,
                   const std::string&) {
        res.status = 401;
        res.set_content(R"({"error":{"code":401,"message":"step-up required"}})",
                        "application/json");
        return false;
    };

    auto res = h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    REQUIRE(h.step_up_actions.size() == 1);
    CHECK(h.step_up_actions[0] == "POST /api/v1/rbac/roles/{name}/assignments");
    for (const auto& a : h.audit_log)
        CHECK_FALSE((a.action == "rbac.role.assigned" && a.result == "success"));
}

TEST_CASE("REST unassign: a failing MFA step-up gate stops the route with its "
          "own 401 before any mutation",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})")
                ->status == 201);
    REQUIRE(h.rbac->get_principal_roles("user", "jane").size() == 1);
    h.step_up_actions.clear();
    h.audit_log.clear();

    h.step_up = [](const httplib::Request&, httplib::Response& res, const auth::Session&,
                   const std::string&) {
        res.status = 401;
        res.set_content(R"({"error":{"code":401,"message":"step-up required"}})",
                        "application/json");
        return false;
    };

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    REQUIRE(h.step_up_actions.size() == 1);
    CHECK(h.step_up_actions[0] ==
          "DELETE /api/v1/rbac/roles/{name}/assignments/{principal_id}");
    for (const auto& a : h.audit_log)
        CHECK_FALSE((a.action == "rbac.role.unassigned" && a.result == "success"));
}

// ── REST/MCP unassign: the admin gate's own kUnavailable outcome (Doomgoose round-3
// coverage gap: the shape-identical assign tests above were the only ones). ───────

TEST_CASE("REST unassign: the admin gate's own kUnavailable outcome (RBAC-on and "
          "genuinely degraded store) is 503 with an audited denial",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 503);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.unassigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacAdminGateUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

TEST_CASE("MCP unassign_rbac_role: the admin gate's own kUnavailable outcome "
          "(RBAC-on and genuinely degraded store) is kInternalError with an "
          "audited denial",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    bool found = false;
    for (const auto& a : h.audit_log) {
        if (a.action == "rbac.role.unassigned" && a.result == "denied" &&
            a.detail == std::string(yuzu::server::kRbacAdminGateUnavailableAuditReason))
            found = true;
    }
    CHECK(found);
}

// ── REST/MCP unassign: a genuine store fault returns a constant client message ────
// (the assign routes were fixed in this PR to stop echoing the raw store error; the
// unassign routes echoed it until now). The raw text, which names the dropped relation,
// goes only to the audit row.

TEST_CASE("REST unassign: a genuine store fault is 503 with a constant client message "
          "that does not echo the store error",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false); // admin gate never touches principal_roles
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("role unassignment store fault") != std::string::npos);
    CHECK(res->body.find("principal_roles") == std::string::npos);
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().action == "rbac.role.unassigned");
    CHECK(h.audit_log.back().result == "denied");
    // The raw store error still reaches the audit row (which is what proves the client
    // message above is a substitution and not an absence of the error).
    CHECK(h.audit_log.back().detail.find("principal_roles") != std::string::npos);
}

TEST_CASE("MCP unassign_rbac_role: a genuine store fault is kInternalError with a "
          "constant client message that does not echo the store error",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    CHECK(res->body.find("role unassignment store fault") != std::string::npos);
    CHECK(res->body.find("principal_roles") == std::string::npos);
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().action == "rbac.role.unassigned");
    CHECK(h.audit_log.back().result == "denied");
    // The raw store error still reaches the audit row (which is what proves the client
    // message above is a substitution and not an absence of the error).
    CHECK(h.audit_log.back().detail.find("principal_roles") != std::string::npos);
}

TEST_CASE("MCP unassign_rbac_role: the store-fault log line neutralises a hostile role, so it "
          "cannot forge a field",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    // Captures the default logger for this scope (restored on every unwind path).
    std::ostringstream oss;
    const auto prev = spdlog::default_logger();
    {
        auto lg = std::make_shared<spdlog::logger>(
            "unassign_store_fault_log_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(oss));
        lg->set_level(spdlog::level::trace);
        spdlog::set_default_logger(lg);
    }
    struct Restore {
        std::shared_ptr<spdlog::logger> prev;
        ~Restore() { spdlog::set_default_logger(prev); }
    } restore{prev};

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", "Operator x error=y"}});
    REQUIRE(res);
    const std::string log = oss.str();
    const auto at = log.find("rbac.role.unassigned store fault:");
    REQUIRE(at != std::string::npos);
    const auto line = log.substr(at, log.find('\n', at) - at);
    // The hostile value is one token: no space or '=' survives inside the role field, so it
    // cannot start a second `error=` field ahead of the real one.
    CHECK(line.find("role=Operator_x_error_y ") != std::string::npos);
    CHECK(line.find("role=Operator x") == std::string::npos);
    CHECK(line.find("x error=y") == std::string::npos);
}

// ── REST: assign_role store-fault classification (Doomgoose external
// review, PR #4985 IMPORTANT finding #3) — a genuine store/query fault on
// assign_role must map to 503, never the 400 a genuine client-input
// rejection gets (the pre-fix behavior mapped BOTH to 400 unconditionally).
// ──────────────────────────────────────────────────────────────────────────

TEST_CASE("REST assign: a genuine store fault on assign_role's own write "
          "maps to 503, never the 400 a client-input rejection gets (PR "
          "#4985 finding #3)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false); // admin gate never touches principal_roles

    // DROP TABLE on a second connection forces a genuine query-level
    // failure (same technique the target_provisioned=="unknown" test above,
    // test_device_lens_routes.cpp, and test_dex_api.cpp use) — RBAC-off so
    // the admin gate itself (a durable AuthDB re-read) is unaffected by the
    // dropped table, isolating the failure to assign_role's own INSERT.
    // Each TEST_CASE gets its own cloned database, so the DDL is contained.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().action == "rbac.role.assigned");
    CHECK(h.audit_log.back().result == "denied");
}

TEST_CASE("REST assign: the get_role() internal-inconsistency check maps to "
          "503, not 400 — an allow-listed role name is a store-integrity "
          "fault, never a client rejection (PR #4985 finding #3)",
          "[pg][rest][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    // Delete the (already-seeded, allow-listed) "Operator" row from
    // rbac_store.roles directly — role_name still passes
    // is_rbac_assignable_role() (a compile-time constant list, not a store
    // read), so the request itself is well-formed; only the defense-in-
    // depth get_role() lookup fails, exactly the "tampered/hand-edited
    // store" scenario that check's own comment describes.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DELETE FROM rbac_store.roles WHERE name = 'Operator'")};
        REQUIRE(d.ok());
    }

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// ── REST: same-site gate for cookie sessions ─────────────────────────────────

namespace {
std::size_t assignment_csrf_denied_rows(const RbacRoleHarness& h) {
    std::size_t n = 0;
    for (const auto& a : h.audit_log)
        if (a.action == "csrf.denied" && a.result == "denied" && a.target_type == "Endpoint" &&
            a.target_id == "rbac_role_assignment")
            ++n;
    return n;
}
std::size_t assignment_rows(const RbacRoleHarness& h) {
    std::size_t n = 0;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.role.assigned" || a.action == "rbac.role.unassigned")
            ++n;
    return n;
}
constexpr const char* kAssignJane = R"({"principal_type":"user","principal_id":"jane"})";
} // namespace

TEST_CASE("REST POST .../rbac/roles/{name}/assignments: a cookie session with a cross-site "
          "Origin is refused 403 with a csrf.denied row and no grant",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    auto res = h.assign_rest("Operator", kAssignJane);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "cross-site request refused");
    CHECK(assignment_csrf_denied_rows(h) == 1);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    CHECK(assignment_rows(h) == 0);
}

TEST_CASE("REST DELETE .../rbac/roles/{name}/assignments/{principal_id}: a cookie session with "
          "a cross-site Origin is refused 403 with a csrf.denied row and the grant stays",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "cross-site request refused");
    CHECK(assignment_csrf_denied_rows(h) == 1);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    CHECK(assignment_rows(h) == 0);
}

TEST_CASE("REST rbac role assignments: a cookie session with no Origin and no Referer is "
          "refused, a same-site Origin or Referer alone proceeds",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    SECTION("neither header, assign") {
        h.sink.default_headers = {{"Host", "yuzu.test"}};
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(assignment_csrf_denied_rows(h) == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    }
    SECTION("neither header, unassign") {
        REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
        h.sink.default_headers = {{"Host", "yuzu.test"}};
        auto res = h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(assignment_csrf_denied_rows(h) == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    }
    SECTION("same-site Origin, assign then unassign") {
        h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        auto assigned = h.assign_rest("Operator", kAssignJane);
        REQUIRE(assigned);
        CHECK(assigned->status == 201);
        auto removed = h.unassign_rest("Operator", "jane");
        REQUIRE(removed);
        CHECK(removed->status == 200);
        CHECK(assignment_csrf_denied_rows(h) == 0);
    }
    SECTION("same-site Referer only, assign") {
        h.sink.default_headers = {{"Host", "yuzu.test"},
                                  {"Referer", "https://yuzu.test/settings"}};
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK(assignment_csrf_denied_rows(h) == 0);
    }
}

TEST_CASE("REST rbac role assignments: an api_token session is exempt from the same-site gate "
          "even with a foreign Origin",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.session_auth_source = "api_token";
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    auto assigned = h.assign_rest("Operator", kAssignJane);
    REQUIRE(assigned);
    CHECK(assigned->status == 201);
    auto removed = h.unassign_rest("Operator", "jane");
    REQUIRE(removed);
    CHECK(removed->status == 200);
    CHECK(assignment_csrf_denied_rows(h) == 0);
}

TEST_CASE("REST rbac role assignments: the same-site gate runs before the body is read, so a "
          "cross-site request with a malformed body is 403, not 400",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    auto res = h.assign_rest("Operator", "not json");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(assignment_csrf_denied_rows(h) == 1);
    CHECK(assignment_rows(h) == 0);
}

TEST_CASE("REST rbac role assignments: a non-administrator with a cross-site Origin learns "
          "only the administrator denial",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    REQUIRE(h.auth_db->upsert_user("plainuser", "hash", "salt", auth::Role::user).has_value());
    h.session_user = "plainuser";
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    for (int i = 0; i < 2; ++i) {
        auto res = i == 0 ? h.assign_rest("Operator", kAssignJane)
                          : h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] !=
              "cross-site request refused");
    }
    CHECK(assignment_csrf_denied_rows(h) == 0);
}

TEST_CASE("REST rbac role assignments: a foreign Origin proceeds only when it is a configured "
          "trusted origin",
          "[pg][rest][rbac][a2][csrf]") {
    const std::vector<std::string> configured =
        normalise_trusted_origins(std::vector<std::string>{"https://proxy.example"});
    const std::unordered_map<std::string, std::string> proxied = {
        {"Host", "internal.test:8080"}, {"Origin", "https://proxy.example"}};

    SECTION("a configured trusted origin proceeds, assign then unassign") {
        RbacRoleHarness h(GuardianStores::kNone, configured);
        h.make_caller_admin(/*rbac_on=*/false);
        h.sink.default_headers = proxied;
        auto assigned = h.assign_rest("Operator", kAssignJane);
        REQUIRE(assigned);
        CHECK(assigned->status == 201);
        auto removed = h.unassign_rest("Operator", "jane");
        REQUIRE(removed);
        CHECK(removed->status == 200);
        CHECK(assignment_csrf_denied_rows(h) == 0);
    }
    SECTION("the same origin is refused when no trusted origin is configured, assign") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        h.sink.default_headers = proxied;
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(assignment_csrf_denied_rows(h) == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    }
    SECTION("the same origin is refused when no trusted origin is configured, unassign") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
        h.sink.default_headers = proxied;
        auto res = h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(assignment_csrf_denied_rows(h) == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    }
}

TEST_CASE("REST rbac role assignments: a cross-site refusal whose csrf.denied row cannot persist "
          "is still 403 with Sec-Audit-Failed and no mutation",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    h.audit_fail_result = "denied";

    SECTION("assign") {
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              "cross-site request refused");
        CHECK(assignment_csrf_denied_rows(h) == 1); // attempted, not persisted
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
        CHECK(assignment_rows(h) == 0);
    }
    SECTION("unassign") {
        REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
        auto res = h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              "cross-site request refused");
        CHECK(assignment_csrf_denied_rows(h) == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
        CHECK(assignment_rows(h) == 0);
    }
}

TEST_CASE("REST rbac role assignments: a failing step-up with a cross-site Origin is the "
          "step-up's own response and writes no csrf.denied row",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
    h.step_up = [](const httplib::Request&, httplib::Response& res, const auth::Session&,
                   const std::string&) {
        res.status = 401;
        res.set_content(R"({"error":{"code":401,"message":"step-up required"}})",
                        "application/json");
        return false;
    };

    SECTION("assign") {
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "step-up required");
        CHECK(assignment_csrf_denied_rows(h) == 0);
        CHECK(h.step_up_actions.size() == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    }
    SECTION("unassign") {
        REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
        auto res = h.unassign_rest("Operator", "jane");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "step-up required");
        CHECK(assignment_csrf_denied_rows(h) == 0);
        CHECK(h.step_up_actions.size() == 1);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    }
}

TEST_CASE("REST rbac role assignments: a caller refused by the fresh regime check with a "
          "cross-site Origin gets the regime denial and writes no csrf.denied row",
          "[pg][rest][rbac][a2][csrf]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Viewer"}).has_value());
    REQUIRE(h.auth_db->remove_user(h.session_user).has_value()); // deactivate
    h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};

    const auto regime_denied_rows = [&h] {
        std::size_t n = 0;
        for (const auto& a : h.audit_log)
            if (a.result == "denied" &&
                a.detail.find("regime that is durably true") != std::string::npos)
                ++n;
        return n;
    };

    SECTION("assign") {
        auto res = h.assign_rest("Operator", kAssignJane);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              "administrator role required");
        CHECK(regime_denied_rows() == 1);
        CHECK(assignment_csrf_denied_rows(h) == 0);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1); // Viewer only
    }
    SECTION("unassign") {
        auto res = h.unassign_rest("Viewer", "jane");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] ==
              "administrator role required");
        CHECK(regime_denied_rows() == 1);
        CHECK(assignment_csrf_denied_rows(h) == 0);
        CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    }
}

// ── REST: audit fail-closed ──────────────────────────────────────────────────

TEST_CASE("REST assign: fails CLOSED (503) when its audit write drops",
          "[pg][rest][rbac][a2][audit_failclose]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.audit_allow = false;

    auto res = h.assign_rest("Operator",
                             R"({"principal_type":"user","principal_id":"jane"})");
    REQUIRE(res);
    CHECK(res->status == 503);
    // The grant itself committed — fail-closed is about the RESPONSE.
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
}

TEST_CASE("REST unassign: fails CLOSED (503) when its audit write drops",
          "[pg][rest][rbac][a2][audit_failclose]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})")
               ->status == 201);
    // Precondition: the grant is live before the fail-closed unassign.
    REQUIRE(h.rbac->get_principal_roles("user", "jane").size() == 1);

    h.audit_allow = false;
    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 503);
    // Attribution: the unassign COMMITTED — the grant is gone — though its
    // audit dropped; the 503 is the audit failure, not a failed mutation.
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// ── MCP twins ────────────────────────────────────────────────────────────────

TEST_CASE("MCP assign_rbac_role/unassign_rbac_role: happy path, RBAC-off "
          "durable admin",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("\"error\"") == std::string::npos);
    CHECK(res->body.find("audit_persisted") == std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);

    auto un = h.mcp_call_tool_approved("unassign_rbac_role",
                                       {{"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(un);
    CHECK(un->status == 200);
    CHECK(un->body.find("\"unassigned\":true") != std::string::npos);
    CHECK(un->body.find("audit_persisted") == std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// Gate 8 HIGH sibling of the REST tests above — same reasoning, same
// deactivated-account divergence, via the MCP transport.
TEST_CASE("MCP assign_rbac_role: refused (fresh regime check) when the caller's fleet-wide "
          "grant belongs to a DEACTIVATED account",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user(h.session_user).has_value()); // deactivate

    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Viewer"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("MCP unassign_rbac_role: refused (fresh regime check) when the caller's fleet-wide "
          "grant belongs to a DEACTIVATED account",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Viewer"}).has_value());
    REQUIRE(h.auth_db->remove_user(h.session_user).has_value()); // deactivate

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", "Viewer"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1); // unchanged
}

TEST_CASE("MCP assign_rbac_role: an out-of-enum role (ITServiceOwner or "
          "unknown) is rejected by the tool's own input schema, before a "
          "ticket is even minted",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    // #2405: a schema-invalid call must neither mint a ticket nor reach the
    // handler — role is a closed enum (rbac_assignable_roles.hpp) as of the
    // round-2 fix, so "ITServiceOwner" (and any unknown/custom role) now
    // fails HERE, not at the handler's own M1 is_rbac_assignable_role()
    // check (still reachable, and still exercised, via REST — see the REST
    // ITServiceOwner/unknown-role tests above, which have no schema layer).
    // No ticket-then-recall needed: the call never gets that far.
    for (const std::string bad_role : {"ITServiceOwner", "NoSuchRole"}) {
        auto res = h.mcp_call_tool(
            "assign_rbac_role",
            {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", bad_role}});
        REQUIRE(res);
        CHECK(res->body.find("\"error\"") != std::string::npos);
        CHECK(res->body.find("do not match the tool input schema") != std::string::npos);
        CHECK(h.appr->pending_count() == 0); // no ticket minted
    }
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("MCP assign_rbac_role: a non-admin caller is denied",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    REQUIRE(h.auth_db->upsert_user("plainuser", "hash", "salt", auth::Role::user).has_value());
    h.session_user = "plainuser";

    // The ticket mint/approve itself has no notion of RBAC admin status —
    // only the RECALL reaches is_rbac_administrator and denies.
    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

// Doomgoose external review, PR #4985 IMPORTANT finding #3 — MCP twin of the
// REST store-fault classification tests above: a genuine store/query fault
// on assign_role must map to kInternalError (retryable), never the
// kInvalidParams a genuine client-input rejection gets.
TEST_CASE("MCP assign_rbac_role: a genuine store fault on assign_role's own "
          "write maps to kInternalError, never the kInvalidParams a "
          "client-input rejection gets (PR #4985 finding #3)",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false); // admin gate never touches principal_roles

    // DROP TABLE on a second connection — see the REST twin's identical
    // comment above for the full reasoning. Dropped BEFORE the ticket mint
    // (mcp_call_tool_approved): ApprovalManager lives on its own separate
    // database, so the mint/approve dance is unaffected; only the RECALL's
    // reach into assign_role's own INSERT fails.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    CHECK(body["error"]["code"] != yuzu::server::mcp::kInvalidParams);
}

TEST_CASE("MCP unassign_rbac_role: last-Administrator refusal is a JSON-RPC "
          "error, grant stays",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    // "soleadmin" MUST have a genuine, active auth.users row — see the REST
    // twin's identical comment (Doomgoose external review, PR #4985
    // IMPORTANT #1): a bare grant with no matching active account is a
    // GHOST admin, never counted as a survivor.
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "soleadmin"}, {"role", "Administrator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "soleadmin").size() == 1);
    // Governance follow-up (item 3): the metric fires exactly once, under
    // the "mcp" transport label.
    CHECK(h.metrics.counter("yuzu_server_rbac_last_admin_guard_refused_total",
                            {{"transport", "mcp"}})
             .value() == 1);
    CHECK(h.metrics.counter("yuzu_server_rbac_last_admin_guard_refused_total",
                            {{"transport", "rest"}})
             .value() == 0);
}

// ── MCP: C1 — last-admin guard counts AUTHENTICATABLE admins, not bare
// principal_roles rows (governance BLOCKING #1). MCP twin of the REST C1(a/
// b/c) cases above — same guard, same refusal, through the JSON-RPC
// transport. ─────────────────────────────────────────────────────────────

TEST_CASE("MCP unassign_rbac_role C1(a): removing the fleet's real "
          "Administrator is refused when the only OTHER Administrator row "
          "names a NONEXISTENT username",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "ghostadmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "realadmin"}, {"role", "Administrator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "ghostadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

TEST_CASE("MCP unassign_rbac_role C1(b): removing the fleet's real "
          "Administrator is refused when the only OTHER Administrator row "
          "names a DEACTIVATED account",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->upsert_user("deactivatedadmin", "hash", "salt", auth::Role::user)
               .has_value());
    REQUIRE(h.rbac->assign_role({"user", "deactivatedadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user("deactivatedadmin").has_value());

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "realadmin"}, {"role", "Administrator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "deactivatedadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

TEST_CASE("MCP unassign_rbac_role C1(c): removing the fleet's real "
          "Administrator is refused when the only OTHER Administrator row "
          "names a DELETED account",
          "[pg][mcp][rbac][a2]") {
    // Same soft-delete-only note as REST C1(c) — see that test's comment.
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("realadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "realadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->upsert_user("deletedadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "deletedadmin", "Administrator"}).has_value());
    REQUIRE(h.auth_db->remove_user("deletedadmin").has_value());

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "realadmin"}, {"role", "Administrator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "deletedadmin").size() == 1);
    CHECK(h.rbac->get_principal_roles("user", "realadmin").size() == 1);
}

// ── MCP: C5 — audit-log-injection neutralization (governance BLOCKING #2,
// CWE-117). unassign_rbac_role's `role` field is the one MCP-reachable raw-
// embed site: unlike `principal_id` (schema `pattern` locked to
// `[A-Za-z0-9._-]{1,64}` on BOTH tools, so a CRLF/ANSI payload there never
// reaches the handler at all), `role` is deliberately unrestricted
// (maxLength:64 only — see the tool schema's own comment, so it can clean
// up an out-of-band/custom role grant) and previously reached a SUCCESSFUL
// Administrator-revoke audit row completely raw. ───────────────────────────

TEST_CASE("MCP unassign_rbac_role C5: a CRLF/ANSI-escape role is refused as invalid params "
          "and never reaches an audit row raw",
          "[pg][mcp][rbac][a2]") {
    // Contract change: this case used to assert that such a role was accepted as an idempotent
    // no-op and neutralized in the success row's detail. A role carrying a control byte is now
    // refused as invalid params, so the audit row is a fixed-text denial that carries no part of
    // the role at all.
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    const std::string evil_role =
        "Operator\r\nrbac.role.unassigned result=success\x1B[31mFAKE\x1B[0m";
    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", evil_role}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);

    bool found = false;
    for (const auto& a : h.audit_log) {
        CHECK(a.result != "success");
        if (a.action != "rbac.role.unassigned")
            continue;
        found = true;
        CHECK(a.result == "denied");
        CHECK(a.detail == "invalid_role_name");
        CHECK(a.detail.find('\r') == std::string::npos);
        CHECK(a.detail.find('\n') == std::string::npos);
        CHECK(a.detail.find('\x1B') == std::string::npos);
        CHECK(a.target_id.find('\r') == std::string::npos);
        CHECK(a.target_id.find('\x1B') == std::string::npos);
    }
    CHECK(found);
}

// ── MCP: self-target guard (governance SHOULD #1) — REST's twin lives at
// "REST unassign: a caller may not remove their own Administrator
// assignment" above; this was the missing MCP-transport case the file
// header claimed but did not actually carry. Asserts kPermissionDenied
// specifically (not kInvalidParams — the fix this test locks in): a
// self-target refusal is an authorization outcome, matching REST's 403 and
// the adjacent "not a durable admin" branch's kPermissionDenied, not a
// malformed-input one. ──────────────────────────────────────────────────

TEST_CASE("MCP unassign_rbac_role: a caller may not remove their own "
          "Administrator assignment, and the error is kPermissionDenied "
          "(not kInvalidParams)",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "admin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "otheradmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "admin"}, {"role", "Administrator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kPermissionDenied);
    CHECK(h.rbac->get_principal_roles("user", "admin").size() == 1);
}

// ── MCP: empty mcp_tier deny-outright guard (#4309, adversarial-review
// PR1/A2 round-2) ────────────────────────────────────────────────────────

TEST_CASE("MCP assign_rbac_role: an empty mcp_tier caller is denied outright, "
          "even a durable Administrator",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.session_mcp_tier = ""; // "not an MCP token" — a cookie session or untiered API token

    auto res = h.mcp_call_tool(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(res->body.find("requires an MCP-tier bearer token") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    bool found = false;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.role.assigned" && a.result == "denied" &&
            a.detail.find("empty mcp_tier") != std::string::npos)
            found = true;
    CHECK(found);
}

TEST_CASE("MCP unassign_rbac_role: an empty mcp_tier caller is denied "
          "outright, even a durable Administrator",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
    h.session_mcp_tier = "";

    auto res =
        h.mcp_call_tool("unassign_rbac_role", {{"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(res->body.find("requires an MCP-tier bearer token") != std::string::npos);
    // Nothing changed — the guard fired before the store was ever touched.
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
    bool found = false;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.role.unassigned" && a.result == "denied" &&
            a.detail.find("empty mcp_tier") != std::string::npos)
            found = true;
    CHECK(found);
}

// ── MCP: audit fail-closed (#2466/#2406 parity, mirrors
// test_mcp_engine_principal_roles.cpp's assign/unassign pair) ──────────────

TEST_CASE("MCP assign_rbac_role: fails CLOSED on a dropped audit (grant still "
          "committed)",
          "[pg][mcp][rbac][a2][audit_failclose]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->get_principal_roles("user", "jane").empty());

    const nlohmann::json args = {
        {"principal_type", "user"}, {"principal_id", "jane"}, {"role", "Operator"}};
    const std::string approval_id = h.mcp_mint_and_approve("assign_rbac_role", args);
    h.audit_allow = false;
    nlohmann::json recall = args;
    recall["approval_id"] = approval_id;
    auto res = h.mcp_call_tool("assign_rbac_role", recall);
    REQUIRE(res);
    CHECK(res->status == 200); // JSON-RPC transport-level 200; the error is in the body
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(res->body.find("\"result\"") == std::string::npos);
    CHECK(res->body.find("could not be persisted") != std::string::npos);
    CHECK(res->body.find("\"audit_persisted\":false") != std::string::npos);
    // Attribution: the grant DID commit though the audit dropped.
    CHECK(h.rbac->get_principal_roles("user", "jane").size() == 1);
}

TEST_CASE("MCP unassign_rbac_role: fails CLOSED on a dropped audit (grant "
          "still removed)",
          "[pg][mcp][rbac][a2][audit_failclose]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
    REQUIRE(h.rbac->get_principal_roles("user", "jane").size() == 1);

    const nlohmann::json args = {{"principal_id", "jane"}, {"role", "Operator"}};
    const std::string approval_id = h.mcp_mint_and_approve("unassign_rbac_role", args);
    h.audit_allow = false;
    nlohmann::json recall = args;
    recall["approval_id"] = approval_id;
    auto res = h.mcp_call_tool("unassign_rbac_role", recall);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("\"error\"") != std::string::npos);
    CHECK(res->body.find("\"result\"") == std::string::npos);
    CHECK(res->body.find("\"audit_persisted\":false") != std::string::npos);
    // Attribution: the grant WAS removed though the audit dropped.
    CHECK(h.rbac->get_principal_roles("user", "jane").empty());
}

TEST_CASE("MCP: assign_rbac_role / unassign_rbac_role are advertised in "
          "tools/list",
          "[pg][mcp][rbac][a2][integration]") {
    RbacRoleHarness h;
    auto res = h.mcp_call(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    CHECK(res->body.find("\"assign_rbac_role\"") != std::string::npos);
    CHECK(res->body.find("\"unassign_rbac_role\"") != std::string::npos);
}

TEST_CASE("MCP: assign_rbac_role / unassign_rbac_role output schemas do not document "
          "audit_persisted (they fail closed on a dropped audit and never return a "
          "success payload carrying it)",
          "[pg][mcp][rbac][a2][integration]") {
    RbacRoleHarness h;
    auto res = h.mcp_call(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("result"));
    REQUIRE(body["result"].contains("tools"));
    int seen = 0;
    for (const auto& t : body["result"]["tools"]) {
        const std::string name = t.value("name", "");
        if (name != "assign_rbac_role" && name != "unassign_rbac_role")
            continue;
        ++seen;
        REQUIRE(t.contains("outputSchema"));
        CHECK(t["outputSchema"].dump().find("audit_persisted") == std::string::npos);
    }
    CHECK(seen == 2);
}

// ── rbac_assignable_roles.hpp <-> assign_rbac_role's MCP schema enum sync
// (governance SHOULD #3 — this file's header previously claimed this test
// existed; it did not). No PG needed: this reads the served, compiled-in
// kTools[] table (mcp_server_testonly.hpp), the same static data the real
// server serves, not a live store. ─────────────────────────────────────────

TEST_CASE("rbac_assignable_roles.hpp's kRbacAssignableRoles matches "
          "assign_rbac_role's MCP tool schema role enum exactly",
          "[mcp][rbac][a2]") {
    const auto schemas = yuzu::server::mcp::input_schemas_for_test();
    const auto it = std::find_if(schemas.begin(), schemas.end(),
                                 [](const auto& s) { return s.name == "assign_rbac_role"; });
    REQUIRE(it != schemas.end());

    auto schema = nlohmann::json::parse(it->schema_json, nullptr, false);
    REQUIRE_FALSE(schema.is_discarded());
    REQUIRE(schema.contains("properties"));
    REQUIRE(schema["properties"].contains("role"));
    REQUIRE(schema["properties"]["role"].contains("enum"));

    std::vector<std::string> schema_roles;
    for (const auto& v : schema["properties"]["role"]["enum"])
        schema_roles.push_back(v.get<std::string>());
    std::vector<std::string> header_roles(std::begin(kRbacAssignableRoles),
                                          std::end(kRbacAssignableRoles));

    std::sort(schema_roles.begin(), schema_roles.end());
    std::sort(header_roles.begin(), header_roles.end());
    CHECK(schema_roles == header_roles);

    // unassign_rbac_role's `role` is deliberately NOT enum-restricted (its
    // own schema comment: it must stay able to clean up an out-of-band
    // grant assign_rbac_role could never have created) — this sync check is
    // scoped to assign_rbac_role only, matching rbac_assignable_roles.hpp's
    // own "EXTEND this" scope.
    const auto unassign_it =
        std::find_if(schemas.begin(), schemas.end(),
                    [](const auto& s) { return s.name == "unassign_rbac_role"; });
    REQUIRE(unassign_it != schemas.end());
    auto unassign_schema = nlohmann::json::parse(unassign_it->schema_json, nullptr, false);
    REQUIRE_FALSE(unassign_schema.is_discarded());
    REQUIRE(unassign_schema["properties"].contains("role"));
    CHECK_FALSE(unassign_schema["properties"]["role"].contains("enum"));
}

// ── GET /api/v1/rbac/roles/assignments + list_rbac_role_assignments MCP
// twin — the fleet-wide grant-table listing that reads RbacStore::
// list_all_principal_roles_checked() only (the SOC 2 CC6.2 export reads the
// fleet and management-group tables through AccessReviewGrantOwner instead,
// so it is the complete population and this listing is not). Gated on
// perm_fn(AccessReview, Read),
// UNLIKE every other route in this file (gated on is_rbac_administrator
// instead) — RbacRoleHarness::perm_override (extracted onto the shared
// harness for this suite) lets these tests exercise that gate directly. ────

TEST_CASE("REST GET .../rbac/roles/assignments: happy path returns current "
          "grants",
          "[pg][rest][rbac][list]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})")
               ->status == 201);
    REQUIRE(h.assign_rest("Viewer", R"({"principal_type":"user","principal_id":"bob"})")
               ->status == 201);

    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("data"));

    bool found_jane = false, found_bob = false;
    for (const auto& g : body["data"]) {
        REQUIRE(g.contains("principal_type"));
        REQUIRE(g.contains("principal_id"));
        REQUIRE(g.contains("role_name"));
        if (g["principal_type"] == "user" && g["principal_id"] == "jane" &&
            g["role_name"] == "Operator")
            found_jane = true;
        if (g["principal_type"] == "user" && g["principal_id"] == "bob" &&
            g["role_name"] == "Viewer")
            found_bob = true;
    }
    CHECK(found_jane);
    CHECK(found_bob);

    bool audited = false;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.assignments.list" && a.result == "success")
            audited = true;
    CHECK(audited);
}

TEST_CASE("REST GET .../rbac/roles/assignments: AccessReview:Read alone is "
          "sufficient — no second gate silently ANDed on",
          "[pg][rest][rbac][list][gate]") {
    // Mirrors test_rest_access_review.cpp's "a session with only
    // AccessReview:Read can export but not attest" — the happy-path test
    // above uses make_caller_admin() (perm_override left null/always-allow),
    // which would not catch a future regression narrowing this route to
    // Administrator-only (defeating the seeded Reviewer role's whole
    // purpose, #2324/#2225). consistency-auditor + compliance-officer,
    // governance round 2026-09-28.
    RbacRoleHarness h;
    h.perm_override = [](const std::string& t, const std::string& op) {
        return t == "AccessReview" && op == "Read"; // ONLY Read is granted
    };
    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
}

TEST_CASE("REST GET .../rbac/roles/assignments: 403 without AccessReview:Read",
          "[pg][rest][rbac][list]") {
    RbacRoleHarness h;
    h.perm_override = [](const std::string& t, const std::string& op) {
        return !(t == "AccessReview" && op == "Read");
    };
    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("REST GET .../rbac/roles/assignments: an engine-classed session is denied",
          "[pg][rest][rbac][list][engine_deny]") {
    RbacRoleHarness h;
    h.session_principal_kind = "engine";
    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("MCP list_rbac_role_assignments: happy path returns current grants",
          "[pg][mcp][rbac][list]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"jane"})")
               ->status == 201);

    auto res = h.mcp_call_tool("list_rbac_role_assignments", nlohmann::json::object());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("result"));
    const auto& payload = body["result"]["structuredContent"];
    REQUIRE(payload.contains("assignments"));
    REQUIRE(payload.contains("count"));
    CHECK(payload["count"].get<int64_t>() >= 1);

    bool found = false;
    for (const auto& g : payload["assignments"]) {
        if (g["principal_type"] == "user" && g["principal_id"] == "jane" &&
            g["role_name"] == "Operator")
            found = true;
    }
    CHECK(found);
}

TEST_CASE("MCP list_rbac_role_assignments: AccessReview:Read alone is "
          "sufficient — no second gate silently ANDed on",
          "[pg][mcp][rbac][list][gate]") {
    RbacRoleHarness h;
    h.perm_override = [](const std::string& t, const std::string& op) {
        return t == "AccessReview" && op == "Read"; // ONLY Read is granted
    };
    auto res = h.mcp_call_tool("list_rbac_role_assignments", nlohmann::json::object());
    REQUIRE(res);
    CHECK(res->status == 200);
}

TEST_CASE("MCP list_rbac_role_assignments: denied without AccessReview:Read",
          "[pg][mcp][rbac][list]") {
    RbacRoleHarness h;
    h.perm_override = [](const std::string& t, const std::string& op) {
        return !(t == "AccessReview" && op == "Read");
    };
    auto res = h.mcp_call_tool("list_rbac_role_assignments", nlohmann::json::object());
    REQUIRE(res);
    CHECK(res->status == 403);
}

TEST_CASE("MCP: list_rbac_role_assignments is advertised in tools/list",
          "[pg][mcp][rbac][list][integration]") {
    RbacRoleHarness h;
    auto res = h.mcp_call(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    CHECK(res->body.find("\"list_rbac_role_assignments\"") != std::string::npos);
}

TEST_CASE("REST GET .../rbac/roles/assignments: 503 on a genuine store query "
          "failure, never a silent 200",
          "[pg][rest][rbac][list][503]") {
    // Same technique as RbacStore::provision_first_admin's own failure test
    // (test_rbac_store.cpp): DROP the table the route's query reads, on a
    // second connection, so list_all_principal_roles_checked() fails at the
    // query level rather than never being exercised.
    RbacRoleHarness h;
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 503);
    // A4 envelope, not a bare empty success shape.
    CHECK(res->body.find("correlation_id") != std::string::npos);
    CHECK(res->body.find("\"data\":[]") == std::string::npos);
}

TEST_CASE("MCP list_rbac_role_assignments: internal error on a genuine store "
          "query failure, never a silent empty success",
          "[pg][mcp][rbac][list][503]") {
    RbacRoleHarness h;
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.principal_roles CASCADE")};
        REQUIRE(d.ok());
    }

    auto res = h.mcp_call_tool("list_rbac_role_assignments", nlohmann::json::object());
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
    CHECK(res->body.find("\"count\":0") == std::string::npos);
}

TEST_CASE("MCP list_rbac_role_assignments: audit_persisted:false is actually "
          "emitted when the audit write drops, not just declared in the "
          "output schema",
          "[pg][mcp][rbac][list]") {
    // quality-engineer (Gate 3, governance round 2026-09-28): the schema
    // fix (adding audit_persisted to the output schema) shipped with no
    // test proving the handler actually emits the field. Mirrors the
    // audit-fail-closed test pattern elsewhere in this file.
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.audit_allow = false;

    auto res = h.mcp_call_tool("list_rbac_role_assignments", nlohmann::json::object());
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("result"));
    const auto& payload = body["result"]["structuredContent"];
    REQUIRE(payload.contains("audit_persisted"));
    CHECK(payload["audit_persisted"] == false);
}

TEST_CASE("REST GET .../rbac/roles/assignments: still 200 on a dropped audit "
          "write (fire-and-forget, matches the list_access_reviews template "
          "this route mirrors — tracked family-wide in #5063)",
          "[pg][rest][rbac][list]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    h.audit_allow = false;

    auto res = h.list_assignments_rest();
    REQUIRE(res);
    CHECK(res->status == 200);
}

// ── ForensicsAnalyst (#4990): fleet-wide assignable, read-only, never an administrator ───────

TEST_CASE("ForensicsAnalyst is on the closed assignable list and is the only addition to the six",
          "[rbac][a2][forensics_analyst]") {
    CHECK(is_rbac_assignable_role("ForensicsAnalyst"));
    // The literal set, spelled out on purpose: comparing with the array the code reads would stay
    // green if someone also added ITServiceOwner or a custom role to it.
    std::vector<std::string> got(std::begin(kRbacAssignableRoles), std::end(kRbacAssignableRoles));
    std::sort(got.begin(), got.end());
    CHECK(got == std::vector<std::string>{"Administrator", "ApiTokenManager", "ForensicsAnalyst",
                                          "Operator", "PlatformEngineer", "Reviewer", "Viewer"});
    CHECK_FALSE(is_rbac_assignable_role("ITServiceOwner"));
    CHECK_FALSE(is_rbac_assignable_role("forensicsanalyst")); // exact, case-sensitive
    CHECK(rbac_role_rejection_reason("NoSuchRole", "NoSuchRole") ==
          "NoSuchRole: not one of the 7 fleet-wide-assignable roles");
    CHECK(rbac_role_rejection_reason("ITServiceOwner", "ITServiceOwner") ==
          "ITServiceOwner: service-scoped token ceiling, not assignable to a person");
}

TEST_CASE("REST assign/unassign ForensicsAnalyst: RBAC-on durable admin, audited with the role name, "
          "and the holder is not an administrator",
          "[pg][rest][rbac][a2][forensics_analyst]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/true);

    auto res = h.assign_rest("ForensicsAnalyst",
                             R"({"principal_type":"user","principal_id":"ana"})");
    REQUIRE(res);
    CHECK(res->status == 201);
    auto roles = h.rbac->get_principal_roles("user", "ana");
    REQUIRE(roles.size() == 1);
    CHECK(roles[0].role_name == "ForensicsAnalyst");

    // The audit row carries the role name through the existing detail path.
    const AuditRecord* row = nullptr;
    for (const auto& a : h.audit_log)
        if (a.action == "rbac.role.assigned" && a.result == "success" && a.target_id == "ana")
            row = &a;
    REQUIRE(row != nullptr);
    CHECK(row->detail.rfind("ForensicsAnalyst;", 0) == 0);

    // Holding the role confers no administrator authority on either branch of the predicate.
    auth::Session analyst;
    analyst.username = "ana";
    analyst.role = auth::Role::user;
    CHECK(is_rbac_administrator(analyst, h.auth_db.get(), h.rbac.get(), RbacAdminSurface::kRest) ==
          RbacAdminGate::kDenied);
    CHECK(is_rbac_administrator(analyst, h.auth_db.get(), h.rbac.get(), RbacAdminSurface::kMcp) ==
          RbacAdminGate::kDenied);
    h.rbac->set_rbac_enabled(false);
    REQUIRE(h.auth_db->upsert_user("ana", "hash", "salt", auth::Role::user).has_value());
    CHECK(is_rbac_administrator(analyst, h.auth_db.get(), h.rbac.get(), RbacAdminSurface::kRest) ==
          RbacAdminGate::kDenied);
    h.rbac->set_rbac_enabled(true);

    // Removing it is an ordinary unassign: the last-Administrator guard has no say, even though
    // the caller is the fleet's only administrator.
    auto un = h.unassign_rest("ForensicsAnalyst", "ana");
    REQUIRE(un);
    CHECK(un->status == 200);
    CHECK(h.rbac->get_principal_roles("user", "ana").empty());
    CHECK(h.rbac->list_all_principal_roles_checked().value().size() == 1); // only the admin remains
}

TEST_CASE("REST assign ForensicsAnalyst: a non-administrator is denied and the role is not granted",
          "[pg][rest][rbac][a2][forensics_analyst]") {
    RbacRoleHarness h;
    h.rbac->set_rbac_enabled(true);
    REQUIRE(h.auth_db->upsert_user(h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", h.session_user, "ForensicsAnalyst"}).has_value());

    // A ForensicsAnalyst holder is not an administrator, so it cannot hand the role (or any other)
    // to anyone, including itself.
    auto res = h.assign_rest("ForensicsAnalyst",
                             R"({"principal_type":"user","principal_id":"mallory"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.rbac->get_principal_roles("user", "mallory").empty());
}

TEST_CASE("MCP assign_rbac_role/unassign_rbac_role: ForensicsAnalyst round-trips and is in the schema enum",
          "[pg][mcp][rbac][a2][forensics_analyst]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    auto res = h.mcp_call_tool_approved(
        "assign_rbac_role",
        {{"principal_type", "user"}, {"principal_id", "ana"}, {"role", "ForensicsAnalyst"}});
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("\"error\"") == std::string::npos);
    auto roles = h.rbac->get_principal_roles("user", "ana");
    REQUIRE(roles.size() == 1);
    CHECK(roles[0].role_name == "ForensicsAnalyst");

    auto un = h.mcp_call_tool_approved("unassign_rbac_role",
                                       {{"principal_id", "ana"}, {"role", "ForensicsAnalyst"}});
    REQUIRE(un);
    CHECK(un->body.find("\"unassigned\":true") != std::string::npos);
    CHECK(h.rbac->get_principal_roles("user", "ana").empty());
}

TEST_CASE("assign_management_group_role's input schema still offers only Operator and Viewer "
          "(ForensicsAnalyst is fleet-wide only)",
          "[mcp][rbac][a2][forensics_analyst]") {
    const auto schemas = yuzu::server::mcp::input_schemas_for_test();
    const auto it = std::find_if(schemas.begin(), schemas.end(), [](const auto& s) {
        return s.name == "assign_management_group_role";
    });
    REQUIRE(it != schemas.end());
    auto schema = nlohmann::json::parse(it->schema_json, nullptr, false);
    REQUIRE_FALSE(schema.is_discarded());
    std::vector<std::string> roles;
    for (const auto& v : schema["properties"]["role_name"]["enum"])
        roles.push_back(v.get<std::string>());
    CHECK(roles == std::vector<std::string>{"Operator", "Viewer"});
}

// ── Role-name validation on the role-removal surface ────────────────────────
//
// The role argument of the role-removal tool is deliberately free text (so it can clean up an
// out-of-band grant). These cases pin: a role carrying a NUL or other control byte is refused as
// invalid params, the refusal is audited as denied, the grants are untouched, and the plain
// spelling behaves as before.

namespace {

const std::string kRoleWithNul("Administrator\0x", 15);

bool holds_role(RbacRoleHarness& h, const std::string& principal, const std::string& role) {
    for (const auto& pr : h.rbac->get_principal_roles("user", principal))
        if (pr.role_name == role)
            return true;
    return false;
}

bool any_success_row(const RbacRoleHarness& h) {
    return std::any_of(h.audit_log.begin(), h.audit_log.end(),
                       [](const AuditRecord& a) { return a.result == "success"; });
}

} // namespace

TEST_CASE("MCP unassign_rbac_role: a role with an embedded NUL is refused as invalid params and "
          "audited as denied",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "admin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "otheradmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "admin"}, {"role", kRoleWithNul}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(holds_role(h, "admin", "Administrator"));
    CHECK(holds_role(h, "otheradmin", "Administrator"));

    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().action == "rbac.role.unassigned");
    CHECK(h.audit_log.back().result == "denied");
    CHECK(h.audit_log.back().target_id == "admin");
    CHECK(h.audit_log.back().detail == "invalid_role_name");
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("MCP unassign_rbac_role: a role with an embedded NUL is refused and every grant stays",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "soleadmin"}, {"role", kRoleWithNul}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(holds_role(h, "soleadmin", "Administrator"));
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().result == "denied");
    CHECK(h.audit_log.back().detail == "invalid_role_name");
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("MCP unassign_rbac_role: any control byte in the role is refused as invalid params",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    const std::string bad = GENERATE(std::string("Operator\x07"), std::string("Operator\x1b[0m"),
                                     std::string("Operator\n"), std::string("Operator\r\n"),
                                     std::string("Oper\tator"), std::string("Operator\x7f"),
                                     std::string("\x01Operator"));
    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", bad}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(holds_role(h, "jane", "Operator"));
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().result == "denied");
    CHECK(h.audit_log.back().detail == "invalid_role_name");
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("MCP unassign_rbac_role: removing the caller's own Administrator grant is still refused",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "admin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "otheradmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "admin"}, {"role", "Administrator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kPermissionDenied);
    CHECK(holds_role(h, "admin", "Administrator"));
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().result == "denied");
    CHECK(h.audit_log.back().detail == "self_admin_unassign_blocked");
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("MCP unassign_rbac_role: removing the fleet's last Administrator grant is still "
          "refused",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "soleadmin"}, {"role", "Administrator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(res->body.find("zero administrators") != std::string::npos);
    CHECK(holds_role(h, "soleadmin", "Administrator"));
    REQUIRE_FALSE(h.audit_log.empty());
    CHECK(h.audit_log.back().result == "denied");
    CHECK_FALSE(any_success_row(h));
    CHECK(h.metrics.counter("yuzu_server_rbac_last_admin_guard_refused_total",
                            {{"transport", "mcp"}})
             .value() == 1);
}

TEST_CASE("MCP unassign_rbac_role: the audit row names the removed role",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", "Operator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"unassigned\":true") != std::string::npos);
    CHECK_FALSE(holds_role(h, "jane", "Operator"));

    const auto it = std::find_if(h.audit_log.begin(), h.audit_log.end(), [](const AuditRecord& a) {
        return a.action == "rbac.role.unassigned" && a.result == "success";
    });
    REQUIRE(it != h.audit_log.end());
    CHECK(it->target_id == "jane");
    CHECK(it->detail == "Operator; removed=true");
}

TEST_CASE("RbacStore::unassign_role: a role with an embedded NUL or control byte is refused and "
          "no grant changes",
          "[pg][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    const std::string bad_admin = GENERATE(kRoleWithNul, std::string("Administrator\x01"),
                                           std::string("Administrator\n"));
    auto r = h.rbac->unassign_role("user", "soleadmin", bad_admin);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().find("invalid role name") != std::string::npos);
    CHECK(holds_role(h, "soleadmin", "Administrator"));

    auto r2 = h.rbac->unassign_role("user", "jane", std::string("Operator\0z", 10));
    REQUIRE_FALSE(r2.has_value());
    CHECK(holds_role(h, "jane", "Operator"));
}

TEST_CASE("MCP unassign_rbac_role: a clean role name that does not exist (spaces, non-ASCII) is an "
          "idempotent no-op that reports removed=false",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    const std::string role = "Nonexistent Role \xC3\xA9";
    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "jane"}, {"role", role}});
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE_FALSE(body.contains("error"));
    REQUIRE(body.contains("result"));
    const auto& payload = body["result"]["structuredContent"];
    CHECK(payload["unassigned"] == true);
    CHECK(payload["principal_id"] == "jane");
    CHECK(payload["role"] == role);

    // The unrelated grant is untouched.
    CHECK(holds_role(h, "jane", "Operator"));

    // The audit detail is the role name as the audit-token mapping renders it (spaces become
    // underscores, well-formed UTF-8 passes through), followed by the fixed removed flag.
    const auto it = std::find_if(h.audit_log.begin(), h.audit_log.end(), [](const AuditRecord& a) {
        return a.action == "rbac.role.unassigned" && a.result == "success";
    });
    REQUIRE(it != h.audit_log.end());
    CHECK(it->target_id == "jane");
    CHECK(it->detail == "Nonexistent_Role_\xC3\xA9; removed=false");
}

TEST_CASE("RbacStore::unassign_role: a principal field with an embedded NUL or control byte is "
          "refused and no grant changes",
          "[pg][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.auth_db->upsert_user("soleadmin", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "soleadmin", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    SECTION("a principal id carrying a NUL or control byte") {
        const std::string bad_id = GENERATE(std::string("jane\0x", 6), std::string("jane\x01"),
                                            std::string("jane\n"), std::string("jane\x7f"));
        auto r = h.rbac->unassign_role("user", bad_id, "Operator");
        REQUIRE_FALSE(r.has_value());
        CHECK_THAT(r.error(), Catch::Matchers::ContainsSubstring("invalid principal"));
    }

    SECTION("a principal type carrying a NUL or control byte") {
        const std::string bad_type = GENERATE(std::string("user\0x", 6), std::string("user\x01"),
                                              std::string("user\r\n"));
        auto r = h.rbac->unassign_role(bad_type, "jane", "Operator");
        REQUIRE_FALSE(r.has_value());
        CHECK_THAT(r.error(), Catch::Matchers::ContainsSubstring("invalid principal"));
    }

    SECTION("a role carrying a control byte keeps its own refusal text") {
        auto r = h.rbac->unassign_role("user", "jane", std::string("Operator\x01"));
        REQUIRE_FALSE(r.has_value());
        CHECK_THAT(r.error(), Catch::Matchers::ContainsSubstring("invalid role name"));
    }

    CHECK(holds_role(h, "jane", "Operator"));
    CHECK(holds_role(h, "soleadmin", "Administrator"));
}

TEST_CASE("MCP unassign_rbac_role: a principal_id with a control byte is refused as invalid params "
          "and the raw value reaches no audit row",
          "[pg][mcp][rbac][a2][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    const std::string bad_id = GENERATE(std::string("jane\0x", 6), std::string("jane\nx"),
                                        std::string("jane\x1b" "[0m"), std::string("jane\x7f"));
    // The refusal comes BEFORE the approval gate, so no ticket is minted: a direct call is the
    // right shape (the ticket-then-recall helper would fail on its first step).
    auto res = h.mcp_call_tool("unassign_rbac_role",
                               {{"principal_id", bad_id}, {"role", "Operator"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(holds_role(h, "jane", "Operator"));
    CHECK_FALSE(any_success_row(h));
    for (const auto& a : h.audit_log) {
        CHECK(a.target_id.find(bad_id) == std::string::npos);
        CHECK(a.detail.find(bad_id) == std::string::npos);
        CHECK(a.target_id.find('\0') == std::string::npos);
        CHECK(a.target_id.find('\x1b') == std::string::npos);
        CHECK(a.detail.find('\x1b') == std::string::npos);
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// An Administrator unassign that ENDS live JIT elevations says so, on both
// transports: ` elevations_cleared=N` on the rbac.role.unassigned success row and one dedicated
// role.elevation.revoked row, both only when N > 0. The response is unchanged. The harness's
// real-session mode (`use_real_sessions`) supplies the elevated durable sessions.
// ═════════════════════════════════════════════════════════════════════════════════════════════

namespace {

constexpr const char* kElevRevoked = "role.elevation.revoked";

int audit_count(const RbacRoleHarness& h, const std::string& action) {
    int n = 0;
    for (const auto& a : h.audit_log)
        if (a.action == action)
            ++n;
    return n;
}

const AuditRecord* audit_find(const RbacRoleHarness& h, const std::string& action,
                              const std::string& result, const std::string& target) {
    for (const auto& a : h.audit_log)
        if (a.action == action && a.result == result && a.target_id == target)
            return &a;
    return nullptr;
}

// `x` holds Administrator and has `n` elevated durable sessions; a second counted Administrator
// exists so the last-Administrator guard passes. Returns the real-session fixture.
void seed_admin_with_elevations(RbacRoleHarness& h, const std::string& x, int n) {
    auto& s = h.use_real_sessions();
    REQUIRE(h.auth_db->upsert_user("s10e_other", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "s10e_other", "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", x, "Administrator"}).has_value());
    REQUIRE(s.seed_elevated(x, n) == n);
}

} // namespace

TEST_CASE("REST unassign Administrator with two elevated sessions: unchanged 200 body, the "
          "success row carries elevations_cleared=2 and one role.elevation.revoked row follows",
          "[pg][rest][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_x", 2);
    // The response shape of a no-elevation unassign, taken on the same route, is the oracle.
    REQUIRE(h.assign_rest("Operator", R"({"principal_type":"user","principal_id":"s10e_y"})")
                ->status == 201);
    auto plain = h.unassign_rest("Operator", "s10e_y");
    REQUIRE(plain);
    REQUIRE(plain->status == 200);

    auto res = h.unassign_rest("Administrator", "s10e_x");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body == plain->body);
    CHECK(res->body.find("elevation") == std::string::npos);
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    CHECK_FALSE(holds_role(h, "s10e_x", "Administrator"));
    CHECK(h.sessions->elevated_rows("s10e_x") == 0);

    const auto* ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_x");
    REQUIRE(ok);
    CHECK(ok->detail == "Administrator; removed=true elevations_cleared=2");
    CHECK(audit_count(h, kElevRevoked) == 1);
    const auto* rv = audit_find(h, kElevRevoked, "ok", "s10e_x");
    REQUIRE(rv);
    CHECK(rv->target_type == "User");
    CHECK(rv->detail == "reason=administrator_unassign cleared=2 role=Administrator");
    // The no-elevation unassign above (Operator) wrote neither the suffix nor the row.
    const auto* plain_row = audit_find(h, "rbac.role.unassigned", "success", "s10e_y");
    REQUIRE(plain_row);
    CHECK(plain_row->detail == "Operator; removed=true");
}

TEST_CASE("MCP unassign_rbac_role Administrator with two elevated sessions: the same two rows "
          "and the same count, unchanged payload",
          "[pg][mcp][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_x", 2);

    auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "s10e_x"}, {"role", "Administrator"}});
    REQUIRE(res);
    CHECK(res->body.find("\"error\"") == std::string::npos);
    CHECK(res->body.find("\"unassigned\":true") != std::string::npos);
    CHECK(res->body.find("elevation") == std::string::npos);
    CHECK_FALSE(holds_role(h, "s10e_x", "Administrator"));
    CHECK(h.sessions->elevated_rows("s10e_x") == 0);

    const auto* ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_x");
    REQUIRE(ok);
    CHECK(ok->detail == "Administrator; removed=true elevations_cleared=2");
    CHECK(audit_count(h, kElevRevoked) == 1);
    const auto* rv = audit_find(h, kElevRevoked, "ok", "s10e_x");
    REQUIRE(rv);
    CHECK(rv->target_type == "User");
    CHECK(rv->detail == "reason=administrator_unassign cleared=2 role=Administrator");
}

TEST_CASE("REST and MCP unassign agree: the same cleared count and an equivalent new row",
          "[pg][rest][mcp][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_rest", 3);
    REQUIRE(h.rbac->assign_role({"user", "s10e_mcp", "Administrator"}).has_value());
    REQUIRE(h.sessions->seed_elevated("s10e_mcp", 3) == 3);

    REQUIRE(h.unassign_rest("Administrator", "s10e_rest")->status == 200);
    REQUIRE(h.mcp_call_tool_approved("unassign_rbac_role",
                                     {{"principal_id", "s10e_mcp"}, {"role", "Administrator"}})
                ->body.find("\"error\"") == std::string::npos);

    const auto* rest_ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_rest");
    const auto* mcp_ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_mcp");
    const auto* rest_rv = audit_find(h, kElevRevoked, "ok", "s10e_rest");
    const auto* mcp_rv = audit_find(h, kElevRevoked, "ok", "s10e_mcp");
    REQUIRE((rest_ok && mcp_ok && rest_rv && mcp_rv));
    CHECK(rest_ok->detail == mcp_ok->detail);
    CHECK(rest_ok->detail == "Administrator; removed=true elevations_cleared=3");
    CHECK(rest_rv->detail == mcp_rv->detail);
    CHECK(rest_rv->target_type == mcp_rv->target_type);
}

TEST_CASE("unassign with nothing to end writes no role.elevation.revoked row and no suffix",
          "[pg][rest][mcp][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    auto& s = h.use_real_sessions();
    REQUIRE(h.auth_db->upsert_user("s10e_other", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "s10e_other", "Administrator"}).has_value());

    SECTION("Administrator with a session that holds no elevation") {
        REQUIRE(h.auth_db->upsert_user("s10e_n", "hash", "salt", auth::Role::user).has_value());
        REQUIRE(h.rbac->assign_role({"user", "s10e_n", "Administrator"}).has_value());
        REQUIRE_FALSE(s.mgr.create_local_session_for_test("s10e_n", auth::Role::user, false).empty());
        auto res = h.unassign_rest("Administrator", "s10e_n");
        REQUIRE(res);
        CHECK(res->status == 200);
        const auto* ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_n");
        REQUIRE(ok);
        CHECK(ok->detail == "Administrator; removed=true");
    }
    SECTION("Administrator via MCP, no session at all") {
        REQUIRE(h.rbac->assign_role({"user", "s10e_n", "Administrator"}).has_value());
        auto res = h.mcp_call_tool_approved("unassign_rbac_role",
                                            {{"principal_id", "s10e_n"}, {"role", "Administrator"}});
        REQUIRE(res);
        CHECK(res->body.find("\"error\"") == std::string::npos);
        const auto* ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_n");
        REQUIRE(ok);
        CHECK(ok->detail == "Administrator; removed=true");
    }
    SECTION("a Viewer unassign leaves the user's elevations alone") {
        REQUIRE(h.rbac->assign_role({"user", "s10e_v", "Viewer"}).has_value());
        REQUIRE(h.rbac->assign_role({"user", "s10e_v", "Administrator"}).has_value());
        REQUIRE(s.seed_elevated("s10e_v", 2) == 2);
        auto res = h.unassign_rest("Viewer", "s10e_v");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(s.elevated_rows("s10e_v") == 2);
        const auto* ok = audit_find(h, "rbac.role.unassigned", "success", "s10e_v");
        REQUIRE(ok);
        CHECK(ok->detail == "Viewer; removed=true");
    }
    CHECK(audit_count(h, kElevRevoked) == 0);
}

TEST_CASE("unassign Administrator, forced session-store failure: the existing 503/internal "
          "error, the denied row, the grant stays and no role.elevation.revoked row",
          "[pg][rest][mcp][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_x", 2);
    yuzu::test::SessionWipeFault fault{h.auth_db.pool()};
    fault.arm();

    SECTION("REST") {
        auto res = h.unassign_rest("Administrator", "s10e_x");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("role unassignment store fault") != std::string::npos);
        CHECK(res->body.find("session") == std::string::npos); // the raw store text stays in the audit row
    }
    SECTION("MCP") {
        auto res = h.mcp_call_tool_approved(
            "unassign_rbac_role", {{"principal_id", "s10e_x"}, {"role", "Administrator"}});
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == yuzu::server::mcp::kInternalError);
        CHECK(res->body.find("role unassignment store fault") != std::string::npos);
    }
    fault.repair();
    const auto* denied = audit_find(h, "rbac.role.unassigned", "denied", "s10e_x");
    REQUIRE(denied != nullptr);
    // The libpq text ends in a newline (and can carry a CONTEXT line): the row is one line.
    CHECK(denied->detail.find("session row lock failed") != std::string::npos);
    CHECK(denied->detail.find_first_of("\r\n") == std::string::npos);
    CHECK(audit_find(h, "rbac.role.unassigned", "success", "s10e_x") == nullptr);
    CHECK(audit_count(h, kElevRevoked) == 0);
    CHECK(holds_role(h, "s10e_x", "Administrator"));
    CHECK(h.sessions->elevated_rows("s10e_x") == 2); // the rollback kept the elevations too
}

TEST_CASE("unassign of the last Administrator is refused as before: no new row, elevations kept",
          "[pg][rest][mcp][rbac][a2][s10_audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    auto& s = h.use_real_sessions();
    REQUIRE(h.auth_db->upsert_user("s10e_sole", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "s10e_sole", "Administrator"}).has_value());
    REQUIRE(s.seed_elevated("s10e_sole", 2) == 2);

    auto rest = h.unassign_rest("Administrator", "s10e_sole");
    REQUIRE(rest);
    CHECK(rest->status == 409);
    auto mcp = h.mcp_call_tool_approved("unassign_rbac_role",
                                        {{"principal_id", "s10e_sole"}, {"role", "Administrator"}});
    REQUIRE(mcp);
    CHECK(mcp->body.find("\"error\"") != std::string::npos);
    CHECK(audit_count(h, kElevRevoked) == 0);
    CHECK(audit_find(h, "rbac.role.unassigned", "success", "s10e_sole") == nullptr);
    CHECK(holds_role(h, "s10e_sole", "Administrator"));
    CHECK(s.elevated_rows("s10e_sole") == 2);
}

TEST_CASE("unassign Administrator, post-commit audit failures: the unassign stays committed and the "
          "existing audit-gap 503 is returned; both rows are attempted",
          "[pg][rest][mcp][rbac][a2][s10_audit][audit_failclose]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_x", 2);

    SECTION("REST, only the new row fails to persist") {
        h.audit_fail_result = "ok";
        auto res = h.unassign_rest("Administrator", "s10e_x");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("took effect but its audit record could not be persisted") !=
              std::string::npos);
        CHECK(res->has_header("Sec-Audit-Failed"));
        CHECK(audit_count(h, kElevRevoked) == 1); // attempted
        CHECK(audit_find(h, "rbac.role.unassigned", "success", "s10e_x") != nullptr);
    }
    SECTION("REST, only the success row fails: the new row is still attempted") {
        h.audit_fail_result = "success";
        auto res = h.unassign_rest("Administrator", "s10e_x");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(audit_count(h, kElevRevoked) == 1);
    }
    SECTION("MCP, only the new row fails to persist") {
        // The ticket mint/approve path audits too; flip the fault only for the recall.
        const std::string approval_id = h.mcp_mint_and_approve(
            "unassign_rbac_role", {{"principal_id", "s10e_x"}, {"role", "Administrator"}});
        h.audit_fail_result = "ok";
        auto res = h.mcp_call_tool("unassign_rbac_role", {{"principal_id", "s10e_x"},
                                                           {"role", "Administrator"},
                                                           {"approval_id", approval_id}});
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == 503);
        CHECK(res->body.find("the role was unassigned but its audit record could not be persisted") !=
              std::string::npos);
        CHECK(audit_count(h, kElevRevoked) == 1);
    }
    SECTION("MCP, only the success row fails: the new row is still attempted") {
        const std::string approval_id = h.mcp_mint_and_approve(
            "unassign_rbac_role", {{"principal_id", "s10e_x"}, {"role", "Administrator"}});
        h.audit_fail_result = "success";
        auto res = h.mcp_call_tool("unassign_rbac_role", {{"principal_id", "s10e_x"},
                                                           {"role", "Administrator"},
                                                           {"approval_id", approval_id}});
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == 503);
        CHECK(res->body.find("\"audit_persisted\":false") != std::string::npos);
        CHECK(res->body.find("the role was unassigned but its audit record could not be persisted") !=
              std::string::npos);
        CHECK(audit_count(h, kElevRevoked) == 1);
    }
    // In every case the unassign and the clear are committed: the 503 is the audit gap.
    CHECK_FALSE(holds_role(h, "s10e_x", "Administrator"));
    CHECK(h.sessions->elevated_rows("s10e_x") == 0);
}

TEST_CASE("unassign_rbac_role: a control byte in the role is refused and no role.elevation.revoked "
          "row carries caller text; the row's fields are audit_token-clean",
          "[pg][mcp][rbac][a2][s10_audit][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    seed_admin_with_elevations(h, "s10e_x", 2);

    auto res = h.mcp_call_tool_approved(
        "unassign_rbac_role", {{"principal_id", "s10e_x"}, {"role", "Administrator\nrole=Viewer"}});
    REQUIRE(res);
    auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(audit_count(h, kElevRevoked) == 0);
    CHECK(holds_role(h, "s10e_x", "Administrator"));

    // A real clear, then every field of the new row is exactly what audit_token leaves alone.
    REQUIRE(h.mcp_call_tool_approved("unassign_rbac_role",
                                     {{"principal_id", "s10e_x"}, {"role", "Administrator"}})
                ->body.find("\"error\"") == std::string::npos);
    const auto* rv = audit_find(h, kElevRevoked, "ok", "s10e_x");
    REQUIRE(rv);
    CHECK(audit_token(rv->target_id) == rv->target_id);
    CHECK(rv->detail.find('\n') == std::string::npos);
    CHECK(rv->detail.find("role=Administrator") != std::string::npos);

    // The shared builder: a hostile role that DID reach it through audit_token cannot forge a
    // second key=value pair or a line break.
    const auto hostile = unassign_elevation_revoked_detail(2, audit_token("Admin\nrole=Viewer"));
    CHECK(hostile.find('\n') == std::string::npos);
    CHECK(hostile.find("role=Viewer") == std::string::npos);
    CHECK(unassign_elevations_cleared_suffix(0).empty());
    CHECK(unassign_elevations_cleared_suffix(-1).empty());
    CHECK(unassign_elevations_cleared_suffix(4) == " elevations_cleared=4");
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// SSO principals on the fleet-wide assignment surface. `principal_id` is either a strict local
// username or an exact lower-case `oidc:` / `saml:` id (rbac_assignable_principal.hpp); the
// revoke addresses an SSO id through `DELETE .../assignments?principal_id=` because the id cannot
// be a path segment. Both transports and both DELETE forms share one validator and one audit
// treatment.
// ═════════════════════════════════════════════════════════════════════════════════════════════


namespace {

const std::string kOidcId = "oidc:https://idp.example.test/realm#sub-123";
const std::string kOidcId2 = "oidc:https://idp.example.test/realm#sub-456";
const std::string kSamlId = "saml:https://idp.example.test/entity#alice@example.test";

/// Ids the helper must refuse, each with a one-line reason for the failure message.
std::vector<std::pair<std::string, std::string>> refused_principal_ids() {
    return {
        {"engine:vuln", "reserved engine namespace"},
        {"Engine:vuln", "mixed-case engine prefix"},
        {"ENGINE:vuln", "upper-case engine prefix"},
        {"ad:corp#bob", "ad: prefix"},
        {"AD:corp#bob", "upper-case ad: prefix"},
        {"OIDC:iss#sub", "upper-case oidc prefix"},
        {"Oidc:iss#sub", "mixed-case oidc prefix"},
        {"SAML:iss#sub", "upper-case saml prefix"},
        {"oidc:", "bare oidc prefix"},
        {"saml:", "bare saml prefix"},
        {"oidc:" + std::string(251, 'a'), "256 bytes, one over the limit"},
        {"oidc:iss#sub\r\nrbac.role.assigned result=success", "CRLF injection"},
        {"oidc:iss#sub\x1b[31mFAKE", "ANSI escape"},
        {std::string("oidc:iss#sub\0x", 14), "embedded NUL"},
        {"oidc:iss#sub\x7f", "DEL"},
        {"oidc:iss #sub", "space"},
        {"oidc:iss;#sub", "semicolon"},
        {"oidc:iss=#sub", "equals sign"},
        {"oidc:iss\\#sub", "backslash"},
        {"oidc:iss'#sub", "single quote"},
        {"oidc:iss\"#sub", "double quote"},
        {"oidc:iss`#sub", "backtick"},
        {"jane:doe", "colon in a non-SSO id"},
        {"", "empty"},
    };
}

/// The `data` object of a successful unassign body, compared whole by the callers so an added or
/// dropped field fails the test.
nlohmann::json unassign_data(const httplib::Response& res) {
    const auto j = nlohmann::json::parse(res.body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.contains("data"));
    return j["data"];
}

/// Ids that are NOT well-formed UTF-8 (PostgreSQL's definition: no overlong form, surrogate,
/// truncated sequence, lone continuation byte or value above U+10FFFF). They cannot ride a JSON
/// body (the parser refuses them), so they are exercised on the query form and the helper only.
std::vector<std::pair<std::string, std::string>> malformed_utf8_principal_ids() {
    return {
        {"oidc:\xFF", "0xFF is never valid UTF-8"},
        {"oidc:abc\xE2\x82", "truncated three-byte sequence"},
        {"oidc:abc\xF0\x9F\x98", "truncated four-byte sequence"},
        {"oidc:\xC0\xAF", "overlong two-byte encoding of '/'"},
        {"oidc:\xE0\x80\xAF", "overlong three-byte encoding of '/'"},
        {"oidc:\xED\xA0\x80", "UTF-16 surrogate U+D800"},
        {"oidc:\xF4\x90\x80\x80", "above U+10FFFF"},
        {"saml:\x80", "lone continuation byte"},
        {"saml:iss#\xC3", "truncated two-byte sequence at the end"},
    };
}

} // namespace

TEST_CASE("is_rbac_assignable_principal: a strict username or an exact lower-case oidc:/saml: id, "
          "nothing else",
          "[rbac][a2][validation]") {
    CHECK(is_rbac_assignable_principal("jane"));
    CHECK(is_rbac_assignable_principal("Jane.Doe_1-x"));
    CHECK(is_rbac_assignable_principal(std::string(64, 'a')));
    CHECK_FALSE(is_rbac_assignable_principal(std::string(65, 'a')));
    CHECK(is_rbac_assignable_principal(kOidcId));
    CHECK(is_rbac_assignable_principal(kSamlId));
    // The length limit is 255 bytes for the whole id.
    CHECK(is_rbac_assignable_principal("oidc:" + std::string(250, 'a')));
    CHECK_FALSE(is_rbac_assignable_principal("oidc:" + std::string(251, 'a')));
    for (const auto& [id, why] : refused_principal_ids()) {
        INFO(why);
        CHECK_FALSE(is_rbac_assignable_principal(id));
    }
}

TEST_CASE("REST assign: an oidc: and a saml: principal id are accepted, audited neutralised, and "
          "stored under the exact id",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const auto& id : {kOidcId, kSamlId}) {
        INFO(id);
        nlohmann::json body = {{"principal_type", "user"}, {"principal_id", id}};
        auto res = h.assign_rest("Operator", body.dump());
        REQUIRE(res);
        CHECK(res->status == 201);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j["data"]["principal_id"] == id);
        // No sign-in row exists for either (a saml: id never has one).
        CHECK(j["data"]["target_provisioned"] == "false");
        CHECK(holds_role(h, id, "Operator"));
        CHECK(audit_find(h, "rbac.role.assigned", "success", audit_token(id)) != nullptr);
    }
    // A provisioned OIDC row reads true.
    REQUIRE(h.seed_sso_row(kOidcId2));
    auto res = h.assign_rest(
        "Viewer", nlohmann::json{{"principal_type", "user"}, {"principal_id", kOidcId2}}.dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(res->body.find(R"("target_provisioned":"true")") != std::string::npos);
}

TEST_CASE("REST assign: a refused principal id is 400, grants nothing, and reaches the audit row "
          "only neutralised",
          "[pg][rest][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const auto& [id, why] : refused_principal_ids()) {
        if (id.empty())
            continue; // an empty id is the separate "principal_id is required" 400
        INFO(why);
        h.audit_log.clear();
        nlohmann::json body = {{"principal_type", "user"}, {"principal_id", id}};
        auto res = h.assign_rest("Operator", body.dump());
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("invalid principal_id format") != std::string::npos);
        CHECK(h.rbac->get_principal_roles("user", id).empty());
        CHECK_FALSE(any_success_row(h));
        const auto* row = audit_find(h, "rbac.role.assigned", "denied", audit_token(id));
        REQUIRE(row != nullptr);
        CHECK(row->detail == "invalid principal_id format");
        for (const auto& a : h.audit_log) {
            CHECK(a.target_id.find('\r') == std::string::npos);
            CHECK(a.target_id.find('\n') == std::string::npos);
            CHECK(a.target_id.find('\x1b') == std::string::npos);
            CHECK(a.target_id.find('\0') == std::string::npos);
        }
    }
}

TEST_CASE("REST DELETE .../assignments?principal_id=: an SSO id is revoked, audited neutralised, "
          "and the step-up label is the query form's",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", kSamlId, "Viewer"}).has_value());

    auto res = h.unassign_rest_by_query("Operator", kOidcId);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find(R"("unassigned":true)") != std::string::npos);
    CHECK(unassign_data(*res) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
    CHECK_FALSE(holds_role(h, kOidcId, "Operator"));
    const auto* row = audit_find(h, "rbac.role.unassigned", "success", audit_token(kOidcId));
    REQUIRE(row != nullptr);
    CHECK(row->detail.rfind("Operator; removed=true", 0) == 0);
    REQUIRE_FALSE(h.step_up_actions.empty());
    CHECK(h.step_up_actions.back() == "DELETE /api/v1/rbac/roles/{name}/assignments");

    // An idempotent repeat is still success, reported as removed=false.
    auto again = h.unassign_rest_by_query("Operator", kOidcId);
    REQUIRE(again);
    CHECK(again->status == 200);
    CHECK(unassign_data(*again) == nlohmann::json({{"unassigned", true}, {"removed", false}}));
    CHECK(audit_count(h, "rbac.role.unassigned") == 2);

    // The saml: grant goes the same way; the other principal's grant is untouched.
    auto saml = h.unassign_rest_by_query("Viewer", kSamlId);
    REQUIRE(saml);
    CHECK(saml->status == 200);
    CHECK_FALSE(holds_role(h, kSamlId, "Viewer"));
}

TEST_CASE("REST DELETE: the path form keeps its label, still revokes a plain username, and cannot "
          "address an SSO id",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    auto res = h.unassign_rest("Operator", "jane");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(unassign_data(*res) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
    REQUIRE_FALSE(h.step_up_actions.empty());
    CHECK(h.step_up_actions.back() == "DELETE /api/v1/rbac/roles/{name}/assignments/{principal_id}");
    // The query form addresses a plain username too.
    REQUIRE(h.rbac->assign_role({"user", "jane", "Viewer"}).has_value());
    auto q = h.unassign_rest_by_query("Viewer", "jane");
    REQUIRE(q);
    CHECK(q->status == 200);
    CHECK_FALSE(holds_role(h, "jane", "Viewer"));

    // An SSO id has no path-segment form: the encoded id does not match the route at all.
    CHECK_FALSE(h.sink.Delete("/api/v1/rbac/roles/Operator/assignments/oidc%3Aiss%23sub"));
    CHECK_FALSE(h.sink.Delete("/api/v1/rbac/roles/Operator/assignments/" + kOidcId));
}

TEST_CASE("REST DELETE ?principal_id=: a missing, empty, repeated or refused id is 400, removes "
          "nothing and is audited neutralised",
          "[pg][rest][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());

    for (const std::string path : {"/api/v1/rbac/roles/Operator/assignments",
                                   "/api/v1/rbac/roles/Operator/assignments?principal_id=",
                                   "/api/v1/rbac/roles/Operator/assignments?other=jane"}) {
        INFO(path);
        h.audit_log.clear();
        auto res = h.sink.Delete(path);
        REQUIRE(res);
        CHECK(res->status == 400);
        // The refusal is audited, not only answered: one denied row with the fixed detail, an
        // empty (neutralised) target because no id was supplied, and no success row.
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log.front().action == "rbac.role.unassigned");
        CHECK(h.audit_log.front().result == "denied");
        CHECK(h.audit_log.front().target_type == "User");
        CHECK(h.audit_log.front().target_id == audit_token(""));
        CHECK(h.audit_log.front().detail == "principal_id missing or repeated");
    }
    // Repeated: refused, never resolved by position.
    {
        h.audit_log.clear();
        auto res = h.sink.Delete(
            "/api/v1/rbac/roles/Operator/assignments?principal_id=jane&principal_id=" +
            RbacRoleHarness::percent_encode(kOidcId));
        REQUIRE(res);
        CHECK(res->status == 400);
        REQUIRE(h.audit_log.size() == 1);
        CHECK(h.audit_log.front().action == "rbac.role.unassigned");
        CHECK(h.audit_log.front().result == "denied");
        CHECK(h.audit_log.front().detail == "principal_id missing or repeated");
        // The target is the first value httplib hands back, neutralised; nothing is removed.
        CHECK(h.audit_log.front().target_id == "jane");
    }
    CHECK(holds_role(h, "jane", "Operator"));
    CHECK(holds_role(h, kOidcId, "Operator"));

    for (const auto& [id, why] : refused_principal_ids()) {
        if (id.empty())
            continue;
        INFO(why);
        h.audit_log.clear();
        auto res = h.unassign_rest_by_query("Operator", id);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK_FALSE(any_success_row(h));
        const auto* row = audit_find(h, "rbac.role.unassigned", "denied", audit_token(id));
        REQUIRE(row != nullptr);
        CHECK(row->detail == "invalid principal_id format");
        for (const auto& a : h.audit_log) {
            CHECK(a.target_id.find('\r') == std::string::npos);
            CHECK(a.target_id.find('\n') == std::string::npos);
            CHECK(a.target_id.find('\x1b') == std::string::npos);
        }
    }
    CHECK(holds_role(h, kOidcId, "Operator"));
}

TEST_CASE("REST unassign: an SSO administrator caller may not remove their own Administrator "
          "grant, by either transport of the id",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.use_real_sessions(); // a user Administrator unassign clears durable elevations
    h.make_sso_caller_admin(kOidcId);
    REQUIRE(h.seed_sso_row(kOidcId2));
    REQUIRE(h.rbac->assign_role({"user", kOidcId2, "Administrator"}).has_value());

    auto res = h.unassign_rest_by_query("Administrator", kOidcId);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(holds_role(h, kOidcId, "Administrator"));
    const auto* row = audit_find(h, "rbac.role.unassigned", "denied", audit_token(kOidcId));
    REQUIRE(row != nullptr);
    CHECK(row->detail == "self_admin_unassign_blocked");

    // The same caller may revoke another SSO administrator while one remains.
    auto other = h.unassign_rest_by_query("Administrator", kOidcId2);
    REQUIRE(other);
    CHECK(other->status == 200);
    CHECK_FALSE(holds_role(h, kOidcId2, "Administrator"));
    CHECK(holds_role(h, kOidcId, "Administrator"));
}

TEST_CASE("REST assign and unassign: an SSO administrator caller (RBAC on, provisioned row) is "
          "admitted, and a caller with no sign-in row is not",
          "[pg][rest][rbac][a2][sso]") {
    {
        RbacRoleHarness h;
        h.make_sso_caller_admin(kOidcId);
        auto res = h.assign_rest(
            "Operator", nlohmann::json{{"principal_type", "user"}, {"principal_id", kOidcId2}}.dump());
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK(holds_role(h, kOidcId2, "Operator"));
        auto un = h.unassign_rest_by_query("Operator", kOidcId2);
        REQUIRE(un);
        CHECK(un->status == 200);
    }
    {
        // A saml: caller holds the grant but has no auth.users row, so the regime check refuses.
        RbacRoleHarness h;
        h.session_user = kSamlId;
        h.session_auth_source = "saml";
        REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
        REQUIRE(h.rbac->assign_role({"user", kSamlId, "Administrator"}).has_value());
        auto res = h.assign_rest(
            "Operator", nlohmann::json{{"principal_type", "user"}, {"principal_id", "jane"}}.dump());
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.rbac->get_principal_roles("user", "jane").empty());
    }
}

TEST_CASE("REST unassign: the last-Administrator guard counts a provisioned SSO administrator and "
          "ignores an SSO grant with no row",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.use_real_sessions(); // a user Administrator unassign clears durable elevations
    h.make_caller_admin(/*rbac_on=*/false);
    // One provisioned SSO administrator and one ghost grant (no auth.users row): only the
    // first is a counted survivor, so removing it is refused although two grants exist.
    REQUIRE(h.seed_sso_row(kOidcId));
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Administrator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", kSamlId, "Administrator"}).has_value());

    auto res = h.unassign_rest_by_query("Administrator", kOidcId);
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("zero administrators") != std::string::npos);
    CHECK(holds_role(h, kOidcId, "Administrator"));
    CHECK(h.metrics
              .counter("yuzu_server_rbac_last_admin_guard_refused_total", {{"transport", "rest"}})
              .value() == 1);

    // The ghost was never counted, so removing it is not a last-Administrator event.
    auto ghost = h.unassign_rest_by_query("Administrator", kSamlId);
    REQUIRE(ghost);
    CHECK(ghost->status == 200);

    // With a second provisioned SSO administrator the first can go.
    REQUIRE(h.seed_sso_row(kOidcId2));
    REQUIRE(h.rbac->assign_role({"user", kOidcId2, "Administrator"}).has_value());
    auto ok = h.unassign_rest_by_query("Administrator", kOidcId);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(holds_role(h, kOidcId2, "Administrator"));
}

TEST_CASE("a SAML sign-in row never makes a SAML Administrator grant a counted administrator or an "
          "authorised regime caller",
          "[pg][rest][rbac][a2][sso][saml]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_caller_admin(/*rbac_on=*/false);
    // The row a SAML sign-in writes (identity_source = 'saml') plus an Administrator grant, and
    // one provisioned OIDC administrator.
    REQUIRE(h.seed_sso_row(kOidcId));
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Administrator"}).has_value());
    REQUIRE(h.seed_sso_row(kSamlId, "saml"));
    REQUIRE(h.rbac->assign_role({"user", kSamlId, "Administrator"}).has_value());

    // Removing the OIDC grant would leave only the SAML one, which is not a counted survivor:
    // refused, as when the SAML grant had no row at all.
    auto res = h.unassign_rest_by_query("Administrator", kOidcId);
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("zero administrators") != std::string::npos);
    CHECK(holds_role(h, kOidcId, "Administrator"));

    // Under the enforced regime the OIDC administrator is an authorised caller and the SAML
    // one is not.
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    CHECK(h.rbac->check_caller_authorized_under_current_regime(kOidcId) ==
          yuzu::server::RbacRegimeAuthority::kAuthorized);
    CHECK(h.rbac->check_caller_authorized_under_current_regime(kSamlId) ==
          yuzu::server::RbacRegimeAuthority::kNotAuthorized);
}

TEST_CASE("REST unassign: a SAML Administrator grant with an active sign-in row can always be "
          "revoked, even with no other counted administrator",
          "[pg][rest][rbac][a2][sso][saml]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.seed_sso_row(kSamlId, "saml"));
    REQUIRE(h.rbac->assign_role({"user", kSamlId, "Administrator"}).has_value());

    // The SAML grant was never a counted administrator, so removing it is not a
    // last-Administrator event (the post-delete recheck reads the same predicate as the count).
    auto res = h.unassign_rest_by_query("Administrator", kSamlId);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(holds_role(h, kSamlId, "Administrator"));
}

TEST_CASE("REST unassign by query: the same gates as the path form (non-admin, MCP-tier, "
          "service-scoped, step-up, cross-site, audit-fail-closed)",
          "[pg][rest][rbac][a2][sso]") {
    SECTION("a non-administrator is refused 403") {
        RbacRoleHarness h;
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(holds_role(h, kOidcId, "Operator"));
    }
    SECTION("an MCP-tier bearer token is refused 403") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        h.rest_session_mcp_tier = "supervised";
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(holds_role(h, kOidcId, "Operator"));
    }
    SECTION("a service-scoped token is refused") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        h.session_token_scope_service = "payments";
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(holds_role(h, kOidcId, "Operator"));
    }
    SECTION("a failing step-up stops the route before any change") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        h.step_up = [](const httplib::Request&, httplib::Response& res,
                       const yuzu::server::auth::Session&, const std::string&) {
            res.status = 401;
            return false;
        };
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(holds_role(h, kOidcId, "Operator"));
    }
    SECTION("a cookie session naming another site is refused before any change") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        h.sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://evil.example"}};
        h.session_auth_source = "local";
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(holds_role(h, kOidcId, "Operator"));
    }
    SECTION("a dropped audit row fails closed with 503, the removal already committed") {
        RbacRoleHarness h;
        h.make_caller_admin(/*rbac_on=*/false);
        REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
        h.audit_allow = false;
        auto res = h.unassign_rest_by_query("Operator", kOidcId);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK_FALSE(holds_role(h, kOidcId, "Operator"));
    }
}

TEST_CASE("RbacStore::unassign_role: an SSO grant on a row locks and counts through the one "
          "fragment (a sole provisioned SSO administrator is a counted survivor)",
          "[pg][rbac][a2][sso]") {
    RbacRoleHarness h;
    REQUIRE(h.seed_sso_row(kOidcId));
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Administrator"}).has_value());
    const auto refused = h.rbac->unassign_role_detailed("user", kOidcId, "Administrator");
    REQUIRE_FALSE(refused.has_value());
    CHECK(is_rbac_last_admin_refusal(refused.error()));
    CHECK(holds_role(h, kOidcId, "Administrator"));
}

// ── MCP twins ──────────────────────────────────────────────────────────────────────────────

TEST_CASE("MCP assign_rbac_role / unassign_rbac_role: an oidc: and a saml: id round-trip, with the "
          "neutralised audit target",
          "[pg][mcp][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const auto& id : {kOidcId, kSamlId}) {
        INFO(id);
        auto a = h.mcp_call_tool_approved(
            "assign_rbac_role",
            {{"principal_type", "user"}, {"principal_id", id}, {"role", "Operator"}});
        REQUIRE(a);
        auto aj = nlohmann::json::parse(a->body, nullptr, false);
        REQUIRE_FALSE(aj.is_discarded());
        REQUIRE_FALSE(aj.contains("error"));
        CHECK(holds_role(h, id, "Operator"));
        CHECK(audit_find(h, "rbac.role.assigned", "success", audit_token(id)) != nullptr);

        auto u = h.mcp_call_tool_approved("unassign_rbac_role",
                                          {{"principal_id", id}, {"role", "Operator"}});
        REQUIRE(u);
        auto uj = nlohmann::json::parse(u->body, nullptr, false);
        REQUIRE_FALSE(uj.is_discarded());
        REQUIRE_FALSE(uj.contains("error"));
        CHECK_FALSE(holds_role(h, id, "Operator"));
        CHECK(audit_find(h, "rbac.role.unassigned", "success", audit_token(id)) != nullptr);
    }
}

TEST_CASE("MCP assign_rbac_role / unassign_rbac_role: a refused principal id is invalid params "
          "and grants or removes nothing",
          "[pg][mcp][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());

    for (const auto& [id, why] : refused_principal_ids()) {
        if (id.empty())
            continue;
        INFO(why);
        // The served input schema's `pattern` and `maxLength` refuse these before the approval
        // gate, so no ticket is minted: a direct call is the right shape.
        auto a = h.mcp_call_tool("assign_rbac_role", {{"principal_type", "user"},
                                                      {"principal_id", id},
                                                      {"role", "Operator"}});
        REQUIRE(a);
        auto aj = nlohmann::json::parse(a->body, nullptr, false);
        REQUIRE_FALSE(aj.is_discarded());
        REQUIRE(aj.contains("error"));
        CHECK(aj["error"]["code"] == yuzu::server::mcp::kInvalidParams);
        CHECK(h.rbac->get_principal_roles("user", id).empty());

        auto u = h.mcp_call_tool("unassign_rbac_role",
                                 {{"principal_id", id}, {"role", "Operator"}});
        REQUIRE(u);
        auto uj = nlohmann::json::parse(u->body, nullptr, false);
        REQUIRE_FALSE(uj.is_discarded());
        REQUIRE(uj.contains("error"));
        CHECK(uj["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    }
    CHECK(holds_role(h, kOidcId, "Operator"));
    CHECK_FALSE(any_success_row(h));
    for (const auto& a : h.audit_log) {
        CHECK(a.target_id.find('\r') == std::string::npos);
        CHECK(a.target_id.find('\n') == std::string::npos);
        CHECK(a.target_id.find('\x1b') == std::string::npos);
        CHECK(a.target_id.find('\0') == std::string::npos);
    }
}

TEST_CASE("is_rbac_assignable_principal and the MCP handlers: an oidc: id within 255 characters "
          "but over 255 bytes is refused, because the limit is in bytes",
          "[pg][mcp][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    // 120 three-byte characters (U+20AC): 125 characters in all, 365 bytes. A character-counting
    // limit of 255 would admit it, so only a byte-counting helper refuses it.
    std::string id = "oidc:";
    for (int i = 0; i < 120; ++i)
        id += "\xE2\x82\xAC";
    std::size_t characters = 0;
    for (const unsigned char c : id)
        if ((c & 0xC0) != 0x80)
            ++characters;
    REQUIRE(characters <= 255);
    REQUIRE(id.size() > 255);

    CHECK_FALSE(is_rbac_assignable_principal(id));

    // At the supervised tier the schema gate refuses this FIRST (its `maxLength` counts bytes, as
    // the helper does), so the handler's own call of the helper is not reached by this id: the
    // handler's refusal branch and its `rbac.role.unassigned` denied row have no MCP reach (see the
    // schema-gate audit test and the schema/helper differential test below). Invalid params
    // either way.
    auto a = h.mcp_call_tool("assign_rbac_role",
                             {{"principal_type", "user"}, {"principal_id", id}, {"role", "Operator"}});
    REQUIRE(a);
    auto aj = nlohmann::json::parse(a->body, nullptr, false);
    REQUIRE_FALSE(aj.is_discarded());
    REQUIRE(aj.contains("error"));
    CHECK(aj["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK(h.rbac->get_principal_roles("user", id).empty());

    auto u = h.mcp_call_tool("unassign_rbac_role", {{"principal_id", id}, {"role", "Operator"}});
    REQUIRE(u);
    auto uj = nlohmann::json::parse(u->body, nullptr, false);
    REQUIRE_FALSE(uj.is_discarded());
    REQUIRE(uj.contains("error"));
    CHECK(uj["error"]["code"] == yuzu::server::mcp::kInvalidParams);
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("MCP unassign_rbac_role: an SSO administrator may not remove their own Administrator "
          "grant, and the last provisioned SSO administrator is refused",
          "[pg][mcp][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.use_real_sessions(); // a user Administrator unassign clears durable elevations
    h.make_sso_caller_admin(kOidcId);

    // Sole counted administrator is also the caller: the self-target guard answers first.
    auto self = h.mcp_call_tool_approved("unassign_rbac_role",
                                         {{"principal_id", kOidcId}, {"role", "Administrator"}});
    REQUIRE(self);
    auto sj = nlohmann::json::parse(self->body, nullptr, false);
    REQUIRE(sj.contains("error"));
    CHECK(sj["error"]["code"] == yuzu::server::mcp::kPermissionDenied);
    CHECK(holds_role(h, kOidcId, "Administrator"));

    // Another SSO administrator is the only other counted grant; once the caller is the sole
    // survivor, removing that one leaves the caller, so it goes; the guard never empties the set.
    REQUIRE(h.seed_sso_row(kOidcId2));
    REQUIRE(h.rbac->assign_role({"user", kOidcId2, "Administrator"}).has_value());
    auto other = h.mcp_call_tool_approved("unassign_rbac_role",
                                          {{"principal_id", kOidcId2}, {"role", "Administrator"}});
    REQUIRE(other);
    CHECK(nlohmann::json::parse(other->body, nullptr, false).contains("error") == false);
    CHECK_FALSE(holds_role(h, kOidcId2, "Administrator"));
    CHECK(holds_role(h, kOidcId, "Administrator"));
}

TEST_CASE("MCP: the assign and unassign principal_id schemas admit an oidc:/saml: id and bound its "
          "length",
          "[pg][mcp][rbac][a2][sso]") {
    const auto schemas = yuzu::server::mcp::input_schemas_for_test();
    for (const char* tool : {"assign_rbac_role", "unassign_rbac_role"}) {
        INFO(tool);
        const auto it = std::find_if(schemas.begin(), schemas.end(),
                                     [&](const auto& s) { return s.name == tool; });
        REQUIRE(it != schemas.end());
        const auto schema = nlohmann::json::parse(it->schema_json, nullptr, false);
        REQUIRE_FALSE(schema.is_discarded());
        const auto& prop = schema["properties"]["principal_id"];
        CHECK(prop["maxLength"] == 255);
        CHECK(prop["pattern"].get<std::string>().find("oidc|saml") != std::string::npos);
        CHECK(prop["description"].get<std::string>().find("oidc:") != std::string::npos);
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Fix round 1: `removed` on the unassign answer, strict UTF-8 on the principal id, the schema/helper
// differential, and what the MCP schema gate writes.
// ═════════════════════════════════════════════════════════════════════════════════════════════

TEST_CASE("is_rbac_assignable_principal: malformed UTF-8 is refused, well-formed multibyte is not",
          "[rbac][a2][sso][validation]") {
    for (const auto& [id, why] : malformed_utf8_principal_ids()) {
        INFO(why);
        CHECK_FALSE(is_rbac_assignable_principal(id));
    }
    // Well-formed multibyte text still passes (U+00E9 two bytes, U+20AC three, U+1F600 four).
    CHECK(is_rbac_assignable_principal("oidc:https://idp.example.test/\xC3\xA9#sub"));
    CHECK(is_rbac_assignable_principal("saml:iss#\xE2\x82\xAC"));
    CHECK(is_rbac_assignable_principal("oidc:iss#\xF0\x9F\x98\x80"));
    // The byte limit is unchanged: 255 bytes of multibyte text passes, 256 does not.
    std::string at_limit = "oidc:";
    for (int i = 0; i < 83; ++i)
        at_limit += "\xE2\x82\xAC"; // 5 + 249 = 254
    at_limit += "a";                // 255
    REQUIRE(at_limit.size() == 255);
    CHECK(is_rbac_assignable_principal(at_limit));
    CHECK_FALSE(is_rbac_assignable_principal(at_limit + "a"));
}

TEST_CASE("REST DELETE ?principal_id=: a malformed-UTF-8 id is 400 (a caller mistake), never a "
          "retryable 503 store fault, and is audited neutralised",
          "[pg][rest][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());

    for (const auto& [id, why] : malformed_utf8_principal_ids()) {
        INFO(why);
        h.audit_log.clear();
        auto res = h.unassign_rest_by_query("Operator", id);
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK(res->body.find("invalid principal_id format") != std::string::npos);
        CHECK_FALSE(any_success_row(h));
        const auto* row = audit_find(h, "rbac.role.unassigned", "denied", audit_token(id));
        REQUIRE(row != nullptr);
        CHECK(row->detail == "invalid principal_id format");
    }
    CHECK(holds_role(h, kOidcId, "Operator"));
}

TEST_CASE("REST DELETE: the path form is the removal route for a stored plain id over 64 bytes "
          "(the query form and POST refuse it), and a 64-byte plain id works on both DELETE forms",
          "[pg][rest][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    const std::string at_limit(64, 'a');
    REQUIRE(h.rbac->assign_role({"user", at_limit, "Operator"}).has_value());

    // The path form's URL pattern fixes only the character class, so it deliberately does not run
    // the 64-byte username check: a stored id the other forms refuse can be cleared only here.
    // The over-length rows are inserted directly because assign_role-level routes refuse them.
    for (const size_t len : {size_t{65}, size_t{255}}) {
        const std::string id(len, 'a');
        INFO("plain id of " << len << " bytes");
        {
            auto lease = h.auth_db.pool().acquire();
            REQUIRE(lease);
            auto ins = yuzu::server::pg::exec_params(
                lease.get(),
                "INSERT INTO rbac_store.principal_roles (principal_type, principal_id, role_name) "
                "VALUES ('user', $1, 'Operator')",
                std::vector<std::string>{id});
            REQUIRE(ins.status() == PGRES_COMMAND_OK);
        }
        REQUIRE(holds_role(h, id, "Operator"));

        // Query form: refused, audited neutralised, the row is untouched.
        h.audit_log.clear();
        auto q = h.unassign_rest_by_query("Operator", id);
        REQUIRE(q);
        CHECK(q->status == 400);
        CHECK(q->body.find("invalid principal_id format") != std::string::npos);
        CHECK_FALSE(any_success_row(h));
        const auto* qrow = audit_find(h, "rbac.role.unassigned", "denied", audit_token(id));
        REQUIRE(qrow != nullptr);
        CHECK(qrow->detail == "invalid principal_id format");
        CHECK(holds_role(h, id, "Operator"));

        // POST: refused.
        h.audit_log.clear();
        auto post = h.assign_rest(
            "Operator", nlohmann::json{{"principal_type", "user"}, {"principal_id", id}}.dump());
        REQUIRE(post);
        CHECK(post->status == 400);
        const auto* prow = audit_find(h, "rbac.role.assigned", "denied", audit_token(id));
        REQUIRE(prow != nullptr);
        CHECK(prow->detail == "invalid principal_id format");
        CHECK(holds_role(h, id, "Operator"));

        // Path form: removes it, with a success audit row.
        h.audit_log.clear();
        auto p = h.unassign_rest("Operator", id);
        REQUIRE(p);
        CHECK(p->status == 200);
        CHECK(unassign_data(*p) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
        CHECK_FALSE(holds_role(h, id, "Operator"));
        const auto* prow_ok = audit_find(h, "rbac.role.unassigned", "success", audit_token(id));
        REQUIRE(prow_ok != nullptr);
        CHECK(prow_ok->detail == "Operator; removed=true");
    }
    // The grant at the limit is untouched by everything above.
    CHECK(holds_role(h, at_limit, "Operator"));

    // A 64-byte plain id is accepted on both forms (path form first, then re-granted for query).
    auto p = h.unassign_rest("Operator", at_limit);
    REQUIRE(p);
    CHECK(p->status == 200);
    CHECK(unassign_data(*p) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
    REQUIRE(h.rbac->assign_role({"user", at_limit, "Operator"}).has_value());
    auto q = h.unassign_rest_by_query("Operator", at_limit);
    REQUIRE(q);
    CHECK(q->status == 200);
    CHECK(unassign_data(*q) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
}

TEST_CASE("rbac_audit_target: an id at or under 256 bytes is exactly audit_token, a longer one is "
          "cut and carries its length, and the result is always valid UTF-8",
          "[rbac][a2][validation][audit]") {
    // At the bound: unchanged, so every id a route accepts keeps its audit target unchanged.
    for (const size_t len : {size_t{1}, size_t{64}, size_t{255}, size_t{256}}) {
        const std::string id(len, 'a');
        CHECK(rbac_audit_target(id) == audit_token(id));
    }
    // Over the bound: the first 256 bytes plus the full length, nothing else.
    for (const size_t len : {size_t{257}, size_t{3000}, size_t{8192}}) {
        const std::string id(len, 'a');
        INFO("len " << len);
        const std::string t = rbac_audit_target(id);
        CHECK(t == std::string(256, 'a') + "...len=" + std::to_string(len));
        CHECK(t.size() < 300);
    }
    // Control bytes, spaces and '=' in the kept slice are neutralised exactly as audit_token does.
    const std::string noisy = std::string("a\nb c=d,") + std::string(300, 'x');
    CHECK(rbac_audit_target(noisy).substr(0, 8) == audit_token("a\nb c=d,"));
    CHECK(rbac_audit_target(noisy).find('\n') == std::string::npos);
    // A cut that lands inside a multi-byte character cannot leave invalid UTF-8 in the row.
    std::string multi(255, 'a');
    multi += "\xC3\xA9"; // U+00E9, bytes 255 and 256: the cut keeps the lead byte only
    multi += std::string(100, 'b');
    const std::string cut = rbac_audit_target(multi);
    CHECK(sanitize_utf8_strict(cut) == cut);
    CHECK(cut.find("...len=" + std::to_string(multi.size())) != std::string::npos);
}

// This test pins the call-site contract (the bounded target reaches every audit row). It cannot see
// the btree refusal itself: the harness audit sink is in memory and the id is one repeated
// character, which compresses far below the index limit. The real-index proof is
// "AuditStore: a long random principal id ..." in test_audit_store.cpp.
TEST_CASE("REST A2: a stored principal id of 3000 bytes is removable on the path form and every "
          "audit row for it carries a bounded target",
          "[pg][rest][rbac][a2][validation][audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    const std::string id(3000, 'a');
    {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        auto ins = yuzu::server::pg::exec_params(
            lease.get(),
            "INSERT INTO rbac_store.principal_roles (principal_type, principal_id, role_name) "
            "VALUES ('user', $1, 'Operator')",
            std::vector<std::string>{id});
        REQUIRE(ins.status() == PGRES_COMMAND_OK);
    }
    REQUIRE(holds_role(h, id, "Operator"));
    const std::string target = rbac_audit_target(id);
    REQUIRE(target.size() < 300);

    // Refusals carry the bounded target, not the 3000-byte id.
    h.audit_log.clear();
    auto q = h.unassign_rest_by_query("Operator", id);
    REQUIRE(q);
    CHECK(q->status == 400);
    CHECK(audit_find(h, "rbac.role.unassigned", "denied", target) != nullptr);
    auto post = h.assign_rest("Operator",
                              nlohmann::json{{"principal_type", "user"}, {"principal_id", id}}.dump());
    REQUIRE(post);
    CHECK(post->status == 400);
    CHECK(audit_find(h, "rbac.role.assigned", "denied", target) != nullptr);

    // The removal succeeds and its success row carries the bounded target.
    h.audit_log.clear();
    auto p = h.unassign_rest("Operator", id);
    REQUIRE(p);
    CHECK(p->status == 200);
    CHECK(unassign_data(*p) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
    CHECK_FALSE(holds_role(h, id, "Operator"));
    const auto* ok = audit_find(h, "rbac.role.unassigned", "success", target);
    REQUIRE(ok != nullptr);
    CHECK(ok->detail == "Operator; removed=true");
    // No audit row of this request embeds the full id.
    for (const auto& a : h.audit_log)
        CHECK(a.target_id.size() < 300);
}

TEST_CASE("MCP assign_rbac_role/unassign_rbac_role: an over-length principal id is refused before "
          "the handler, so no audit row of either tool can embed it",
          "[pg][mcp][rbac][a2][validation][audit]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    // The input-schema gate refuses a plain id over 64 bytes before any approval ticket is minted
    // and before the handler runs, so the handler's own `rbac_audit_target` rows cannot be reached
    // with an over-length id over MCP (the helper itself is pinned by its unit test). What is pinned
    // here is the reachable contract: the refusal is a schema error, nothing is granted, and no
    // audit row of the call carries the 3000-byte id.
    const std::string id(3000, 'a');
    for (const std::string tool : {"assign_rbac_role", "unassign_rbac_role"}) {
        INFO(tool);
        h.audit_log.clear();
        nlohmann::json args = {{"principal_id", id}, {"role", "Operator"}};
        if (tool == "assign_rbac_role")
            args["principal_type"] = "user";
        auto res = h.mcp_call_tool(tool, args);
        REQUIRE(res);
        auto body = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
        CHECK(res->body.find(id) == std::string::npos);
        CHECK(h.rbac->get_principal_roles("user", id).empty());
        for (const auto& a : h.audit_log)
            CHECK(a.target_id.size() < 300);
    }

    // The invalid_role_name row runs after the id validator, so its id is one the validator
    // admitted. This pins that the row exists with that target and detail; it does not
    // distinguish the shared helper from a plain neutralisation for an id this short.
    h.audit_log.clear();
    auto badrole = h.mcp_call_tool_approved("unassign_rbac_role",
                                            {{"principal_id", "jane"}, {"role", "Op\x01"}});
    REQUIRE(badrole);
    const auto* r_row = audit_find(h, "rbac.role.unassigned", "denied", "jane");
    REQUIRE(r_row != nullptr);
    CHECK(r_row->detail == "invalid_role_name");
}

TEST_CASE("OpenAPI: both REST unassign operations document `removed` as a required boolean, and "
          "the handler's answer carries exactly the documented keys",
          "[pg][rest][rbac][a2][sso][openapi]") {
    const auto spec = nlohmann::json::parse(yuzu::server::openapi_spec_json(), nullptr, false);
    REQUIRE_FALSE(spec.is_discarded());

    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);

    for (const bool path_form : {true, false}) {
        INFO((path_form ? "path form" : "query form"));
        const std::string spec_path = path_form ? "/rbac/roles/{name}/assignments/{principal_id}"
                                                : "/rbac/roles/{name}/assignments";
        REQUIRE(spec["paths"].contains(spec_path));
        REQUIRE(spec["paths"][spec_path].contains("delete"));
        const auto& ok = spec["paths"][spec_path]["delete"]["responses"]["200"];
        const auto& data = ok["content"]["application/json"]["schema"]["properties"]["data"];
        REQUIRE(data.contains("properties"));
        REQUIRE(data["properties"].contains("removed"));
        CHECK(data["properties"]["removed"]["type"] == "boolean");
        REQUIRE(data.contains("required"));
        const auto& req = data["required"];
        CHECK(std::find(req.begin(), req.end(), "removed") != req.end());
        CHECK(std::find(req.begin(), req.end(), "unassigned") != req.end());

        // The real answer (a removal and then a no-op) carries a boolean `removed` and no key
        // the schema does not list, and every listed key is present: a handler/schema drift
        // in either direction fails here.
        for (const bool expect_removed : {true, false}) {
            INFO((expect_removed ? "removal" : "idempotent repeat"));
            if (expect_removed)
                REQUIRE(h.rbac->assign_role({"user", "jane", "Operator"}).has_value());
            auto res = path_form ? h.unassign_rest("Operator", "jane")
                                 : h.unassign_rest_by_query("Operator", "jane");
            REQUIRE(res);
            REQUIRE(res->status == 200);
            const auto body = unassign_data(*res);
            REQUIRE(body.contains("removed"));
            CHECK(body["removed"].is_boolean());
            CHECK(body["removed"].get<bool>() == expect_removed);
            for (const auto& [key, value] : body.items()) {
                INFO("response key " << key);
                CHECK(data["properties"].contains(key));
            }
            for (const auto& key : req) {
                INFO("required key " << key);
                CHECK(body.contains(key.get<std::string>()));
            }
        }
    }
}

TEST_CASE("REST assign and DELETE ?principal_id=: a well-formed multibyte SSO id round-trips",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    const std::string id = "oidc:https://idp.example.test/\xC3\xA9#sub-\xE2\x82\xAC";
    auto a = h.assign_rest("Operator",
                           nlohmann::json{{"principal_type", "user"}, {"principal_id", id}}.dump());
    REQUIRE(a);
    CHECK(a->status == 201);
    CHECK(holds_role(h, id, "Operator"));
    auto u = h.unassign_rest_by_query("Operator", id);
    REQUIRE(u);
    CHECK(u->status == 200);
    CHECK(unassign_data(*u) == nlohmann::json({{"unassigned", true}, {"removed", true}}));
    CHECK_FALSE(holds_role(h, id, "Operator"));
}

TEST_CASE("REST unassign: the answer says whether a grant was removed (removed true, then false), "
          "and a truncated or mistyped id is removed=false with the real grant still live",
          "[pg][rest][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());
    REQUIRE(h.rbac->assign_role({"user", "jane", "Viewer"}).has_value());

    const nlohmann::json kRemoved = {{"unassigned", true}, {"removed", true}};
    const nlohmann::json kNothing = {{"unassigned", true}, {"removed", false}};

    // A truncated SSO id (query form) and a typo'd username (path form): 200, nothing removed.
    auto truncated = h.unassign_rest_by_query("Operator", kOidcId.substr(0, kOidcId.size() - 1));
    REQUIRE(truncated);
    CHECK(truncated->status == 200);
    CHECK(unassign_data(*truncated) == kNothing);
    CHECK(holds_role(h, kOidcId, "Operator"));
    auto typo = h.unassign_rest("Viewer", "jan");
    REQUIRE(typo);
    CHECK(typo->status == 200);
    CHECK(unassign_data(*typo) == kNothing);
    CHECK(holds_role(h, "jane", "Viewer"));
    // The audit row says the same (removed=false) for the no-op.
    const auto* noop = audit_find(h, "rbac.role.unassigned", "success",
                                  audit_token(kOidcId.substr(0, kOidcId.size() - 1)));
    REQUIRE(noop != nullptr);
    CHECK(noop->detail == "Operator; removed=false");

    // The right ids remove it (true), and a repeat is a no-op (false), on both forms.
    auto q1 = h.unassign_rest_by_query("Operator", kOidcId);
    REQUIRE(q1);
    CHECK(unassign_data(*q1) == kRemoved);
    auto q2 = h.unassign_rest_by_query("Operator", kOidcId);
    REQUIRE(q2);
    CHECK(unassign_data(*q2) == kNothing);
    auto p1 = h.unassign_rest("Viewer", "jane");
    REQUIRE(p1);
    CHECK(unassign_data(*p1) == kRemoved);
    auto p2 = h.unassign_rest("Viewer", "jane");
    REQUIRE(p2);
    CHECK(unassign_data(*p2) == kNothing);
}

TEST_CASE("MCP unassign_rbac_role: the payload carries removed (true, then false) beside unassigned",
          "[pg][mcp][rbac][a2][sso]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());

    const auto payload_of = [](const httplib::Response& res) {
        const auto body = nlohmann::json::parse(res.body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE_FALSE(body.contains("error"));
        return body["result"]["structuredContent"];
    };
    auto first = h.mcp_call_tool_approved("unassign_rbac_role",
                                          {{"principal_id", kOidcId}, {"role", "Operator"}});
    REQUIRE(first);
    CHECK(payload_of(*first) == nlohmann::json({{"unassigned", true},
                                                {"removed", true},
                                                {"principal_id", kOidcId},
                                                {"role", "Operator"}}));
    auto second = h.mcp_call_tool_approved("unassign_rbac_role",
                                           {{"principal_id", kOidcId}, {"role", "Operator"}});
    REQUIRE(second);
    CHECK(payload_of(*second) == nlohmann::json({{"unassigned", true},
                                                 {"removed", false},
                                                 {"principal_id", kOidcId},
                                                 {"role", "Operator"}}));
    // A truncated id removes nothing and says so.
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Viewer"}).has_value());
    const auto short_id = kOidcId.substr(0, kOidcId.size() - 1);
    auto wrong = h.mcp_call_tool_approved("unassign_rbac_role",
                                          {{"principal_id", short_id}, {"role", "Viewer"}});
    REQUIRE(wrong);
    CHECK(payload_of(*wrong)["removed"] == false);
    CHECK(holds_role(h, kOidcId, "Viewer"));
}

TEST_CASE("MCP: the unassign_rbac_role output schema documents removed and requires it",
          "[pg][mcp][rbac][a2]") {
    RbacRoleHarness h;
    auto res = h.mcp_call(R"({"jsonrpc":"2.0","method":"tools/list","id":1})");
    REQUIRE(res);
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body.contains("result"));
    int seen = 0;
    for (const auto& t : body["result"]["tools"]) {
        if (t.value("name", "") != "unassign_rbac_role")
            continue;
        ++seen;
        const auto& schema = t["outputSchema"];
        CHECK(schema["properties"]["removed"]["type"] == "boolean");
        const auto& req = schema["required"];
        CHECK(std::find(req.begin(), req.end(), "removed") != req.end());
        CHECK(std::find(req.begin(), req.end(), "unassigned") != req.end());
    }
    CHECK(seen == 1);
}

TEST_CASE("MCP schema and helper agree on principal_id: every id the helper accepts passes the "
          "served schema, every id it refuses fails it (bytes, not characters)",
          "[mcp][rbac][a2][sso][validation]") {
    const auto schemas = yuzu::server::mcp::input_schemas_for_test();

    // Accepted: plain usernames, the 255-byte edge in ASCII and in multibyte text, non-ASCII ids.
    std::vector<std::pair<std::string, std::string>> corpus = {
        {"jane", "username"},
        {std::string(64, 'a'), "64-byte username"},
        {kOidcId, "oidc id"},
        {kSamlId, "saml id"},
        {"oidc:" + std::string(250, 'a'), "255 bytes, ASCII"},
        {"oidc:iss#\xC3\xA9", "non-ASCII U+00E9"},
        {"oidc:iss#\xC2\x85", "U+0085 (a C1 control the helper does not refuse)"},
        {"oidc:iss#\xE2\x80\xA8", "U+2028 line separator"},
        {"saml:\xF0\x9F\x98\x80", "four-byte character"},
    };
    std::string multibyte_at_limit = "oidc:";
    for (int i = 0; i < 83; ++i)
        multibyte_at_limit += "\xE2\x82\xAC";
    multibyte_at_limit += "a";
    REQUIRE(multibyte_at_limit.size() == 255);
    corpus.push_back({multibyte_at_limit, "255 bytes, multibyte"});
    // Refused: one byte over, in ASCII and in multibyte text (character count is far under 255).
    corpus.push_back({"oidc:" + std::string(251, 'a'), "256 bytes, ASCII"});
    corpus.push_back({multibyte_at_limit + "a", "256 bytes, multibyte"});
    std::string multibyte_over = "oidc:";
    for (int i = 0; i < 120; ++i)
        multibyte_over += "\xE2\x82\xAC";
    corpus.push_back({multibyte_over, "365 bytes, 125 characters"});
    for (const auto& [id, why] : refused_principal_ids())
        if (!id.empty())
            corpus.push_back({id, "refused list: " + why});
    // Malformed UTF-8 is deliberately NOT in this corpus: RE2 decodes leniently (it accepts an
    // overlong three-byte form, a surrogate and a value above U+10FFFF inside a negated class), so
    // the schema alone does not refuse every such id. None of them can reach the schema: a JSON
    // body carrying one is refused as a parse error first (the test below loops the whole list).

    for (const char* tool : {"assign_rbac_role", "unassign_rbac_role"}) {
        const auto it = std::find_if(schemas.begin(), schemas.end(),
                                     [&](const auto& s) { return s.name == tool; });
        REQUIRE(it != schemas.end());
        auto compiled = yuzu::server::mcp::compile_input_schema(it->schema_json);
        REQUIRE(compiled.has_value());
        for (const auto& [id, why] : corpus) {
            INFO(tool << ": " << why << " (" << id.size() << " bytes)");
            nlohmann::json args = {{"principal_id", id}, {"role", "Operator"}};
            if (std::string_view(tool) == "assign_rbac_role")
                args["principal_type"] = "user";
            const bool schema_ok = !compiled->validate(args).has_value();
            CHECK(schema_ok == is_rbac_assignable_principal(id));
        }
    }
}

TEST_CASE("MCP at the supervised tier: the schema gate refuses a bad principal_id first, so the "
          "handler's own refusal branch and its rbac.role.unassigned denied row are not reached by "
          "any id; the row written is the gate's mcp.<tool> row",
          "[pg][mcp][rbac][a2][sso][validation]") {
    // WHAT THIS PINS (agent-visible audit contract, C-2/QE-1). The #2405 schema gate runs before
    // any approval ticket work, for every approval-gated tool, i.e. for both of these at the
    // supervised tier (the only tier with Security:Write). The served pattern and `maxLength`
    // count what the helper counts (maxLength is BYTES, enforced by mcp_input_schema.cpp), and a
    // JSON body cannot carry malformed UTF-8 (the parser refuses it, below), so no id passes the
    // schema and then fails `is_rbac_assignable_principal`: the differential test above proves
    // the two agree on the corpus. The handler's `invalid principal_id format` branch (and its
    // `rbac.role.unassigned` / `denied` row) is therefore defence in depth with no reach from
    // MCP here. That row IS exercised on the REST query form (the 400 tests above).
    //
    // What an MCP caller sees instead is ONE row from the gate, written by `mcp_audit` as
    //   action = "mcp.<tool>", result = "denied", target_type = "mcp_tool", target_id = "<tool>",
    //   detail = "arguments do not match the tool input schema at '/principal_id' correlation_id=<cid>"
    // The refused id is NOT in the row at all (the target is the tool name and the path is the
    // property name), so there is nothing to neutralise.
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());

    for (const char* bad : {"engine:vuln", "ad:corp#bob", "Engine:vuln", "OIDC:iss#sub", "oidc:"}) {
        INFO(bad);
        for (const char* tool : {"assign_rbac_role", "unassign_rbac_role"}) {
            INFO(tool);
            h.audit_log.clear();
            nlohmann::json args = {{"principal_id", bad}, {"role", "Operator"}};
            if (std::string_view(tool) == "assign_rbac_role")
                args["principal_type"] = "user";
            auto res = h.mcp_call_tool(tool, args);
            REQUIRE(res);
            const auto body = nlohmann::json::parse(res->body, nullptr, false);
            REQUIRE_FALSE(body.is_discarded());
            REQUIRE(body.contains("error"));
            CHECK(body["error"]["code"] == yuzu::server::mcp::kInvalidParams);
            REQUIRE(h.audit_log.size() == 1);
            const auto& row = h.audit_log.front();
            CHECK(row.action == std::string("mcp.") + tool);
            CHECK(row.result == "denied");
            CHECK(row.target_type == "mcp_tool");
            CHECK(row.target_id == tool);
            CHECK(row.detail.rfind("arguments do not match the tool input schema at "
                                   "'/principal_id' correlation_id=",
                                   0) == 0);
            CHECK(row.detail.find(bad) == std::string::npos);
            // No domain row: neither the handler's refusal nor a success.
            CHECK(audit_count(h, "rbac.role.unassigned") == 0);
            CHECK(audit_count(h, "rbac.role.assigned") == 0);
        }
    }
    CHECK(holds_role(h, kOidcId, "Operator"));
}

TEST_CASE("MCP: an id with malformed UTF-8 never reaches a tool, because the JSON-RPC body is "
          "refused as a parse error",
          "[pg][mcp][rbac][a2][sso][validation]") {
    RbacRoleHarness h;
    h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Operator"}).has_value());

    for (const auto& [id, why] : malformed_utf8_principal_ids()) {
        INFO(why);
        const std::string body =
            std::string(R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":)"
                        R"({"name":"unassign_rbac_role","arguments":{"principal_id":")") +
            id + R"(","role":"Operator"}}})";
        auto res = h.mcp_call(body);
        REQUIRE(res);
        const auto j = nlohmann::json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        REQUIRE(j.contains("error"));
        CHECK(j["error"]["code"] == yuzu::server::mcp::kParseError);
    }
    CHECK(holds_role(h, kOidcId, "Operator"));
    CHECK_FALSE(any_success_row(h));
}

TEST_CASE("last-Administrator guard, pinned residual: a provisioned ACTIVE SSO administrator row "
          "holding the grant is counted as a survivor, whatever happened to the person in the IdP",
          "[pg][rbac][a2][sso][guard_residual]") {
    // This pins the guard's COUNTING RULE as it stands, the documented residual in
    // docs/user-manual/rbac.md. It does not run the deprovision flow, so a change confined to
    // deprovision_revoke.cpp would not flip it; a change to the rule (the guard reading credentials,
    // or a deactivation hook on the row) does. SCIM
    // deprovisioning revokes sessions, API tokens and the login (deprovision_revoke.cpp) but does
    // not deactivate an SSO `auth.users` row, and the guard counts "an Administrator grant on a
    // principal with an ACTIVE auth.users row". The guard reads only the row and the grant, never
    // credentials, so the state a deprovisioned SSO administrator leaves behind is exactly a
    // provisioned, active row holding the grant; no credential helper needs to run to build it.
    // When the rule changes, the FIRST check below flips: change it deliberately, with the doc.
    RbacRoleHarness h;
    h.use_real_sessions(); // a user Administrator unassign clears durable elevations
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    REQUIRE(h.auth_db->upsert_user("guard_resid_local", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "guard_resid_local", "Administrator"}).has_value());
    REQUIRE(h.seed_sso_row(kOidcId)); // "deprovisioned" in the IdP, row still active
    REQUIRE(h.rbac->assign_role({"user", kOidcId, "Administrator"}).has_value());

    // The local administrator can be removed because the (deprovisioned) SSO row counts as a
    // survivor: the fleet is left with no person who can actually sign in as an administrator.
    const auto removed = h.rbac->unassign_role_detailed("user", "guard_resid_local", "Administrator");
    REQUIRE(removed.has_value());
    CHECK(removed->removed);
    CHECK(holds_role(h, kOidcId, "Administrator"));

    // Control: an SSO administrator grant with NO row (a SAML id that has not signed in, or whose id the store cannot hold) is not counted, so
    // the same removal is refused when it is the only other grant.
    REQUIRE(h.auth_db->upsert_user("guard_resid_local2", "hash", "salt", auth::Role::user).has_value());
    REQUIRE(h.rbac->assign_role({"user", "guard_resid_local2", "Administrator"}).has_value());
    REQUIRE(h.rbac->unassign_role_detailed("user", kOidcId, "Administrator").has_value());
    REQUIRE(h.rbac->assign_role({"user", kSamlId, "Administrator"}).has_value());
    const auto refused =
        h.rbac->unassign_role_detailed("user", "guard_resid_local2", "Administrator");
    REQUIRE_FALSE(refused.has_value());
    CHECK(is_rbac_last_admin_refusal(refused.error()));
}
