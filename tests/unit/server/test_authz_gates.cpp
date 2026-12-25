/**
 * test_authz_gates.cpp -- Unit tests for the service-scope-confinement primitives
 * `AuthRoutes::require_fleet_read` / `confine_agent_target` (authz_gates.hpp/.cpp), including
 * the ITServiceOwner authority ceiling (`authz::service_ceiling_check`) and how it behaves
 * when the RBAC store is degraded.
 *
 * They drive a service-scoped token through the real AuthRoutes gates with RBAC enabled and a
 * real tag store, which no other test file does at the chokepoint level. `require_fleet_read`
 * is called by production routes; `confine_agent_target` has no production caller.
 */

#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "authz_gates.hpp"
#include "device_routes.hpp"  // the dashboard "Get live info" run route, held to the same ceiling
#include "execution_scope_rules.hpp" // execution_owner_key: the result poll's owner bind (#9163)
#include "live_model.hpp" // kind_grant_pairs: the pairs a live kind asks the ceiling about
#include "service_scope_policy.hpp"

#include "management_group_store.hpp"
#include "mcp_policy.hpp"
#include "oidc_principal.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include "tag_routes.hpp"
#include "tag_store.hpp"
#include "test_api_token_pg_helper.hpp"  // ApiTokenStorePg
#include "test_mgmt_group_pg_helper.hpp" // ManagementGroupStorePg

#include "../test_helpers.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/scim_store.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
namespace pg = yuzu::server::pg;
using pg::PgPool;

namespace {

bool contains(const std::vector<std::string>& v, const std::string& x) {
    return std::find(v.begin(), v.end(), x) != v.end();
}

httplib::Request bearer_request(const std::string& token) {
    httplib::Request req;
    req.headers.emplace("Authorization", "Bearer " + token);
    return req;
}

int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Drop the tags table out from under a live TagStore so its next read fails
// deterministically — same degrade injection as test_rest_tag_routes.cpp /
// test_tag_store.cpp (ADR-0050). On PG this replaces BOTH of the SQLite
// mechanisms this file used pre-migration (authorizer prepare-deny and
// progress-handler mid-scan interrupt): libpq returns one status-checked
// PGresult per query, so prepare-time vs mid-scan failure is not a
// distinction the store can observe — any query failure is the single
// degraded case, TagReadError::kDegraded.
void drop_tags_table(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), "DROP TABLE tag_store.tags CASCADE")};
    REQUIRE(r.ok());
}

// Distinct template name from every other file's "rbacstore*" registrations
// (test_list_read_confinement.cpp's "rbacstore", test_engine_principal_
// integration.cpp's "rbacstore_integ") — same registry, no shared-state risk.
yuzu::test::PgTestTemplate rbac_gates_tpl{
    "rbacstore_authzgates", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac (authz_gates) template: store failed to migrate/seed");
        TagStore tags{pool};
        if (!tags.is_open())
            throw std::runtime_error("rbac (authz_gates) template: tag store failed to migrate");
    }};

/// Full-stack rig: real RbacStorePg + real ManagementGroupStorePg + real
/// ApiTokenStorePg + a PG TagStore (ADR-0050, sharing the rbac clone's
/// database — its own `tag_store` schema, no conflict), wired into a real
/// AuthRoutes exactly as ServerImpl wires it (auth_routes.hpp:73-78).
///
/// Management-group tree (mirrors test_list_read_confinement.cpp's Rig):
///   P ─┬─ C1        S   (P and S are roots; C1,C2 are children of P)
///      └─ C2
/// Members: a_p∈P, a_c1∈C1, a_c2∈C2, a_s∈S. Tag store: "printers" service ==
/// {a_p, a_c1, a_s} — overlaps P's subtree AND crosses into S, so
/// intersecting mgmt-scope against it is a REAL narrowing, not a no-op.
struct GatesRig {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    PgPool pool;
    RbacStore rbac;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    TagStore tags;
    // Shares the rbac database via a second pool (its own `audit_store`
    // schema, no conflict) — same pattern as test_rest_api_tokens.cpp's
    // CSPRNG-failure audit test. Real AuditStore, not nullptr, so denial
    // paths' audit_log calls are regression-testable (quality-engineer,
    // governance Gate 8 re-review 2026-08-17: the cc93f499c arg-order bug
    // this fixed had zero coverage until this rig wired one in).
    PgPool audit_pool;
    AuditStore audit_store;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;
    std::string gP, gC1, gC2, gS;

    explicit GatesRig(const std::string& dsn)
        : pool{{.conninfo = dsn, .size = 4}}, rbac{pool}, tags{pool},
          audit_pool{{.conninfo = dsn, .size = 2}}, audit_store{audit_pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit_store.is_open());
        rbac.set_rbac_enabled(true); // enforcement in effect, not legacy-open

        REQUIRE(rbac.create_role({"RespReader", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"RespReader", "Response", "Read", "allow"}).has_value());
        REQUIRE(rbac.create_role({"RespDenier", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"RespDenier", "Response", "Read", "deny"}).has_value());

        gP = make_group("P", "");
        gC1 = make_group("C1", gP);
        gC2 = make_group("C2", gP);
        gS = make_group("S", "");

        REQUIRE(mgmt.add_member(gP, "a_p").has_value());
        REQUIRE(mgmt.add_member(gC1, "a_c1").has_value());
        REQUIRE(mgmt.add_member(gC2, "a_c2").has_value());
        REQUIRE(mgmt.add_member(gS, "a_s").has_value());

        REQUIRE(tags.set_tag("a_p", "service", "printers").has_value());
        REQUIRE(tags.set_tag("a_c1", "service", "printers").has_value());
        REQUIRE(tags.set_tag("a_s", "service", "printers").has_value());
        // a_c2 deliberately untagged: inside mgmt scope, outside service scope.

        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));

        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(), &audit_store,
                                          &mgmt, &tags,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
    }

    std::string make_group(const std::string& name, const std::string& parent) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        g.parent_id = parent;
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    void group_assign(const std::string& group, const std::string& user, const std::string& role) {
        REQUIRE(mgmt.assign_role({group, "user", user, role}).has_value());
    }

    /// Mint a token as "minter" — scope_service empty ⇒ a non-service token.
    std::string mint(const std::string& scope_service = {}) {
        auto raw =
            api_tokens->create_token("gates-test", "minter", now_epoch() + 3600, scope_service);
        REQUIRE(raw.has_value());
        return *raw;
    }
};

} // namespace

// ═══════════════════════════════════════════════════════════════════════════
// require_fleet_read — the six composition cells (implementation plan §2d):
// three mgmt decisions {Deny, AdmitAll, AdmitScoped-M} × service {absent, S}.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("require_fleet_read: Deny × absent service ⇒ Forbidden",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    // "minter" holds no Response:Read grant at all ⇒ authorize_list_read DenyAll.
    auto token = r.mint(); // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
}

TEST_CASE("require_fleet_read: null management-group store ⇒ Degraded, never a "
          "permanent-looking Forbidden",
          "[pg][auth_routes][authz_gates][service_scope]") {
    // Same "no grant at all" caller shape as the sibling Deny test above, but
    // with mgmt_group_store_=nullptr — rbac_store_/tag_store_ each get an
    // explicit pre-check (line ~117/196) that turns "store unavailable" into
    // 503 Degraded before a real authorization decision is even attempted;
    // this axis had none, so a null store silently fell through into
    // authorize_list_read -> resolve_perm_groups, which itself already
    // null-checks mgmt_store and returns unexpected("management group store
    // unavailable") -> DenyAll -> a 403 indistinguishable from "you genuinely
    // have no grant" (unhappy-path finding UP-1, governance run 2026-08-20).
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens;
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    PgPool pool{{.conninfo = rbac_db_.dsn(), .size = 4}};
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());
    rbac.set_rbac_enabled(true);
    REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));

    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    AuthRoutes ar(cfg, auth_mgr, &rbac, api_tokens.get(), /*audit_store=*/nullptr,
                  /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

    auto raw = api_tokens->create_token("gates-test", "minter", now_epoch() + 3600);
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    auto result = ar.require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == 5000);
}

TEST_CASE("require_fleet_read: Deny × service S ⇒ Forbidden (mgmt axis is decisive)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
}

TEST_CASE("require_fleet_read: AdmitAll × absent service ⇒ unfiltered "
          "(byte-identical regression: authorize_list_read alone)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    auto token = r.mint();                                                     // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK(result->unfiltered());
}

TEST_CASE("require_fleet_read: AdmitAll × service S ⇒ scoped to S "
          "(the never-unfiltered CDX-001 property, list-read side)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK_FALSE(result->unfiltered()); // never unfiltered, DESPITE the global grant
    CHECK(result->in_scope("a_p"));
    CHECK(result->in_scope("a_c1"));
    CHECK(result->in_scope("a_s"));
    CHECK_FALSE(result->in_scope("a_c2")); // untagged — outside the service axis
}

TEST_CASE("require_fleet_read: AdmitScoped-M × absent service ⇒ mgmt scope alone "
          "(byte-identical regression: authorize_list_read alone)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.group_assign(r.gP, "minter", "RespReader"); // group allow ⇒ AdmitScoped(P's subtree)
    auto token = r.mint();                        // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK_FALSE(result->unfiltered());
    CHECK(result->in_scope("a_p"));
    CHECK(result->in_scope("a_c1"));
    CHECK(result->in_scope("a_c2")); // INV-4 descendant-ward expansion
    CHECK_FALSE(result->in_scope("a_s"));

    // Pin against the raw authorize_list_read call: identical visible set.
    auto raw = r.rbac.authorize_list_read("minter", "Response", "Read", &r.mgmt);
    REQUIRE(raw.decision == ListReadDecision::AdmitScoped);
    for (const auto& id : raw.visible_agents)
        CHECK(result->in_scope(id));
}

TEST_CASE("require_fleet_read: AdmitScoped-M × service S ⇒ real intersection, "
          "narrower than either axis alone",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.group_assign(r.gP, "minter", "RespReader"); // AdmitScoped({a_p,a_c1,a_c2})
    auto token = r.mint("printers");              // service S = {a_p,a_c1,a_s}
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK_FALSE(result->unfiltered());
    CHECK(result->in_scope("a_p"));        // in both
    CHECK(result->in_scope("a_c1"));       // in both
    CHECK_FALSE(result->in_scope("a_c2")); // mgmt-only, dropped by the service axis
    CHECK_FALSE(result->in_scope("a_s"));  // service-only, dropped by the mgmt axis

    const std::vector<std::string> requested{"a_p", "a_c1", "a_c2", "a_s"};
    auto filtered = result->filter(requested);
    CHECK(filtered.size() == 2);
    CHECK(contains(filtered, "a_p"));
    CHECK(contains(filtered, "a_c1"));
}

TEST_CASE("require_fleet_read: documented pairing — require_permission-then-this-gate is "
          "the wrong sequence and denies a mgmt-scoped-only caller; this gate alone admits them",
          "[pg][auth_routes][authz_gates][service_scope]") {
    // Falsifier for the BLOCKING finding fjarvis's review caught (2026-08-17,
    // PR #3216): the doc comment on require_fleet_read used to instruct
    // callers to pair it with require_permission for the same
    // (securable_type, operation). require_permission's ordinary RBAC branch
    // decides on RbacStore::check_permission ALONE — no mgmt_group_store_ —
    // so a caller whose only grant is management-group-scoped is rejected by
    // require_permission before ever reaching require_fleet_read's own
    // authorize_list_read call, making the AdmitScoped branch unreachable
    // for exactly the confined reader ADR-0017 exists to serve. The doc
    // comment is now corrected to say the opposite (do NOT pair with
    // require_permission — this gate is self-sufficient for that axis).
    // This test pins both halves of that correction as executable facts.
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.group_assign(r.gP, "minter", "RespReader"); // ONLY a group-scoped grant — no global grant
    auto token = r.mint();                        // non-service
    auto req_a = bearer_request(token);
    httplib::Response res_a;

    // The OLD documented (broken) sequence: require_permission first.
    bool old_sequence_admitted = r.ar->require_permission(req_a, res_a, "Response", "Read");
    CHECK_FALSE(old_sequence_admitted); // denied — the finding, demonstrated
    CHECK(res_a.status == 403);

    // The CORRECTED sequence: require_fleet_read alone, no require_permission
    // in front of or behind it. Same caller, same grant, fresh request/response.
    auto req_b = bearer_request(token);
    httplib::Response res_b;
    auto result = r.ar->require_fleet_read(req_b, res_b, "Response", "Read");
    REQUIRE(result.has_value()); // admitted — the gate is self-sufficient
    CHECK_FALSE(result->unfiltered());
    CHECK(result->in_scope("a_p"));       // exactly this group's witness
    CHECK_FALSE(result->in_scope("a_s")); // NOT the whole fleet — a_s is outside group P
}

// ── Caller-class ladder (#3290 D1 — elevated/mcp_tier; engine coverage lives
// in test_engine_principal_integration.cpp §6c, alongside require_permission/
// require_list_read's own engine-branch tests) ──────────────────────────────

TEST_CASE("require_fleet_read: non-Read operation ⇒ Forbidden (structurally "
          "Read-only, mirrors require_list_read)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    auto token = r.mint();                                                    // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    // Even a global RBAC grant does not admit a non-Read operation through
    // this gate — the legacy-open AdmitAll branch never applies to a
    // mutation here.
    auto result = r.ar->require_fleet_read(req, res, "Response", "Write");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
}

TEST_CASE("require_fleet_read: JIT-elevated non-service session ⇒ TOP, no "
          "underlying RBAC grant needed (the #3038 regression class)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    // "minter" holds NO Response:Read grant of any kind — elevation alone
    // must still admit, and require_fleet_read must NOT call
    // authorize_list_read for an elevated session (which would deny a
    // grant-less caller).
    auto cookie_token = r.auth_mgr.create_local_session_for_test("minter", auth::Role::user,
                                                        /*mfa_verified=*/true);
    REQUIRE(r.auth_mgr.elevate_session(cookie_token, std::chrono::seconds(300)).has_value());
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + cookie_token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK(result->unfiltered()); // TOP — elevation alone, no meet(mgmt, service)
}

TEST_CASE("require_fleet_read: mcp_tier='readonly' token, Read op ⇒ tier "
          "falls through to the RBAC axis (does not itself deny a tier that "
          "allows Read)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    auto raw = r.api_tokens->create_token("gates-test-tier", "minter", now_epoch() + 3600,
                                          /*scope_service=*/"", /*mcp_tier=*/"readonly");
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK(result->unfiltered());
}

// #4041: list_agents dropped its own tier_allows. The C8 gate checks the tool's pair first;
// this branch is the backstop behind it. No real tier denies Infrastructure:Read (every
// tier allows Read there), so the branch is exercised on a securable whose Read every tier
// refuses (TlsConfig, mcp_policy.hpp's always-denied set) with a real, mintable readonly
// token. The tier branch precedes the RBAC axis, so a global grant does not rescue the call.
TEST_CASE("require_fleet_read: an MCP tier that does not allow the pair is denied 403 by the "
          "tier branch, ahead of RBAC",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"RespReader", "TlsConfig", "Read", "allow"}).has_value());
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    auto raw = r.api_tokens->create_token("gates-test-tier-deny", "minter", now_epoch() + 3600,
                                          /*scope_service=*/"", /*mcp_tier=*/"readonly");
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    REQUIRE_FALSE(yuzu::server::mcp::tier_allows("readonly", "TlsConfig", "Read"));
    auto result = r.ar->require_fleet_read(req, res, "TlsConfig", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("MCP token tier") != std::string::npos);
}

// An unknown tier is admitted by /mcp/v1/ admission (mcp_admission.hpp:33) and the token
// store refuses to mint one, so the only layer that decides it is tier_allows' final deny.
TEST_CASE("tier_allows: an unknown tier is denied for the list_agents pair",
          "[mcp][security]") {
    CHECK_FALSE(yuzu::server::mcp::tier_allows("bogus", "Infrastructure", "Read"));
    CHECK(yuzu::server::mcp::tier_allows("readonly", "Infrastructure", "Read"));
    CHECK(yuzu::server::mcp::tier_allows("operator", "Infrastructure", "Read"));
    CHECK(yuzu::server::mcp::tier_allows("supervised", "Infrastructure", "Read"));
}

// ── Degradation and store-unavailable failure modes ─────────────────────────

TEST_CASE("require_fleet_read: null tag store on a service token ⇒ Degraded",
          "[pg][auth_routes][authz_gates][service_scope]") {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens;
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    PgPool pool{{.conninfo = rbac_db_.dsn(), .size = 4}};
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());
    rbac.set_rbac_enabled(true);
    REQUIRE(rbac.create_role({"RespReader", "", false, 0}).has_value());
    REQUIRE(rbac.set_permission({"RespReader", "Response", "Read", "allow"}).has_value());
    REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
    REQUIRE(rbac.assign_role({"user", "minter", "RespReader"}).has_value());

    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    AuthRoutes ar(cfg, auth_mgr, &rbac, api_tokens.get(), /*audit_store=*/nullptr,
                  /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

    auto raw = api_tokens->create_token("gates-test", "minter", now_epoch() + 3600, "printers");
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    auto result = ar.require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
}

TEST_CASE("require_fleet_read: degraded tag-store read on a service token ⇒ Degraded, "
          "never a partial admit",
          "[pg][auth_routes][authz_gates][service_scope]") {
    // Pre-ADR-0050 this was TWO tests, exercising SQLite's prepare-deny and
    // mid-scan-interrupt failure paths separately. The PG TagStore has no
    // such split to test — agents_with_tag issues one query and checks one
    // PGresult status, so a partial row set is structurally unobservable and
    // every read failure is the single kDegraded case this test injects.
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    drop_tags_table(rbac_db_.dsn());

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
}

TEST_CASE("require_fleet_read: genuinely empty service set ⇒ admitted-empty witness, "
          "not denied (present-empty != degraded)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // AdmitAll
    auto token = r.mint("no-such-service"); // no agent carries this tag value
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value()); // present, not an error — a real answer, not a degradation
    CHECK_FALSE(result->unfiltered());
    CHECK_FALSE(result->in_scope("a_p"));
    CHECK_FALSE(result->in_scope("a_c1"));
    CHECK_FALSE(result->in_scope("a_s"));
}

// ITServiceOwner AUTHORITY CEILING on the service axis (parity with require_permission's
// service branch). The minter holds a GLOBAL grant and the tag meet would admit, so only the
// ceiling can produce the 403. `remove_permission` is the operator revoke (it records the
// `revoked_seed_defaults` marker so a reboot does not re-seed the pair).
TEST_CASE("require_fleet_read: service token - ITServiceOwner lacks the pair => Forbidden even "
          "when the minter holds it and the tag meet would admit",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value()); // GLOBAL allow
    const auto svc = r.mint("printers");
    const auto plain = r.mint();

    // Ceiling PRESENT (seeded ITServiceOwner Response CRUD): admitted, narrowed to the tag set.
    {
        auto req = bearer_request(svc);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE(result.has_value());
        CHECK_FALSE(result->unfiltered());
        CHECK(result->in_scope("a_p"));
        CHECK_FALSE(result->in_scope("a_c2"));
    }

    // Operator revokes the pair from ITServiceOwner only.
    REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Response", "Read").has_value());

    {
        auto req = bearer_request(svc);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == authz::GateFailure::Forbidden);
        CHECK(res.status == 403);
        CHECK(res.body.find("service-scoped token does not grant Response:Read") !=
              std::string::npos);
        // Clause 5: a grant to the minter would not admit this caller, so no `.permission`.
        CHECK(res.body.find("\"permission\"") == std::string::npos);
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].action == "auth.fleet_read_required");
        CHECK((*rows)[0].result == "denied");
        CHECK((*rows)[0].detail.find("lacks ITServiceOwner permission Response:Read") !=
              std::string::npos);
    }
    // The same minter's NON-service token is unaffected (the ceiling is service-axis only).
    {
        auto req = bearer_request(plain);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE(result.has_value());
        CHECK(result->unfiltered());
    }
    // The revoke is pair-specific: another pair ITServiceOwner still holds is admitted.
    REQUIRE(r.rbac.create_role({"ExecReaderGate", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"ExecReaderGate", "Execution", "Read", "allow"}).has_value());
    REQUIRE(r.rbac.assign_role({"user", "minter", "ExecReaderGate"}).has_value());
    {
        auto req = bearer_request(svc);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Execution", "Read");
        REQUIRE(result.has_value());
        CHECK_FALSE(result->unfiltered());
    }
}

// What a gate that can succeed on retry (require_fleet_read, require_scoped_permission) must
// answer for a Degraded ceiling read: 503, a machine retry hint, no `.permission` (an outage
// is not cured by a grant) and none of the definitive-deny wording.
namespace {
void check_ceiling_degraded_503(const httplib::Response& res) {
    CHECK(res.status == 503);
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.contains("error"));
    REQUIRE(j.at("error").contains("retry_after_ms"));
    CHECK(j.at("error").at("retry_after_ms").get<std::int64_t>() == 5000);
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(res.body.find("does not grant") == std::string::npos);
}

// What require_permission answers for a Degraded ceiling read: the SAME definitive
// default-deny 403 a healthy read gets (the empty allow-list refuses the pair whatever the
// ceiling read returns), so no retry hint, no `.permission`, no degraded wording.
void check_default_deny_403(const httplib::Response& res) {
    CHECK(res.status == 403);
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.contains("error"));
    CHECK(j.at("error").value("retry_after_ms", nlohmann::json{}).is_null());
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(res.body.find("not on the service-scope global-safe allow-list") !=
          std::string::npos);
    CHECK(res.body.find("degraded") == std::string::npos);
}
} // namespace

TEST_CASE("require_fleet_read: service token - degraded ITServiceOwner permission read => "
          "503 retryable with the degrade metric (fail closed and never an admit); "
          "require_scoped_permission answers the same 503, require_permission answers the "
          "definitive default-deny 403 with no retry hint and no degrade count",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    r.rbac.set_metrics(&metrics); // publishes the breaker gauge
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");

    // Drop the permission table out from under the live store so the ceiling read fails.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(d.ok());
    }
    const auto degrade = [&](const char* reason) {
        return metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", reason}})
            .value();
    };

    auto req = bearer_request(svc);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == 5000);
    // One failed ceiling read is one step short of the breaker threshold.
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 0.0);
    // An outage is not a missing grant: no `.permission` (clause 5) and no "does not grant".
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(res.body.find("does not grant") == std::string::npos);
    CHECK(degrade("query_error") == 1.0);
    CHECK(degrade("pool_acquire_timeout") == 0.0);

    // require_permission: a failed ceiling read does NOT become a 503. The service-scope
    // allow-list is empty, so the request is answered by the same default-deny 403 as a
    // healthy read, counted under the default-deny metric, and the degrade counter does not
    // move. The failed read still feeds the breaker (this is the second failure after the
    // gate call above, so the breaker opens here).
    {
        auto req2 = bearer_request(svc);
        httplib::Response res2;
        CHECK_FALSE(r.ar->require_permission(req2, res2, "Response", "Read"));
        check_default_deny_403(res2);
    }
    CHECK(degrade("query_error") == 1.0);
    CHECK(degrade("pool_acquire_timeout") == 0.0);
    CHECK(metrics
              .counter("yuzu_auth_service_scope_default_denied_total",
                       {{"permission", "Response:Read"}, {"path_class", "default"}})
              .value() == 1.0);
    // Parity pin: require_scoped_permission answers the failed read with the same 503 + retry
    // hint and the same counter as the fleet-read gate. It runs AFTER the calls above, so the
    // breaker is open and the label is pool_acquire_timeout; the gate's own query_error label
    // is only reachable while the breaker is closed.
    {
        auto req2 = bearer_request(svc);
        httplib::Response res2;
        // The typed call (the Boolean gate is its `== Admitted` wrapper): the gate's own 503 is
        // the class Unavailable, not a plain denial and not a degraded authorization read.
        CHECK(r.ar->require_scoped_permission_outcome(req2, res2, "Response", "Read", "a_p") ==
              ScopedGateOutcome::Unavailable);
        check_ceiling_degraded_503(res2);
    }
    CHECK(degrade("query_error") == 1.0);
    CHECK(degrade("pool_acquire_timeout") == 1.0);
    // The failed ceiling reads of the other gates feed the same breaker: it is open now.
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 1.0);

    // The fleet-read and scoped-permission rows say the read degraded, never that the role
    // lacks the permission; the require_permission row is the default-deny row.
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    const auto find_row = [&](const std::string& action) -> const AuditEvent* {
        const AuditEvent* found = nullptr;
        for (const auto& row : *rows) {
            if (row.action != action)
                continue;
            CHECK(found == nullptr); // exactly one row per gate call
            found = &row;
        }
        return found;
    };
    const auto* fleet_row = find_row("auth.fleet_read_required");
    REQUIRE(fleet_row != nullptr);
    CHECK(fleet_row->result == "denied");
    CHECK(fleet_row->detail == "fleet read blocked: RBAC read degraded resolving the "
                               "ITServiceOwner ceiling for Response:Read");
    CHECK(fleet_row->detail.find("lacks ITServiceOwner") == std::string::npos);
    const auto* perm_row = find_row("auth.permission_required");
    REQUIRE(perm_row != nullptr);
    CHECK(perm_row->result == "denied");
    // The default-deny row of a failed ceiling read ends with a marker that a healthy
    // default-deny row lacks (pinned in the next test case); the text before it is identical.
    CHECK(perm_row->detail == "service-scoped token blocked: default-deny (Response:Read not on "
                              "the service-scope global-safe allow-list); ceiling read degraded");
    const auto* scoped_row = find_row("auth.scoped_permission_required");
    REQUIRE(scoped_row != nullptr);
    CHECK(scoped_row->result == "denied");
    CHECK(scoped_row->detail == "service-scoped token blocked: RBAC read degraded resolving the "
                                "ITServiceOwner ceiling");
}

// The healthy counterpart of the degraded default-deny audit row above: a ceiling read that
// succeeds (ITServiceOwner holds the pair) and is then refused by the allow-list records the
// default-deny detail WITHOUT the degraded marker, so the marker discriminates an outage.
TEST_CASE("require_permission: a healthy default-deny audit row carries no degraded marker",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");

    auto req = bearer_request(svc);
    httplib::Response res;
    CHECK_FALSE(r.ar->require_permission(req, res, "Response", "Read"));
    check_default_deny_403(res);
    CHECK(metrics
              .counter("yuzu_auth_service_scope_default_denied_total",
                       {{"permission", "Response:Read"}, {"path_class", "default"}})
              .value() == 1.0);
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}})
              .value() == 0.0);
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].action == "auth.permission_required");
    CHECK((*rows)[0].result == "denied");
    CHECK((*rows)[0].detail == "service-scoped token blocked: default-deny (Response:Read not on "
                               "the service-scope global-safe allow-list)");
}

// require_permission falls through a Degraded ceiling read to its service-scope allow-list,
// which is empty in production, so no production input reaches the guard where the allow-list
// would admit. The allow-list's existing test override (set_service_scope_global_safe_override_
// for_test, the same seam test_auth_routes.cpp uses for the admit path) lets this pin the guard:
// a populated allow-list must never admit on a failed ceiling read.
TEST_CASE("require_permission: a degraded ceiling read is never admitted even when the "
          "allow-list would admit the pair (503 with retry_after_ms and the degrade metric)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(d.ok());
    }
    r.ar->set_service_scope_global_safe_override_for_test(
        std::vector<authz::PermPair>{{"Response", "Read"}});

    auto req = bearer_request(svc);
    httplib::Response res;
    CHECK_FALSE(r.ar->require_permission(req, res, "Response", "Read"));
    check_ceiling_degraded_503(res);
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}})
              .value() == 1.0);
    // The allow-list admitted the pair, so the default-deny counter did not move.
    CHECK(metrics
              .counter("yuzu_auth_service_scope_default_denied_total",
                       {{"permission", "Response:Read"}, {"path_class", "default"}})
              .value() == 0.0);
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].action == "auth.permission_required");
    CHECK((*rows)[0].result == "denied");
    CHECK((*rows)[0].detail == "service-scoped token blocked: RBAC read degraded resolving the "
                               "ITServiceOwner ceiling");
}

TEST_CASE("require_fleet_read: explicit DENY row for ITServiceOwner on the pair => 403 - not an "
          "admit and not a degrade",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "deny"}).has_value());

    auto req = bearer_request(svc);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("service-scoped token does not grant Response:Read") !=
          std::string::npos);
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}})
              .value() == 0.0);

    // The audit row: exact verb, result and detail (and NOT the degrade wording).
    {
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        const auto& row = (*rows)[0];
        CHECK(row.action == "auth.fleet_read_required");
        CHECK(row.result == "denied");
        CHECK(row.detail == "fleet read blocked: service-scoped token lacks ITServiceOwner "
                            "permission Response:Read");
        CHECK(row.detail.find("degraded") == std::string::npos);
    }

    // Same verdict through both sibling gates (one helper, one answer): a definitive deny
    // stays a 403 with the "does not grant" text and the "lacks ITServiceOwner" audit detail,
    // with no retry hint, and it is never counted as a degraded read.
    {
        auto req2 = bearer_request(svc);
        httplib::Response res2;
        CHECK_FALSE(r.ar->require_permission(req2, res2, "Response", "Read"));
        CHECK(res2.status == 403);
        CHECK(res2.body.find("service-scoped token does not grant Response:Read (requires "
                             "ITServiceOwner AND an explicit service-scope allow-list entry)") !=
              std::string::npos);
        CHECK(nlohmann::json::parse(res2.body)["error"]["retry_after_ms"].is_null());
        CHECK(res2.body.find("\"permission\"") == std::string::npos);
    }
    {
        auto req2 = bearer_request(svc);
        httplib::Response res2;
        CHECK_FALSE(r.ar->require_scoped_permission(req2, res2, "Response", "Read", "a_p"));
        CHECK(res2.status == 403);
        CHECK(res2.body.find("service-scoped token does not grant Response:Read (requires "
                             "ITServiceOwner AND the target agent's service tag to match the "
                             "token's scope)") != std::string::npos);
        CHECK(nlohmann::json::parse(res2.body)["error"]["retry_after_ms"].is_null());
        CHECK(res2.body.find("\"permission\"") == std::string::npos);
    }
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}})
              .value() == 0.0);
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total",
                          {{"reason", "pool_acquire_timeout"}})
              .value() == 0.0);
    {
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        int perm_rows = 0;
        int scoped_rows = 0;
        for (const auto& row : *rows) {
            if (row.action == "auth.permission_required") {
                ++perm_rows;
                CHECK(row.detail == "service-scoped token blocked: lacks ITServiceOwner "
                                    "permission");
            } else if (row.action == "auth.scoped_permission_required") {
                ++scoped_rows;
                CHECK(row.detail == "service-scoped token blocked: lacks ITServiceOwner "
                                    "permission");
            }
        }
        CHECK(perm_rows == 1);
        CHECK(scoped_rows == 1);
    }
}

TEST_CASE("require_fleet_read: service token through an MCP tier is not admitted by the "
          "ceiling path on its own (branch order: the tier falls through and the ceiling "
          "still decides)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    auto raw = r.api_tokens->create_token("gates-test-svc-tier", "minter", now_epoch() + 3600,
                                          /*scope_service=*/"printers", /*mcp_tier=*/"readonly");
    REQUIRE(raw.has_value());

    // Ceiling present: the tier allows Read, so the request falls through and is NARROWED to
    // the service set (it is never promoted to unfiltered by the tier).
    {
        auto req = bearer_request(*raw);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE(result.has_value());
        CHECK_FALSE(result->unfiltered());
        CHECK(result->in_scope("a_p"));
        CHECK_FALSE(result->in_scope("a_c2"));
    }
    // Ceiling revoked: the allowed tier admits nothing by itself.
    REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Response", "Read").has_value());
    {
        auto req = bearer_request(*raw);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == authz::GateFailure::Forbidden);
        CHECK(res.status == 403);
        CHECK(res.body.find("service-scoped token does not grant Response:Read") !=
              std::string::npos);
    }
}

// Pins the documented Breaking change: ITServiceOwner is not seeded Enrollment:Read, so a
// service-scoped token is refused on GET /api/v1/enrollment/pending-agents (the gate's pair)
// even when its minter is an Administrator. A non-service Administrator is unaffected.
TEST_CASE("require_fleet_read: Enrollment:Read under seeded defaults => 403 for a service "
          "token with the ceiling body - an Administrator non-service token is unaffected",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "Administrator"}).has_value());
    const auto svc = r.mint("printers");
    const auto plain = r.mint();
    {
        auto req = bearer_request(svc);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Enrollment", "Read");
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == authz::GateFailure::Forbidden);
        CHECK(res.status == 403);
        CHECK(res.body.find("service-scoped token does not grant Enrollment:Read") !=
              std::string::npos);
        CHECK(res.body.find("\"permission\"") == std::string::npos);
    }
    {
        auto req = bearer_request(plain);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Enrollment", "Read");
        REQUIRE(result.has_value());
        CHECK(result->unfiltered());
    }
}

// Nine of the literal securables fleet-read callers use (all Read; Tag joined with the tag query
// routes). Seeded ITServiceOwner holds eight; Enrollment is the documented exception. Revoking one
// pair refuses only that pair. For Tag the gate itself would admit a service-scoped token narrowed
// to its ceiling: it is the routes' own deny-first step that keeps such a token out (see the tag
// query real-gate case below), so this pin is what makes that deny load-bearing.
TEST_CASE("require_fleet_read: ceiling over the nine fleet-read securables - seeded and after "
          "a single-pair revoke",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.assign_role({"user", "minter", "Administrator"}).has_value());
    const auto svc = r.mint("printers");
    const std::vector<std::string> securables = {"Execution", "Infrastructure", "Response",
                                                 "Inventory", "Policy",         "GuaranteedState",
                                                 "Workflow",  "Enrollment",     "Tag"};
    const auto admitted = [&](const std::string& securable) {
        auto req = bearer_request(svc);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, securable, "Read");
        if (result.has_value())
            return true;
        CHECK(result.error() == authz::GateFailure::Forbidden);
        CHECK(res.status == 403);
        return false;
    };

    int admits = 0;
    for (const auto& s : securables) {
        INFO("seeded: " << s);
        if (s == "Enrollment") {
            CHECK_FALSE(admitted(s));
        } else {
            CHECK(admitted(s));
            ++admits;
        }
    }
    CHECK(admits == 8);

    REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Policy", "Read").has_value());
    for (const auto& s : securables) {
        INFO("after revoking Policy:Read: " << s);
        if (s == "Policy" || s == "Enrollment")
            CHECK_FALSE(admitted(s));
        else
            CHECK(admitted(s));
    }
}

// POST /api/tags/query over the REAL gate (the legacy route, registered the way server.cpp wires
// it: the service-scoped deny closure then `require_fleet_read` as the sole gate). Tags in the rig:
// service=printers on a_p, a_c1 and a_s. P's subtree is {a_p, a_c1, a_c2}; S is {a_s}.
TEST_CASE("POST /api/tags/query over the real gate: a group-scoped operator sees exactly its "
          "subtree, a global holder and RBAC-off see all, a service-scoped token is refused",
          "[pg][auth_routes][authz_gates][tag]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.create_role({"TagReader", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"TagReader", "Tag", "Read", "allow"}).has_value());

    yuzu::server::test::TestRouteSink sink;
    tag::Deps deps;
    deps.store = &r.tags;
    deps.fleet_read_fn = [&r](const httplib::Request& req, httplib::Response& res,
                              const std::string& type,
                              const std::string& op) -> authz::FleetReadGate {
        auto result = r.ar->require_fleet_read(req, res, type, op);
        if (!result)
            return {};
        return {true, result->visible_for_query()};
    };
    deps.deny_service_scoped_fn = [&r](const httplib::Request& req, httplib::Response& res,
                                       const std::string& action, const std::string& message,
                                       const std::string& target_type,
                                       const std::string& target_id) -> bool {
        return r.ar->deny_service_scoped_session(req, res, action, message, target_type,
                                                 target_id);
    };
    // The legacy route's other gates are not under test here; a permissive perm_fn would mask a
    // stacked global gate only if it were consulted, so make any consultation a hard failure.
    deps.perm_fn = [](const httplib::Request&, httplib::Response& res, const std::string&,
                      const std::string&) {
        res.status = 500;
        return false;
    };
    tag::register_tag_routes(sink, deps);

    const auto ids_for = [&](const std::string& token, int expect_status) {
        auto res = sink.dispatch("POST", "/api/tags/query", R"({"key":"service"})",
                                 "application/json", {{"Authorization", "Bearer " + token}});
        REQUIRE(res);
        CHECK(res->status == expect_status);
        std::set<std::string> ids;
        if (res->status == 200) {
            for (const auto& a : nlohmann::json::parse(res->body)["agents"])
                ids.insert(a.get<std::string>());
        } else {
            CHECK(res->body.find("a_") == std::string::npos); // no id in any refusal body
        }
        return ids;
    };

    SECTION("a group-scoped holder is admitted and filtered to the group's subtree") {
        r.group_assign(r.gP, "minter", "TagReader");
        CHECK(ids_for(r.mint(), 200) == std::set<std::string>{"a_p", "a_c1"});
    }
    SECTION("a global holder sees every tagged agent") {
        REQUIRE(r.rbac.assign_role({"user", "minter", "TagReader"}).has_value());
        CHECK(ids_for(r.mint(), 200) == std::set<std::string>{"a_p", "a_c1", "a_s"});
    }
    SECTION("a caller with no Tag:Read grant is refused") {
        CHECK(ids_for(r.mint(), 403).empty());
    }
    SECTION("a service-scoped token is refused even with a global Tag:Read grant") {
        REQUIRE(r.rbac.assign_role({"user", "minter", "TagReader"}).has_value());
        CHECK(ids_for(r.mint("printers"), 403).empty());
    }
    SECTION("with RBAC enforcement off the route still answers for an admin session") {
        REQUIRE(r.rbac.set_rbac_enabled(false).has_value());
        CHECK(ids_for(r.mint(), 200) == std::set<std::string>{"a_p", "a_c1", "a_s"});
    }
}

TEST_CASE("require_fleet_read: null rbac store ⇒ Degraded (not a crash)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens; // hard PG dependency even though rbac_store is null
    REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    AuthRoutes ar(cfg, auth_mgr, /*rbac_store=*/nullptr, api_tokens.get(),
                  /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

    auto raw = api_tokens->create_token("gates-test", "minter");
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    auto result = ar.require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
    // Pins the sibling-convention claim (the three "authorization store
    // unavailable" sites in auth_routes.cpp): same text, same status, plus
    // the retry_after_ms this specific branch adds.
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["message"].get<std::string>() == "authorization store unavailable");
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == 5000);
}

TEST_CASE("require_fleet_read: service-scoped token, RBAC genuinely disabled "
          "⇒ Forbidden (#2298 PR 3 decision 1 — preserve require_permission's "
          "hard-403, do not let the tag axis alone admit a narrowed result)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false); // genuinely, freshly disabled — denied before the mgmt
                                    // axis is even consulted, so no grant is needed here.
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("require RBAC to be enabled") != std::string::npos);
}

TEST_CASE("require_fleet_read: service token - RBAC disabled AND the pair revoked from "
          "ITServiceOwner => the RBAC-must-be-enabled text - not the ceiling text (branch order)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Response", "Read").has_value());
    r.rbac.set_rbac_enabled(false);
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("require RBAC to be enabled") != std::string::npos);
    CHECK(res.body.find("ITServiceOwner") == std::string::npos);
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].detail.find("requires RBAC to be enabled") != std::string::npos);
}

TEST_CASE("require_fleet_read: non-service token, RBAC genuinely disabled ⇒ "
          "unfiltered (regression — the new RBAC-off check is service-scoped "
          "only, legacy-open AdmitAll is untouched for an ordinary caller)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false);
    auto token = r.mint(); // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE(result.has_value());
    CHECK(result->unfiltered());
}

TEST_CASE("require_fleet_read: RBAC genuinely disabled, floored securable (Enrollment:Read), "
          "non-admin session ⇒ Forbidden (#4031 topology-floor fix — closes the gap "
          "require_list_read's own doc comment warns a future floored-securable caller must "
          "close itself; GET /api/v1/enrollment/pending-agents is the first floored securable "
          "ever routed through this gate)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false);
    auto cookie_token =
        r.auth_mgr.create_local_session_for_test("minter", auth::Role::user, /*mfa_verified=*/true);
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + cookie_token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Enrollment", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("admin role required") != std::string::npos);
}

TEST_CASE("require_fleet_read: RBAC genuinely disabled, floored securable (Enrollment:Read), "
          "admin session ⇒ unfiltered (the floor never blocks admin — parity with "
          "require_permission on the same pair)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false);
    auto cookie_token =
        r.auth_mgr.create_local_session_for_test("minter", auth::Role::admin, /*mfa_verified=*/true);
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + cookie_token);
    httplib::Response res;

    auto result = r.ar->require_fleet_read(req, res, "Enrollment", "Read");
    REQUIRE(result.has_value());
    CHECK(result->unfiltered());
}

TEST_CASE("require_fleet_read: no bearer token ⇒ Unauthenticated",
          "[pg][auth_routes][authz_gates][service_scope]") {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    AuthRoutes ar(cfg, auth_mgr, /*rbac_store=*/nullptr, api_tokens.get(),
                  /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

    httplib::Request req; // no Authorization header at all
    httplib::Response res;

    auto result = ar.require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Unauthenticated);
    CHECK(res.status == 401);
}

// ═══════════════════════════════════════════════════════════════════════════
// confine_agent_target — confinement-axis-only gate (see the declaration's
// doc comment in auth_routes.hpp: it does not redo the ITServiceOwner check).
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("confine_agent_target: empty agent_id ⇒ 400, never an admit",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    bool ok = r.ar->confine_agent_target(req, res, "Response", "Read", "");
    CHECK_FALSE(ok);
    CHECK(res.status == 400);
}

TEST_CASE("confine_agent_target: non-service session ⇒ true (axis is TOP)",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint(); // non-service
    auto req = bearer_request(token);
    httplib::Response res;

    // Even an agent with NO service tag at all is admitted — this gate does
    // not decide RBAC authority, only service-scope confinement, and a
    // non-service session has no such axis to confine on.
    CHECK(r.ar->confine_agent_target(req, res, "Response", "Read", "a_unknown"));
}

TEST_CASE("confine_agent_target: matching service tag ⇒ true", "[pg][auth_routes][authz_gates]"
                                                                 "[service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    CHECK(r.ar->confine_agent_target(req, res, "Response", "Read", "a_p"));
}

TEST_CASE("confine_agent_target: non-matching service tag ⇒ 403",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    // a_c2 is untagged — not in the "printers" service.
    bool ok = r.ar->confine_agent_target(req, res, "Response", "Read", "a_c2");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
}

TEST_CASE("confine_agent_target: denial audit row carries agent_id in target_id and the "
          "reason in detail, not swapped",
          "[pg][auth_routes][authz_gates][service_scope]") {
    // Regression test for cc93f499c: the three denial-path audit_log calls in
    // confine_agent_target originally omitted target_type, so agent_id
    // landed in that slot and the message landed in target_id, leaving
    // detail empty. GatesRig now wires a real AuditStore (previously
    // nullptr, so this was unverifiable — quality-engineer, governance
    // Gate 8 re-review 2026-08-17) to pin the correct field placement.
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    bool ok = r.ar->confine_agent_target(req, res, "Response", "Read", "a_c2");
    CHECK_FALSE(ok);

    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    const auto& row = (*rows)[0];
    CHECK(row.action == "auth.agent_target_required");
    CHECK(row.result == "denied");
    CHECK(row.target_type == "Agent");
    CHECK(row.target_id == "a_c2"); // was landing in target_type pre-cc93f499c
    CHECK(row.detail.find("not in service") != std::string::npos); // was empty pre-cc93f499c
}

TEST_CASE("confine_agent_target: null tag store on a service token ⇒ 503",
          "[pg][auth_routes][authz_gates][service_scope]") {
    Config cfg{};
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens;
    REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    AuthRoutes ar(cfg, auth_mgr, /*rbac_store=*/nullptr, api_tokens.get(),
                  /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  /*analytics_store=*/nullptr, oidc_mu, oidc_provider);

    auto raw = api_tokens->create_token("gates-test", "minter", now_epoch() + 3600, "printers");
    REQUIRE(raw.has_value());
    auto req = bearer_request(*raw);
    httplib::Response res;

    bool ok = ar.confine_agent_target(req, res, "Response", "Read", "a_p");
    CHECK_FALSE(ok);
    CHECK(res.status == 503);
}

TEST_CASE("confine_agent_target: degraded tag-store read on a service token ⇒ 503",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = bearer_request(token);
    httplib::Response res;

    drop_tags_table(rbac_db_.dsn());

    bool ok = r.ar->confine_agent_target(req, res, "Response", "Read", "a_p");
    CHECK_FALSE(ok);
    CHECK(res.status == 503);
}

// ── service_scope_policy.hpp — compile coverage ─────────────────────────────
//
// No TU in this PR includes this header otherwise (it isn't wired to
// anything yet), so without this it has zero compile-time or runtime
// verification this round (architect, governance run 2026-08-17). A
// static_assert plus a runtime lookup tripwire the moment the first entry
// lands without a matching test update.

static_assert(yuzu::server::authz::kServiceScopeGlobalSafe.empty(),
              "kServiceScopeGlobalSafe must stay seeded empty until an entry clears the bar "
              "documented in service_scope_policy.hpp — if this fires, add a case here.");

TEST_CASE("service_scope_policy: service_scope_global_safe denies everything while the "
          "allow-list is empty",
          "[authz_gates][service_scope]") {
    using yuzu::server::authz::service_scope_global_safe;
    CHECK_FALSE(service_scope_global_safe("Response", "Read"));
    CHECK_FALSE(service_scope_global_safe("Execution", "Execute"));
    CHECK_FALSE(service_scope_global_safe("", ""));
}

// The closed reason-label mapping for yuzu_server_rbac_read_degrade_total on a failed
// ITServiceOwner ceiling read. A pool-acquire timeout cannot be provoked on demand, so the
// pure mapping function is pinned directly (the Degraded => 503 path itself is covered by
// the degraded-read test above).
TEST_CASE("authz::ceiling_degrade_reason: pool acquire timeout prefix maps to "
          "pool_acquire_timeout - anything else to query_error",
          "[authz_gates][authz]") {
    using yuzu::server::authz::ceiling_degrade_reason;
    CHECK(std::string_view{ceiling_degrade_reason("pool acquire timeout")} ==
          "pool_acquire_timeout");
    CHECK(std::string_view{ceiling_degrade_reason("pool acquire timeout after 5000ms")} ==
          "pool_acquire_timeout");
    CHECK(std::string_view{ceiling_degrade_reason("ERROR: relation does not exist")} ==
          "query_error");
    CHECK(std::string_view{ceiling_degrade_reason("")} == "query_error");
    // The breaker-gated read reports an open breaker under the pool label, matching the
    // label the hot authz path uses for the same condition.
    CHECK(std::string_view{ceiling_degrade_reason("circuit breaker open")} ==
          "pool_acquire_timeout");
    CHECK(std::string_view{ceiling_degrade_reason("rbac store not open")} == "query_error");
    // The prefix is anchored: the phrase later in the message is not a pool timeout.
    CHECK(std::string_view{ceiling_degrade_reason("query failed: pool acquire timeout")} ==
          "query_error");
    // Case-sensitive on purpose: the producer's message is a fixed string.
    CHECK(std::string_view{ceiling_degrade_reason("Pool acquire timeout")} == "query_error");
}

// The ceiling read has the same availability contract as the hot authz reads: a short acquire
// budget plus the fail-fast breaker, so a degraded store cannot pin request workers. The pool
// is starved by holding every lease. PgPool then waits out the caller's budget, clamped to
// its 500 ms saturated-pool limit (the ceiling read's 250 ms budget is the smaller of the two),
// and gives up, so every acquire fails. This test therefore does not distinguish the 250 ms
// authz budget from the 2 s admin budget; the budget test further down does.
// Evidence is the breaker gauge and the error strings; only the third call is expected to be
// answered by an open breaker (it follows the second within the 1 s probe cooldown).
TEST_CASE("ceiling read: a starved pool trips the authz breaker and every degraded answer "
          "is 503 with the pool_acquire_timeout label through the real gate",
          "[pg][auth_routes][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics;
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    r.rbac.set_metrics(&metrics);
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");
    const auto degrade = [&](const char* reason) {
        return metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", reason}})
            .value();
    };

    // Healthy first: the ceiling admits through the same accessor (a real allow).
    {
        auto ok = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
        REQUIRE(ok.has_value());
        CHECK(*ok);
        // A non-Degraded verdict carries no reason label.
        const auto admit = authz::service_ceiling_check(r.rbac, "Response", "Read");
        CHECK(admit.verdict == authz::CeilingVerdict::Admit);
        CHECK(admit.degrade_reason == nullptr);
        const auto deny = authz::service_ceiling_check(r.rbac, "NoSuchSecurable", "Read");
        CHECK(deny.verdict == authz::CeilingVerdict::Deny);
        CHECK(deny.degrade_reason == nullptr);
    }

    // Starve the 4-connection pool.
    std::vector<decltype(r.pool.acquire())> held;
    for (int i = 0; i < 4; ++i) {
        held.push_back(r.pool.acquire());
        REQUIRE(held.back());
    }

    // Two failed acquires (streak 1 then 2) trip the breaker.
    auto e1 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e1.has_value());
    CHECK(e1.error() == "pool acquire timeout");
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 0.0);
    auto e2 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e2.has_value());
    CHECK(e2.error() == "pool acquire timeout");
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 1.0);

    // Open: answered without a pool touch. This string check assumes the read runs within the
    // 1 s probe cooldown of the second failing read's admit (about 750 ms of margin after that
    // read's 250 ms acquire wait); a read delayed past it would be the half-open probe and fail
    // with "pool acquire timeout" instead. The gauge assertions above do not depend on it.
    auto e3 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e3.has_value());
    CHECK(e3.error() == "circuit breaker open");

    // The helper returns the reason together with the verdict (a helper that dropped it, or
    // hard-coded "query_error", would fail here).
    {
        const auto ceiling = authz::service_ceiling_check(r.rbac, "Response", "Read");
        CHECK(ceiling.verdict == authz::CeilingVerdict::Degraded);
        REQUIRE(ceiling.degrade_reason != nullptr);
        CHECK(std::string_view{ceiling.degrade_reason} == "pool_acquire_timeout");
    }

    // The real gate: 503 retryable, no `.permission`, counted under the pool label only.
    auto req = bearer_request(svc);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["retry_after_ms"].get<std::int64_t>() == 5000);
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(degrade("pool_acquire_timeout") == 1.0);
    CHECK(degrade("query_error") == 0.0);

    // require_scoped_permission answers the same failed read with the same 503 + retry hint and
    // counts it under the same label (the breaker is open, so the label is
    // pool_acquire_timeout).
    {
        auto req2 = bearer_request(svc);
        httplib::Response res2;
        CHECK_FALSE(r.ar->require_scoped_permission(req2, res2, "Response", "Read", "a_p"));
        check_ceiling_degraded_503(res2);
    }
    CHECK(degrade("pool_acquire_timeout") == 2.0);
    CHECK(degrade("query_error") == 0.0);
    // require_permission does not: the same failed read is the definitive default-deny 403
    // and moves neither degrade label.
    {
        auto req3 = bearer_request(svc);
        httplib::Response res3;
        CHECK_FALSE(r.ar->require_permission(req3, res3, "Response", "Read"));
        check_default_deny_403(res3);
    }
    CHECK(degrade("pool_acquire_timeout") == 2.0);
    CHECK(degrade("query_error") == 0.0);
}

// The streak is reset by a successful ceiling read: one failed acquire, then a read that gets
// through, then another failed acquire leaves the breaker closed (streak 1, not 2). Without
// the success note after the SELECT the first failure would still be counted and the second
// would open the breaker.
TEST_CASE("ceiling read: a successful read resets the failure streak so a later single "
          "failure leaves the breaker closed",
          "[pg][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics;
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_metrics(&metrics);
    const auto breaker_open = [&] {
        return metrics.gauge("yuzu_server_rbac_breaker_open").value();
    };

    std::vector<decltype(r.pool.acquire())> held;
    const auto starve = [&] {
        for (int i = 0; i < 4; ++i) {
            held.push_back(r.pool.acquire());
            REQUIRE(held.back());
        }
    };

    starve();
    auto e1 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e1.has_value());
    CHECK(e1.error() == "pool acquire timeout");
    CHECK(breaker_open() == 0.0);

    held.clear(); // return every lease
    auto ok = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE(ok.has_value());
    CHECK(*ok);

    starve();
    auto e2 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e2.has_value());
    CHECK(e2.error() == "pool acquire timeout");
    CHECK(breaker_open() == 0.0);
}

// A failed SELECT on an acquired lease counts toward the breaker exactly like a failed acquire:
// two consecutive query failures open it. Without the failure note after the SELECT the
// gauge would stay 0 however many reads fail.
TEST_CASE("ceiling read: two consecutive query failures open the authz breaker",
          "[pg][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics;
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_metrics(&metrics);
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(d.ok());
    }

    auto e1 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e1.has_value());
    CHECK(e1.error().rfind("query failed:", 0) == 0);
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 0.0);
    auto e2 = r.rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    REQUIRE_FALSE(e2.has_value());
    CHECK(e2.error().rfind("query failed:", 0) == 0);
    CHECK(metrics.gauge("yuzu_server_rbac_breaker_open").value() == 1.0);
}

namespace {
// Lets a helper thread learn that the reader has finished, on every path out of a test
// (including a failed REQUIRE): the guard's destructor fires it.
struct ReaderDone {
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> flag{false};
    void fire() {
        {
            std::lock_guard lk(mu);
            flag.store(true);
        }
        cv.notify_all();
    }
};
struct FireOnExit {
    ReaderDone& d;
    ~FireOnExit() { d.fire(); }
};
} // namespace

// The ceiling read waits for a free connection for the 250 ms authz budget, not the 2 s admin
// budget. Both leases of a 2-connection pool are held, so the reader blocks inside the pool. A
// helper thread frees one lease once the reader has finished, or after 750 ms if it has not.
// What this pins is that the reader gives up well before the helper's 750 ms timer releases a
// lease: a read that used the 2 s budget would still be waiting at 750 ms, get the released
// connection and succeed. It does not pin the budget at exactly 250 ms; any budget comfortably
// below 750 ms passes. The pool's own saturated-pool clamp is raised to 5 s so that only the
// caller's budget bounds the wait. The passing path takes about 250 ms and the helper's timer
// is only reached on a regression.
//
// A plain std::thread with an explicit join guard, not std::jthread: Apple Clang's libc++ has
// no std::jthread, and a bare std::thread left joinable by a failed REQUIRE would call
// std::terminate. The guards are declared after the thread so that on any unwind the reader-done
// flag is set first and the join follows, before the lease objects, the pool and `done` die.
TEST_CASE("ceiling read: the acquire budget is the 250 ms authz budget and not the 2 s admin "
          "budget",
          "[pg][authz_gates][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    PgPool pool{{.conninfo = rbac_db_.dsn(),
                 .size = 2,
                 .saturated_fast_fail = std::chrono::milliseconds{5000}}};
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());

    auto lease_a = pool.acquire();
    auto lease_b = pool.acquire();
    REQUIRE(lease_a);
    REQUIRE(lease_b);

    ReaderDone done;
    std::thread releaser{[&pool, &done, lease = std::move(lease_b)]() mutable {
        // Wait until the reader is parked inside the pool's bounded acquire.
        while (pool.waiters() == 0 && !done.flag.load())
            std::this_thread::yield();
        {
            std::unique_lock lk(done.mu);
            done.cv.wait_for(lk, std::chrono::milliseconds{750},
                             [&done] { return done.flag.load(); });
        }
        lease.reset();
    }};
    // Destroyed in reverse order: FireOnExit sets the flag (waking the helper), then JoinGuard
    // joins the helper.
    struct JoinGuard {
        std::thread& t;
        ~JoinGuard() {
            if (t.joinable())
                t.join();
        }
    } join_guard{releaser};
    FireOnExit guard{done};

    auto result = rbac.role_permission_allowed_checked("ITServiceOwner", "Response", "Read");
    done.fire();
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == "pool acquire timeout");
}

// ═══════════════════════════════════════════════════════════════════════════
// authz::service_scope_authority_ok: the ONE predicate behind the unrestricted-authority
// refusal shared by require_fleet_read and require_list_read (#5557). Pure: no store.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("service_scope_authority_ok: a service-scoped session may never hold unrestricted "
          "authority; an engaged scope (including an empty one) always passes",
          "[authz_gates][service_scope]") {
    auth::Session service_scoped;
    service_scoped.token_scope_service = "A";
    auth::Session plain; // token_scope_service empty

    const authz::VisibleSet unrestricted = std::nullopt;
    const authz::VisibleSet engaged = std::unordered_set<std::string>{"a1"};
    const authz::VisibleSet engaged_empty = std::unordered_set<std::string>{};

    CHECK_FALSE(authz::service_scope_authority_ok(service_scoped, unrestricted));
    CHECK(authz::service_scope_authority_ok(service_scoped, engaged));
    CHECK(authz::service_scope_authority_ok(service_scoped, engaged_empty)); // deny-all is engaged
    CHECK(authz::service_scope_authority_ok(plain, unrestricted));
    CHECK(authz::service_scope_authority_ok(plain, engaged));

    // The same predicate over ListReadGate's scope type (std::optional<std::vector<...>>).
    const std::optional<std::vector<std::string>> list_unrestricted;
    const std::optional<std::vector<std::string>> list_engaged{std::vector<std::string>{}};
    CHECK_FALSE(authz::service_scope_authority_ok(service_scoped, list_unrestricted));
    CHECK(authz::service_scope_authority_ok(service_scoped, list_engaged));
    CHECK(authz::service_scope_authority_ok(plain, list_unrestricted));
}

// ── AuthRoutes::service_ceiling_pair: the ITServiceOwner ceiling over ONE pair a route dispatches ──
//
// The per-device live read dispatches the kind's own pair as the MINTER, and the dispatch chokepoint
// never sees the token's scope, so the route asks this reader (live_service_ceiling.hpp). It reads
// the same single row `require_scoped_permission`'s service branch reads, through the same
// `authz::service_ceiling_check`, and writes the same retryable 503 for a failed read.

namespace {
auth::Session service_session(const std::string& service = "printers") {
    auth::Session s;
    s.username = "minter";
    s.token_scope_service = service;
    return s;
}
std::size_t audit_rows(GatesRig& r) {
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    return rows->size();
}
} // namespace

TEST_CASE("service_ceiling_pair: a session that is not service-scoped is admitted, nothing written",
          "[pg][auth_routes][authz_gates][service_scope][live]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    auth::Session plain;
    plain.username = "minter"; // token_scope_service empty
    httplib::Request req;
    httplib::Response res;
    CHECK(r.ar->service_ceiling_pair(req, res, plain, "UserManagement", "Read", true) ==
          ScopedGateOutcome::Admitted);
    CHECK(res.status < 400); // untouched (a response nobody wrote has no status yet)
    CHECK(res.body.empty());
    CHECK(audit_rows(r) == 0);
}

TEST_CASE("service_ceiling_pair: Admit, then Deny (403, no .permission, reason dispatch_denied, one audit row), "
          "and a verdict-only Deny writes nothing",
          "[pg][auth_routes][authz_gates][service_scope][live]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    const auto session = service_session();
    httplib::Request req = bearer_request("unused");

    SECTION("a pair ITServiceOwner holds is admitted") {
        httplib::Response res;
        CHECK(r.ar->service_ceiling_pair(req, res, session, "Inventory", "Read", true) ==
              ScopedGateOutcome::Admitted);
        CHECK(res.status < 400);
        CHECK(res.body.empty());
        CHECK(audit_rows(r) == 0);
    }
    SECTION("UserManagement:Read is outside the seeded ITServiceOwner role: refused whatever the minter holds") {
        // The minter holds the pair GLOBALLY (a role with UserManagement:Read): the ceiling is the
        // role's, never the minter's.
        REQUIRE(r.rbac.create_role({"UserReader", "", false, 0}).has_value());
        REQUIRE(r.rbac.set_permission({"UserReader", "UserManagement", "Read", "allow"}).has_value());
        REQUIRE(r.rbac.assign_role({"user", "minter", "UserReader"}).has_value());
        httplib::Response res;
        CHECK(r.ar->service_ceiling_pair(req, res, session, "UserManagement", "Read", true) ==
              ScopedGateOutcome::Denied);
        CHECK(res.status == 403);
        const auto j = nlohmann::json::parse(res.body);
        CHECK(j["error"]["reason"].get<std::string>() == "dispatch_denied");
        CHECK(j["error"]["retry_after_ms"].is_null());
        CHECK(res.body.find("\"permission\"") == std::string::npos); // routed-concern clause 5
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().action == "auth.scoped_permission_required");
        CHECK(rows->front().result == "denied");
        CHECK(rows->front().detail.find("UserManagement:Read") != std::string::npos);
    }
    SECTION("verdict-only: the same refusal writes no response and no audit row") {
        httplib::Response res;
        CHECK(r.ar->service_ceiling_pair(req, res, session, "UserManagement", "Read", false) ==
              ScopedGateOutcome::Denied);
        CHECK(res.status < 400);
        CHECK(res.body.empty());
        CHECK(audit_rows(r) == 0);
    }
    SECTION("a pair revoked from the role is refused: remove_permission leaves it absent") {
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        httplib::Response res;
        CHECK(r.ar->service_ceiling_pair(req, res, session, "Infrastructure", "Read", true) ==
              ScopedGateOutcome::Denied);
        CHECK(res.status == 403);
        httplib::Response other;
        CHECK(r.ar->service_ceiling_pair(req, other, session, "Inventory", "Read", true) ==
              ScopedGateOutcome::Admitted); // a sibling pair is unaffected
    }
}

TEST_CASE("service_ceiling_pair: a failed ceiling read is Unavailable (503, retry_after_ms 5000, no .permission, counted), never an admit; "
          "verdict-only writes nothing",
          "[pg][auth_routes][authz_gates][service_scope][live]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    const auto session = service_session();
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(d.ok());
    }
    httplib::Request req = bearer_request("unused");
    httplib::Response quiet;
    CHECK(r.ar->service_ceiling_pair(req, quiet, session, "Inventory", "Read", false) ==
          ScopedGateOutcome::Unavailable);
    CHECK(quiet.status < 400);
    CHECK(quiet.body.empty());
    CHECK(audit_rows(r) == 0);

    httplib::Response res;
    CHECK(r.ar->service_ceiling_pair(req, res, session, "Inventory", "Read", true) ==
          ScopedGateOutcome::Unavailable);
    check_ceiling_degraded_503(res);
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}}).value() >= 1.0);
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().result == "denied");
    CHECK(rows->front().detail.find("lacks ITServiceOwner") == std::string::npos); // an outage, not a missing grant
}

TEST_CASE("service_ceiling_pair: under the seeded ITServiceOwner role every kind's pairs are admitted except the explicit refused list (users)",
          "[pg][auth_routes][authz_gates][service_scope][live]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    const auto session = service_session();
    httplib::Request req = bearer_request("unused");
    // A kind added to the table whose pair the role does not hold fails here until it is listed
    // on purpose (and the docs say so): the ceiling is part of a kind's contract.
    const std::unordered_set<std::string> kRefused{"users"};
    std::size_t checked = 0;
    for (const auto& token : yuzu::server::live::dashboard_kind_tokens()) {
        INFO(token);
        const auto pairs = yuzu::server::live::kind_grant_pairs(token);
        REQUIRE_FALSE(pairs.empty());
        for (const auto& pair : pairs) {
            httplib::Response res;
            const auto got = r.ar->service_ceiling_pair(req, res, session, std::string(pair.securable),
                                                        std::string(pair.operation), false);
            INFO(pair.securable << ":" << pair.operation);
            if (kRefused.count(token))
                CHECK(got == ScopedGateOutcome::Denied);
            else
                CHECK(got == ScopedGateOutcome::Admitted);
            ++checked;
        }
    }
    CHECK(checked == 23); // 22 kinds, process_tree with two pairs
}

// ── the dashboard "Get live info" run route holds a service-scoped session to the same ceiling ──
//
// The card dispatches as the SYSTEM, so the minter's grants never decide it; before the ceiling was
// wired in, a service-scoped token read every card through the dashboard whatever REST and MCP
// answered. The real AuthRoutes reader decides here, over a real RbacStore.

namespace {
struct DashRig {
    GatesRig& r;
    yuzu::server::test::TestRouteSink sink;
    DeviceRoutes routes;
    std::optional<auth::Session> session;
    std::vector<std::string> dispatches; // "plugin/action"
    std::vector<std::string> audited;    // "action|result|target"
    std::string last_detail;             // the detail of the last dashboard audit row
    int responses_read = 0;              // stored-response reads the result route made
    // #9219: the server's dispatch record the result poll must find bound to the kind. Absent an
    // override it is the polled kind's own pair for the command id's plugin (what the route's own
    // dispatch would have recorded), so the cases below keep their meaning.
    std::unordered_map<std::string, CommandRecord> record_override; // command id -> record
    std::string last_kind;                                          // `kind` of the last result()
    // #9163: the result poll binds a stored result to the operator who dispatched it, so every
    // record this rig serves names `plain_minter()`'s username as its owner, and the closure is the
    // one server.cpp injects (`execution_owner_key(session).owns(record)`): a plain session reads
    // its own command, a service-scoped one has an empty key and owns nothing. `admit_any_owner`
    // is a seam for the CEILING cases only: it lets a service-scoped session past the owner bind so
    // a case can still prove what the ceiling alone admits or omits. Never set for an owner case.
    bool admit_any_owner = false;
    static CommandRecord rec(std::string plugin, std::string action) {
        return CommandRecord{.plugin = std::move(plugin),
                             .action = std::move(action),
                             .owner_key = "minter"};
    }

    explicit DashRig(GatesRig& rig, bool wire_ceiling = true, bool wire_record = true) : r(rig) {
        if (wire_record)
            routes.set_command_record_fn(
                [this](const std::string& cmd, std::string*) -> std::optional<CommandRecord> {
                    if (const auto o = record_override.find(cmd); o != record_override.end())
                        return o->second;
                    const std::string prefix = cmd.substr(0, cmd.find('-'));
                    if (const auto lk = live::resolve_dashboard_kind(last_kind)) {
                        if (prefix == lk->plugin)
                            return rec(lk->plugin, lk->action);
                        if (prefix == lk->plugin2)
                            return rec(lk->plugin2, lk->action2);
                    }
                    return std::nullopt;
                });
        routes.set_record_owner_admits_fn(
            [this](const auth::Session& s, const CommandRecord& r) {
                return admit_any_owner || execution_owner_key(s).owns(r);
            });
        if (wire_ceiling)
            routes.set_service_ceiling_fn(
                [this](const httplib::Request& req, httplib::Response& res,
                       const auth::Session& s, const std::string& securable,
                       const std::string& op, live::CeilingWrite write) -> ScopedGateOutcome {
                    return r.ar->service_ceiling_pair(req, res, s, securable, op,
                                                      write == live::CeilingWrite::kWriteResponse);
                });
        routes.register_routes(
            sink,
            [this](const httplib::Request&, httplib::Response&) { return session; },
            [](const httplib::Request&, httplib::Response&, const std::string&,
               const std::string&) { return true; },
            [](const httplib::Request&, httplib::Response&, const std::string&, const std::string&,
               const std::string&) { return true; },
            nullptr, /*visible_set_fn=*/{}, /*dex_score_fn=*/{},
            [this](const auth::Session&, const std::string& plugin, const std::string& action,
                   const std::vector<std::string>&, const std::string&,
                   const std::unordered_map<std::string, std::string>&) -> ConfinedDispatchOutcome {
                dispatches.push_back(plugin + "/" + action);
                return {.sent = 1, .command_id = plugin + "-test"};
            },
            [this](const std::string&, const std::string&) {
                ++responses_read;
                return std::vector<DexAgentResponse>{};
            },
            [this](const httplib::Request&, const std::string& a, const std::string& res,
                   const std::string&, const std::string& tid, const std::string& detail) {
                audited.push_back(a + "|" + res + "|" + tid);
                last_detail = detail;
                return true;
            });
    }
    std::unique_ptr<httplib::Response> run(const std::string& kind) {
        return sink.Get("/fragments/device/live/run?id=a-1&kind=" + kind);
    }
    std::unique_ptr<httplib::Response> result(const std::string& kind, const std::string& plugin,
                                              const std::string& extra = {}) {
        last_kind = kind;
        return sink.Get("/fragments/device/live/result?command_id=" + plugin +
                        "-test&agent_id=a-1&kind=" + kind + "&n=1" + extra);
    }
};
auth::Session plain_minter() {
    auth::Session s;
    s.username = "minter"; // token_scope_service empty: not service-scoped
    return s;
}
} // namespace

TEST_CASE("dashboard live run: a service-scoped session on a kind outside the ceiling is refused with nothing dispatched",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    // The minter holds UserManagement:Read globally: the ceiling is the role's, never the minter's.
    REQUIRE(r.rbac.create_role({"UserReader", "", false, 0}).has_value());
    REQUIRE(r.rbac.set_permission({"UserReader", "UserManagement", "Read", "allow"}).has_value());
    REQUIRE(r.rbac.assign_role({"user", "minter", "UserReader"}).has_value());
    DashRig d{r};
    d.session = service_session();
    const auto res = d.run("users");
    REQUIRE(res);
    CHECK(d.dispatches.empty());
    CHECK(d.audited.empty()); // no dashboard dispatch row: nothing was dispatched
    CHECK(res->body.find("gp-note") != std::string::npos); // the card's own note, not raw JSON
    CHECK(res->body.find("ITServiceOwner") != std::string::npos);
    CHECK(res->body.find("\"error\"") == std::string::npos);
    CHECK(res->body.find("\"permission\"") == std::string::npos);
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().action == "auth.scoped_permission_required");
    CHECK(rows->front().result == "denied");
    CHECK(rows->front().detail.find("UserManagement:Read") != std::string::npos);

    SECTION("the same minter with a session that is not service-scoped reaches the dispatch, as before") {
        DashRig plain{r};
        plain.session = plain_minter();
        const auto ok = plain.run("users");
        REQUIRE(ok);
        REQUIRE(plain.dispatches.size() == 1);
        CHECK(plain.dispatches.front() == "users/logged_on");
        CHECK(plain.audited.size() == 1);
    }
}

TEST_CASE("dashboard live result: a service-scoped session is held to the ceiling before any stored row is read (#9164 review)",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r};
    SECTION("a kind outside the ceiling: the card's own note, no read, one denied audit row") {
        d.session = service_session();
        const auto res = d.result("users", "users");
        REQUIRE(res);
        CHECK(d.responses_read == 0);
        CHECK(res->body.find("gp-note") != std::string::npos);
        CHECK(res->body.find("ITServiceOwner") != std::string::npos);
        CHECK(res->body.find("\"error\"") == std::string::npos);
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().action == "auth.scoped_permission_required");
        CHECK(rows->front().result == "denied");
    }
    SECTION("a kind the ceiling holds: admitted by the ceiling, then owns nothing, so pending (#9163, #9703)") {
        // The ceiling passes, but a service-scoped session has an empty owner key and owns no
        // record, so the owner bind reads nothing and the card stays pending. The first half
        // isolates the ceiling (owner bind admitted) and proves the pair is read; the second is
        // the real closure.
        d.session = service_session();
        d.admit_any_owner = true;
        REQUIRE(d.result("uptime", "os_info"));
        CHECK(d.responses_read == 1); // the ceiling alone admits the kind
        d.admit_any_owner = false;
        d.responses_read = 0;
        const auto res = d.result("uptime", "os_info");
        REQUIRE(res);
        CHECK(d.responses_read == 0);
        CHECK(res->body.find("Waiting for the device to respond") != std::string::npos);
    }
    SECTION("a session that is not service-scoped is read as before, whatever the kind") {
        d.session = plain_minter();
        const auto res = d.result("users", "users");
        REQUIRE(res);
        CHECK(d.responses_read == 1);
    }
    SECTION("process_tree: the second pair is read only while the ceiling holds it") {
        // Owner bind isolated (#9163): the real closure would read nothing for a service-scoped
        // session, and this section is about what the ceiling alone omits.
        d.session = service_session();
        d.admit_any_owner = true;
        const std::string with2 = "&command_id2=network_diag-test";
        REQUIRE(d.result("process_tree", "processes", with2));
        CHECK(d.responses_read == 2); // the ceiling holds both pairs: tree and connections
        d.responses_read = 0;
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        REQUIRE(d.result("process_tree", "processes", with2));
        CHECK(d.responses_read == 1); // the tree alone: a supplied connections id is never read
        d.responses_read = 0;
        DashRig plain{r};
        plain.session = plain_minter();
        REQUIRE(plain.result("process_tree", "processes", with2));
        CHECK(plain.responses_read == 2); // not service-scoped: unchanged
    }
    SECTION("a command whose server record does not bind the kind is never read (#9219)") {
        d.session = service_session();
        // The ceiling holds echo/status (capture_sources). The id is another echo command's
        // (echo/sql): same plugin, other action, so the plugin prefix and the stored row's plugin
        // both pass and only the record tells them apart.
        // Owner bind isolated (#9163): this section is about the plugin/action bind, and the real
        // closure would read nothing for a service-scoped session whatever the record says.
        d.admit_any_owner = true;
        d.record_override["echo-test"] = DashRig::rec("echo", "sql");
        REQUIRE(d.result("capture_sources", "echo"));
        CHECK(d.responses_read == 0); // no stored row is read before the record check
        d.record_override["echo-test"] = DashRig::rec("echo", "");
        REQUIRE(d.result("capture_sources", "echo"));
        CHECK(d.responses_read == 0); // a record with no action binds nothing
        d.record_override.erase("echo-test");
        d.record_override["echo-test"] = DashRig::rec("echo", "status");
        REQUIRE(d.result("capture_sources", "echo"));
        CHECK(d.responses_read == 1); // control: the bound record is read
        DashRig plain{r};
        plain.session = plain_minter();
        plain.record_override["echo-test"] = DashRig::rec("echo", "sql");
        REQUIRE(plain.result("capture_sources", "echo"));
        CHECK(plain.responses_read == 0); // the record check applies to every session
        plain.record_override["echo-test"] = DashRig::rec("echo", "status");
        REQUIRE(plain.result("capture_sources", "echo"));
        CHECK(plain.responses_read == 1); // control: the same session reads the bound record
    }
    SECTION("an unwired record function reads nothing, whatever the session") {
        DashRig unwired{r, /*wire_ceiling=*/true, /*wire_record=*/false};
        unwired.session = service_session();
        const auto res = unwired.result("uptime", "os_info");
        REQUIRE(res);
        CHECK(unwired.responses_read == 0);
        CHECK(res->body.find("unavailable on this server") != std::string::npos);
    }
    SECTION("an unwired ceiling function refuses a service-scoped session and reads nothing") {
        DashRig unwired{r, /*wire_ceiling=*/false};
        unwired.session = service_session();
        const auto res = unwired.result("uptime", "os_info");
        REQUIRE(res);
        CHECK(unwired.responses_read == 0);
        CHECK(res->body.find("gp-note") != std::string::npos);
        CHECK(res->body.find("unavailable on this server") != std::string::npos);
    }
}

TEST_CASE("dashboard live result: the ceiling holds while RBAC enforcement is off (#9164 review)",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false);
    DashRig d{r};
    d.session = service_session();
    const auto res = d.result("users", "users");
    REQUIRE(res);
    CHECK(d.responses_read == 0);
    CHECK(res->body.find("ITServiceOwner") != std::string::npos);
}

TEST_CASE("dashboard live result: an unreadable ceiling refuses with a retry note and reads nothing (#9164 review)",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r};
    d.session = service_session();
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult drop{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(drop.ok());
    }
    const auto res = d.result("uptime", "os_info");
    REQUIRE(res);
    CHECK(d.responses_read == 0);
    CHECK(res->body.find("could not be checked") != std::string::npos);
    CHECK(res->body.find("\"error\"") == std::string::npos);
}

// #9163, #9703: a service-scoped session is refused by the run arm AFTER the ceiling admits it, so
// "the ceiling admitted this pair" is observable as the refusal's own audit row, and "the ceiling
// denied it" as the ceiling's own note and row with no `service_scoped_refused` row.
TEST_CASE("dashboard live run: a pair the ITServiceOwner role holds passes the ceiling and is then refused as service-scoped; a revoked one is the ceiling's refusal",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r};
    d.session = service_session();
    SECTION("uptime (Inventory:Read): the ceiling admits it, then nothing is dispatched and the refusal is audited") {
        const auto res = d.run("uptime");
        REQUIRE(res);
        CHECK(d.dispatches.empty()); // a service-scoped token owns no result, so nothing runs (#9163)
        CHECK(res->body.find("Service-scoped API tokens cannot run this tool") !=
              std::string::npos);
        CHECK(res->body.find("/fragments/device/live/result") == std::string::npos);
        REQUIRE(d.audited.size() == 1);
        CHECK(d.audited.front().find("|failure|") != std::string::npos);
        CHECK(d.last_detail == "service_scoped_refused");
        CHECK(audit_rows(r) == 0); // the ceiling admitted: it wrote no row of its own
    }
    SECTION("arp: refused as service-scoped while the role holds Infrastructure:Read; the ceiling's own refusal once it is revoked") {
        REQUIRE(d.run("arp"));
        CHECK(d.dispatches.empty());
        REQUIRE(d.audited.size() == 1);
        CHECK(d.last_detail == "service_scoped_refused");
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        d.audited.clear();
        d.last_detail.clear();
        const auto res = d.run("arp");
        REQUIRE(res);
        CHECK(d.dispatches.empty());
        CHECK(res->body.find("ITServiceOwner") != std::string::npos);
        // The ceiling decides first: its own note and row, and no service-scoped refusal row.
        CHECK(res->body.find("Service-scoped API tokens cannot run this tool") ==
              std::string::npos);
        CHECK(d.audited.empty());
        CHECK(audit_rows(r) == 1);
    }
}

TEST_CASE("dashboard live run: an unwired ceiling function refuses a service-scoped session and never a plain one",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r, /*wire_ceiling=*/false};
    d.session = service_session();
    const auto res = d.run("uptime");
    REQUIRE(res);
    CHECK(d.dispatches.empty());
    CHECK(res->body.find("unavailable on this server") != std::string::npos);
    d.session = plain_minter();
    REQUIRE(d.run("uptime"));
    CHECK(d.dispatches.size() == 1);
}

TEST_CASE("dashboard live run: the ceiling holds while RBAC enforcement is off",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    r.rbac.set_rbac_enabled(false);
    DashRig d{r};
    d.session = service_session();
    const auto res = d.run("users");
    REQUIRE(res);
    CHECK(d.dispatches.empty());
    CHECK(res->body.find("ITServiceOwner") != std::string::npos);
}

TEST_CASE("dashboard live run: an unreadable ceiling refuses with a retry note and sends nothing",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r};
    d.session = service_session();
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult drop{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(drop.ok());
    }
    const auto res = d.run("uptime");
    REQUIRE(res);
    CHECK(d.dispatches.empty());
    CHECK(res->body.find("could not be checked") != std::string::npos);
    CHECK(res->body.find("\"error\"") == std::string::npos);
}

// #9163, #9703: a service-scoped session never dispatches here, so the second pair's omission is
// no longer observable on the run arm (the poll still proves it, in the result cases above).
TEST_CASE("dashboard live run: process_tree dispatches nothing for a service-scoped session, and the ceiling still decides first",
          "[pg][auth_routes][authz_gates][service_scope][live][ceiling][device]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    GatesRig r{rbac_db_.dsn()};
    DashRig d{r};
    d.session = service_session();
    SECTION("both pairs held: refused as service-scoped, neither command is dispatched") {
        const auto res = d.run("process_tree");
        REQUIRE(res);
        CHECK(d.dispatches.empty());
        REQUIRE(d.audited.size() == 1);
        CHECK(d.last_detail == "service_scoped_refused");
        CHECK(res->body.find("command_id2=") == std::string::npos);
    }
    SECTION("the second pair revoked: still refused as service-scoped, nothing dispatched") {
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Infrastructure", "Read").has_value());
        const auto res = d.run("process_tree");
        REQUIRE(res);
        CHECK(d.dispatches.empty());
        REQUIRE(d.audited.size() == 1);
        CHECK(d.last_detail == "service_scoped_refused");
    }
    SECTION("the first pair revoked: the ceiling's own refusal, nothing dispatched, no refusal row") {
        REQUIRE(r.rbac.remove_permission("ITServiceOwner", "Inventory", "Read").has_value());
        const auto res = d.run("process_tree");
        REQUIRE(res);
        CHECK(d.dispatches.empty());
        CHECK(d.audited.empty());
        CHECK(res->body.find("ITServiceOwner") != std::string::npos);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// require_fleet_read and the minting account: a service-scoped token whose
// account is deactivated or removed is refused. The account's GRANTS are already
// applied on this gate (authorize_list_read on the minter).
// ═══════════════════════════════════════════════════════════════════════════

namespace {

double minter_refused(yuzu::MetricsRegistry& metrics, const char* reason) {
    return metrics.counter("yuzu_auth_service_token_minter_refused_total", {{"reason", reason}})
        .value();
}

int count_rows(GatesRig& r, const std::string& action, const std::string& result,
               const std::string& detail) {
    auto rows = r.audit_store.query({});
    REQUIRE(rows.has_value());
    int n = 0;
    for (const auto& row : *rows)
        if (row.action == action && row.result == result &&
            (row.detail == detail || row.detail.starts_with(detail + "; token=")))
            ++n;
    return n;
}

void check_fleet_minter_inactive(GatesRig& r, const std::string& token) {
    auto req = bearer_request(token);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j.at("error").value("message", "") ==
          "service-scoped token refused: the account that created it is deactivated, "
          "no longer exists, or is a single-sign-on account with no account row yet "
          "(its row is written when the person signs in). Revoke this token and create "
          "a new one from an active account");
    CHECK(j.at("error").value("reason", "") == "minter_account_inactive");
    CHECK_FALSE(j.at("error").contains("permission"));
}

} // namespace

TEST_CASE("require_fleet_read: service token - a removed minting account is refused although its "
          "grant survives; a non-service token of the same account is unaffected",
          "[pg][auth_routes][authz_gates][service_scope][minter]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    REQUIRE(r.rbac.assign_role({"user", "minter", "RespReader"}).has_value());
    const auto svc = r.mint("printers");
    const auto plain = r.mint();
    {
        auto req = bearer_request(svc);
        httplib::Response res;
        REQUIRE(r.ar->require_fleet_read(req, res, "Response", "Read").has_value());
    }

    REQUIRE(r.auth_mgr.remove_user("minter"));
    check_fleet_minter_inactive(r, svc);
    CHECK(count_rows(r, "auth.fleet_read_required", "denied",
                     "service-scoped token blocked: minting account is not active") == 1);
    {
        // The whole detail, not a prefix: the fleet-read refusal names the refused token (its
        // 24-hex display id, never the username or an empty string) and the permission asked.
        const std::string head = "service-scoped token blocked: minting account is not active; token=";
        const std::string tail = "; permission=Response:Read";
        auto rows = r.audit_store.query({});
        REQUIRE(rows.has_value());
        int matched = 0;
        for (const auto& row : *rows) {
            if (row.action != "auth.fleet_read_required" || !row.detail.starts_with(head))
                continue;
            ++matched;
            REQUIRE(row.detail.size() == head.size() + 24 + tail.size());
            const auto id = row.detail.substr(head.size(), 24);
            CHECK(std::all_of(id.begin(), id.end(), [](unsigned char c) {
                return std::isxdigit(c) != 0 && !std::isupper(c);
            }));
            CHECK(row.detail.ends_with(tail));
            CHECK(row.detail.find("minter") == std::string::npos); // never the username
        }
        CHECK(matched == 1);
    }
    CHECK(minter_refused(metrics, "account_inactive") == 1.0);
    {
        auto req = bearer_request(plain);
        httplib::Response res;
        auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
        REQUIRE(result.has_value());
        CHECK(result->unfiltered());
    }
    CHECK(minter_refused(metrics, "account_inactive") == 1.0);

    // The account state is asked before the grant: with no grant either, the answer is still
    // the account, never "permission denied".
    REQUIRE(r.rbac.unassign_role("user", "minter", "RespReader").has_value());
    check_fleet_minter_inactive(r, svc);
}

TEST_CASE("require_fleet_read: service token - the ceiling's refusal keeps its answer for a "
          "removed minting account",
          "[pg][auth_routes][authz_gates][service_scope][minter]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics; // declared before the rig: auth_mgr keeps a raw pointer to it
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    const auto svc = r.mint("printers");
    REQUIRE(r.auth_mgr.remove_user("minter"));

    // The seeded ITServiceOwner role holds no Enrollment:Read, so the ceiling refuses first.
    auto req = bearer_request(svc);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Enrollment", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Forbidden);
    CHECK(res.status == 403);
    CHECK(res.body.find("ITServiceOwner") != std::string::npos);
    CHECK(res.body.find("minter_account_inactive") == std::string::npos);
    CHECK(minter_refused(metrics, "account_inactive") == 0.0);
}

TEST_CASE("require_fleet_read: service token - an SSO minter follows its SCIM record, and a "
          "failed account read is a retryable 503",
          "[pg][auth_routes][authz_gates][service_scope][minter]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, rbac_gates_tpl);
    yuzu::MetricsRegistry metrics;
    GatesRig r{rbac_db_.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    r.rbac.set_metrics(&metrics);
    ScimStore scim{r.pool};
    REQUIRE(scim.is_open());
    r.ar->set_scim_store(&scim);
    // `scim` is destroyed before the rig's AuthRoutes, so unbind it first.
    struct ScimUnbind {
        AuthRoutes& ar;
        ~ScimUnbind() { ar.set_scim_store(nullptr); }
    } const unbind{*r.ar};

    const std::string sso = oidc::oidc_principal_id("https://idp.example.com/", "sub-1");
    REQUIRE(r.rbac.assign_role({"user", sso, "RespReader"}).has_value());
    auto svc = r.api_tokens->create_token("gates-sso", sso, now_epoch() + 3600, "printers");
    REQUIRE(svc.has_value());
    auto resource = scim.create_resource("sso-user", "ext-1");
    REQUIRE(resource);
    REQUIRE(scim.upsert_link("https://idp.example.com/", "sub-1", resource->scim_id));
    {
        auto req = bearer_request(*svc);
        httplib::Response res;
        REQUIRE(r.ar->require_fleet_read(req, res, "Response", "Read").has_value());
    }
    REQUIRE(scim.set_active(resource->scim_id, false));
    check_fleet_minter_inactive(r, *svc);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(rbac_db_.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{PQexec(
            conn.get(), "ALTER TABLE scim_store.identity_links RENAME TO identity_links_gone")};
        REQUIRE(d.ok());
    }
    auto req = bearer_request(*svc);
    httplib::Response res;
    auto result = r.ar->require_fleet_read(req, res, "Response", "Read");
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == authz::GateFailure::Degraded);
    CHECK(res.status == 503);
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j.at("error").value("message", "") ==
          "authorization store degraded, cannot verify the token minter's authority");
    CHECK(j.at("error").value("retry_after_ms", nlohmann::json{}) == 5000);
    CHECK_FALSE(j.at("error").contains("permission"));
    CHECK(count_rows(r, "auth.fleet_read_required", "denied",
                     "service-scoped token blocked: read degraded resolving the minting "
                     "account's authority (source=account)") == 1);
    CHECK(minter_refused(metrics, "read_degraded") == 1.0);
    // Not an RBAC read, so the RBAC degrade counter does not move.
    CHECK(metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", "query_error"}})
              .value() == 0.0);
}

TEST_CASE("service-token minter refusal counter: described and seeded at 0 for its three reasons",
          "[authz_gates][service_scope][minter]") {
    yuzu::MetricsRegistry m;
    authz::seed_service_scope_unrestricted_refusal_metrics(m);
    const auto body = m.serialize();
    const std::string name = "yuzu_auth_service_token_minter_refused_total";
    CHECK(body.find("# HELP " + name + " ") != std::string::npos);
    CHECK(body.find("# TYPE " + name + " counter") != std::string::npos);
    for (const char* reason : {"grant_missing", "account_inactive", "read_degraded"}) {
        INFO(reason);
        CHECK(body.find(name + "{reason=\"" + reason + "\"} 0\n") != std::string::npos);
    }
}

TEST_CASE("service-token minter reach counter: described and seeded at 0 for its two reasons",
          "[authz_gates][service_scope][minter]") {
    yuzu::MetricsRegistry m;
    authz::seed_service_scope_unrestricted_refusal_metrics(m);
    const auto body = m.serialize();
    const std::string name = "yuzu_auth_service_token_minter_reach_refused_total";
    CHECK(body.find("# HELP " + name + " ") != std::string::npos);
    CHECK(body.find("# TYPE " + name + " counter") != std::string::npos);
    for (const char* reason : {"account_inactive", "read_degraded"}) {
        INFO(reason);
        CHECK(body.find(name + "{reason=\"" + reason + "\"} 0\n") != std::string::npos);
    }
}
