/**
 * test_service_minter_authority.cpp - what the account that minted a service-scoped API token can
 * do now: minter_account_state and service_minter_check (service_minter_authority.hpp).
 *
 * Pure cases (no database): config-file accounts, the principals that never count, an SSO
 * identity with SCIM not in use.
 * [pg] cases: the real AuthDB, ScimStore, RbacStore and ManagementGroupStore on one database.
 */

#include "management_group_store.hpp"
#include "oidc_principal.hpp"
#include "rbac_store.hpp"
#include "saml_principal.hpp"
#include "service_minter_authority.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/server/auth.hpp>
#include <yuzu/server/scim_store.hpp>

#include "../test_helpers.hpp"
#include "test_auth_db_rbac_pg_template.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <stdexcept>
#include <string>
#include <string_view>

using namespace yuzu::server;
using authz::MinterAccountState;
using authz::MinterResult;
using authz::MinterVerdict;
using yuzu::server::pg::PgPool;

namespace {

constexpr const char* kPassword = "correct-horse-battery-staple";
constexpr const char* kIss = "https://idp.example.com/";
constexpr const char* kSamlEntity = "https://saml.example.com/idp";

yuzu::test::PgTestTemplate service_minter_tpl{
    "svcminter", [](const std::string& dsn) {
        yuzu::test::detail::setup_auth_db_rbac_pg_template(dsn);
        PgPool pool{{.conninfo = dsn, .size = 1}};
        ScimStore scim{pool};
        ManagementGroupStore mgmt{pool};
        if (!scim.is_open() || !mgmt.is_open())
            throw std::runtime_error("service minter template: a store failed to migrate");
    }};

/// Management groups: P is a root with child C; S is a second root. Devices: agent-p in P,
/// agent-c in C, agent-s in S. Roles: SmReader allows GuaranteedState:Read, SmDenier denies it.
struct Rig {
    yuzu::test::AuthDbPg db{0, false, &service_minter_tpl};
    RbacStore rbac{db.pool()};
    ManagementGroupStore mgmt{db.pool()};
    ScimStore scim{db.pool()};
    auth::AuthManager auth_mgr{};
    std::string gP, gC, gS;

    Rig() {
        REQUIRE(rbac.is_open());
        REQUIRE(mgmt.is_open());
        REQUIRE(scim.is_open());
        auth_mgr.set_auth_db(db.get());
        auth_mgr.set_rbac_store(&rbac); // the production deactivation path needs the guard
        rbac.set_rbac_enabled(true);

        REQUIRE(rbac.create_role({"SmReader", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"SmReader", "GuaranteedState", "Read", "allow"}).has_value());
        REQUIRE(rbac.create_role({"SmDenier", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"SmDenier", "GuaranteedState", "Read", "deny"}).has_value());

        gP = make_group("P", "");
        gC = make_group("C", gP);
        gS = make_group("S", "");
        REQUIRE(mgmt.add_member(gP, "agent-p").has_value());
        REQUIRE(mgmt.add_member(gC, "agent-c").has_value());
        REQUIRE(mgmt.add_member(gS, "agent-s").has_value());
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

    void account(const std::string& name) {
        REQUIRE(auth_mgr.upsert_user(name, kPassword, auth::Role::user));
    }
    /// The row a real sign-in writes for an SSO identity (`upsert_sso_identity`).
    void sso_sign_in(const std::string& principal, const std::string& iss, const std::string& sub,
                     const std::string& source) {
        REQUIRE(db.get()->upsert_sso_identity(principal, iss, sub, "Display", source).has_value());
    }
    void deactivate(const std::string& name) {
        REQUIRE(auth_mgr.remove_user_checked(name) == auth::RemoveUserOutcome::Removed);
    }
    void grant(const std::string& user, const std::string& role) {
        REQUIRE(rbac.assign_role({"user", user, role}).has_value());
    }
    void group_grant(const std::string& group, const std::string& user, const std::string& role) {
        REQUIRE(mgmt.assign_role({group, "user", user, role}).has_value());
    }

    void sql(const std::string& statement) {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), statement.c_str())};
        REQUIRE(r.ok());
    }

    MinterAccountState state(const std::string& minter) {
        return authz::minter_account_state(auth_mgr, &scim, minter);
    }
    MinterResult check(const std::string& minter, const std::string& agent_id) {
        return authz::service_minter_check(auth_mgr, &scim, rbac, &mgmt, minter, "GuaranteedState",
                                           "Read", agent_id);
    }
};

std::string_view text(const char* s) {
    return s == nullptr ? std::string_view{} : std::string_view{s};
}

/// A definitive verdict carries no degrade fields.
void require_definitive(const MinterResult& r, MinterVerdict verdict) {
    CHECK(r.verdict == verdict);
    CHECK(r.degrade_source == nullptr);
    CHECK(r.degrade_reason == nullptr);
}

void require_degraded(const MinterResult& r, std::string_view source, std::string_view reason) {
    CHECK(r.verdict == MinterVerdict::Degraded);
    CHECK(text(r.degrade_source) == source);
    CHECK(text(r.degrade_reason) == reason);
}

} // namespace

// ── Pure ──────────────────────────────────────────────────────────────────

TEST_CASE("minter_account_state: value-initialised enums refuse",
          "[authz][service_scope][minter]") {
    CHECK(MinterAccountState{} == MinterAccountState::Inactive);
    CHECK(MinterVerdict{} == MinterVerdict::DenyGrant);
    CHECK(MinterResult{}.verdict == MinterVerdict::DenyGrant);
}

TEST_CASE("minter_account_state: config-file accounts and principals that never count",
          "[authz][service_scope][minter]") {
    auth::AuthManager auth_mgr{};
    REQUIRE(auth_mgr.upsert_user("alice", kPassword, auth::Role::user));

    CHECK(authz::minter_account_state(auth_mgr, nullptr, "alice") == MinterAccountState::Active);
    CHECK(authz::minter_account_state(auth_mgr, nullptr, "nobody") == MinterAccountState::Inactive);
    CHECK(authz::minter_account_state(auth_mgr, nullptr, "") == MinterAccountState::Inactive);
    CHECK(authz::minter_account_state(auth_mgr, nullptr, "engine:svc") ==
          MinterAccountState::Inactive);
}

TEST_CASE("minter_account_state: an SSO identity with SCIM not in use is active",
          "[authz][service_scope][minter]") {
    auth::AuthManager auth_mgr{};
    CHECK(authz::minter_account_state(auth_mgr, nullptr, oidc::oidc_principal_id(kIss, "s")) ==
          MinterAccountState::Active);
    CHECK(authz::minter_account_state(auth_mgr, nullptr, "saml:https://idp#name") ==
          MinterAccountState::Active);
}

// ── Account state against the real stores ─────────────────────────────────

TEST_CASE("minter_account_state: local accounts in the auth store",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    r.account("minter");

    SECTION("active") {
        CHECK(r.state("minter") == MinterAccountState::Active);
    }
    SECTION("deactivated, then reactivated") {
        r.deactivate("minter");
        CHECK(r.state("minter") == MinterAccountState::Inactive);
        REQUIRE(r.auth_mgr.reactivate_user("minter"));
        CHECK(r.state("minter") == MinterAccountState::Active);
    }
    SECTION("never created") {
        CHECK(r.state("never-created") == MinterAccountState::Inactive);
    }
    SECTION("a name the store rejects is no account, not an outage") {
        CHECK(r.state("not a username") == MinterAccountState::Inactive);
    }
    SECTION("account store error is unavailable, never inactive") {
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        CHECK(r.state("minter") == MinterAccountState::Unavailable);
        CHECK(r.state("never-created") == MinterAccountState::Unavailable);
    }
}

TEST_CASE("minter_account_state: SSO identities follow their SCIM record",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    const std::string oidc = oidc::oidc_principal_id(kIss, "sub-1");
    const std::string saml = saml::saml_principal_id(kSamlEntity, "name-1");
    auto resource = r.scim.create_resource("sso-user", "ext-1");
    REQUIRE(resource);
    r.sso_sign_in(oidc, kIss, "sub-1", "oidc");
    r.sso_sign_in(saml, kSamlEntity, "name-1", "saml");

    SECTION("no link: active") {
        CHECK(r.state(oidc) == MinterAccountState::Active);
        CHECK(r.state(saml) == MinterAccountState::Active);
    }
    SECTION("linked: active, then deactivated, then SCIM not in use") {
        REQUIRE(r.scim.upsert_link(kIss, "sub-1", resource->scim_id));
        REQUIRE(r.scim.upsert_saml_link(kSamlEntity, "name-1", resource->scim_id));
        CHECK(r.state(oidc) == MinterAccountState::Active);
        CHECK(r.state(saml) == MinterAccountState::Active);

        REQUIRE(r.scim.set_active(resource->scim_id, false));
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
        CHECK(r.state(saml) == MinterAccountState::Inactive);

        CHECK(authz::minter_account_state(r.auth_mgr, nullptr, oidc) == MinterAccountState::Active);
    }
    SECTION("orphaned link: inactive") {
        REQUIRE(r.scim.upsert_link(kIss, "sub-1", resource->scim_id));
        REQUIRE(r.scim.delete_by_scim_id(resource->scim_id).value_or(false));
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
    }
    SECTION("SCIM read unavailable") {
        r.sql("ALTER TABLE scim_store.identity_links RENAME TO identity_links_gone");
        CHECK(r.state(oidc) == MinterAccountState::Unavailable);
    }
}

TEST_CASE("minter_account_state: an SSO id the account store can never hold stays SCIM-only",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    // A NameID the SAML gate accepts but the store's principal validator refuses (a backslash,
    // a space, `=`): the sign-in writes no row, so there is none to read.
    const std::string saml_bs = saml::saml_principal_id(kSamlEntity, "CORP\\jdoe");
    const std::string saml_dn = saml::saml_principal_id(kSamlEntity, "CN=Jane Doe,OU=x");
    const std::string saml_long = saml::saml_principal_id(kSamlEntity, std::string(250, 'a'));
    for (const auto& id : {saml_bs, saml_dn, saml_long}) {
        CHECK_FALSE(yuzu::server::is_valid_principal(id));
        CHECK(r.state(id) == MinterAccountState::Active);
    }
    SECTION("a deactivated SCIM link still refuses it") {
        auto resource = r.scim.create_resource("unstorable-user", "ext-u");
        REQUIRE(resource);
        REQUIRE(r.scim.upsert_saml_link(kSamlEntity, "CORP\\jdoe", resource->scim_id));
        CHECK(r.state(saml_bs) == MinterAccountState::Active);
        REQUIRE(r.scim.set_active(resource->scim_id, false));
        CHECK(r.state(saml_bs) == MinterAccountState::Inactive);
    }
}

TEST_CASE("minter_account_state: an SSO identity with no SCIM record follows its account row",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    const std::string oidc = oidc::oidc_principal_id(kIss, "sub-2");
    const std::string saml = saml::saml_principal_id(kSamlEntity, "name-2");

    SECTION("signed in and never linked: active") {
        r.sso_sign_in(oidc, kIss, "sub-2", "oidc");
        r.sso_sign_in(saml, kSamlEntity, "name-2", "saml");
        CHECK(r.state(oidc) == MinterAccountState::Active);
        CHECK(r.state(saml) == MinterAccountState::Active);
    }
    SECTION("account row deactivated outside the in-band removal paths: inactive") {
        r.sso_sign_in(oidc, kIss, "sub-2", "oidc");
        r.sso_sign_in(saml, kSamlEntity, "name-2", "saml");
        r.sql("UPDATE auth.users SET is_active = FALSE WHERE username IN ('" + oidc + "', '" +
              saml + "')");
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
        CHECK(r.state(saml) == MinterAccountState::Inactive);
        // Signing in again does not reactivate a deactivated row (the ON CONFLICT arm keeps
        // is_active), so the answer holds until an administrator reactivates the account.
        r.sso_sign_in(oidc, kIss, "sub-2", "oidc");
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
    }
    SECTION("no account row at all: inactive") {
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
        CHECK(r.state(saml) == MinterAccountState::Inactive);
    }
    SECTION("account store error is unavailable, never inactive") {
        r.sso_sign_in(oidc, kIss, "sub-2", "oidc");
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        CHECK(r.state(oidc) == MinterAccountState::Unavailable);
    }
    SECTION("a linked, active SCIM record does not outvote a deactivated account row") {
        r.sso_sign_in(oidc, kIss, "sub-2", "oidc");
        auto resource = r.scim.create_resource("sso-user-2", "ext-2");
        REQUIRE(resource);
        REQUIRE(r.scim.upsert_link(kIss, "sub-2", resource->scim_id));
        CHECK(r.state(oidc) == MinterAccountState::Active);
        r.sql("UPDATE auth.users SET is_active = FALSE WHERE username = '" + oidc + "'");
        CHECK(r.state(oidc) == MinterAccountState::Inactive);
    }
}

// ── The combined verdict ──────────────────────────────────────────────────

TEST_CASE("service_minter_check: fleet-wide grant, no grant, removed grant",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    r.account("minter");

    require_definitive(r.check("minter", "agent-p"), MinterVerdict::DenyGrant);
    require_definitive(r.check("minter", ""), MinterVerdict::DenyGrant);

    r.grant("minter", "SmReader");
    require_definitive(r.check("minter", "agent-p"), MinterVerdict::Admit);
    require_definitive(r.check("minter", ""), MinterVerdict::Admit);

    // The pair asked for is the pair checked.
    require_definitive(authz::service_minter_check(r.auth_mgr, &r.scim, r.rbac, &r.mgmt, "minter",
                                                   "Execution", "Execute", "agent-p"),
                       MinterVerdict::DenyGrant);

    REQUIRE(r.rbac.unassign_role("user", "minter", "SmReader").has_value());
    require_definitive(r.check("minter", "agent-p"), MinterVerdict::DenyGrant);
    require_definitive(r.check("minter", ""), MinterVerdict::DenyGrant);
}

TEST_CASE("service_minter_check: management-group grants follow the device",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    r.account("minter");

    SECTION("a grant on a group reaches its devices and its child groups' devices only") {
        r.group_grant(r.gP, "minter", "SmReader");
        require_definitive(r.check("minter", "agent-p"), MinterVerdict::Admit);
        require_definitive(r.check("minter", "agent-c"), MinterVerdict::Admit);
        require_definitive(r.check("minter", "agent-s"), MinterVerdict::DenyGrant);
        require_definitive(r.check("minter", "agent-in-no-group"), MinterVerdict::DenyGrant);
        // A group grant is not a fleet-wide grant.
        require_definitive(r.check("minter", ""), MinterVerdict::DenyGrant);
    }
    SECTION("a deny group reachable from the device wins over an allow group") {
        r.group_grant(r.gC, "minter", "SmReader");
        require_definitive(r.check("minter", "agent-c"), MinterVerdict::Admit);
        r.group_grant(r.gP, "minter", "SmDenier");
        require_definitive(r.check("minter", "agent-c"), MinterVerdict::DenyGrant);
    }
}

TEST_CASE("service_minter_check: a role held through an RBAC group",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    r.account("minter");
    REQUIRE(r.rbac.create_group({"sm-team", "", "local", "", 0}).has_value());
    REQUIRE(r.rbac.assign_role({"group", "sm-team", "SmReader"}).has_value());
    REQUIRE(r.rbac.add_group_member("sm-team", "minter").has_value());

    require_definitive(r.check("minter", "agent-p"), MinterVerdict::Admit);
    REQUIRE(r.rbac.remove_group_member("sm-team", "minter").has_value());
    require_definitive(r.check("minter", "agent-p"), MinterVerdict::DenyGrant);
}

TEST_CASE("service_minter_check: an inactive account is refused whatever it holds",
          "[pg][authz][service_scope][minter]") {
    Rig r;

    SECTION("deactivated with surviving grants, then reactivated") {
        r.account("minter");
        r.grant("minter", "SmReader");
        r.group_grant(r.gP, "minter", "SmReader");
        require_definitive(r.check("minter", "agent-p"), MinterVerdict::Admit);

        r.deactivate("minter");
        // The grant alone still passes: the account read is what refuses.
        REQUIRE(r.rbac.check_scoped_permission("minter", "GuaranteedState", "Read", "agent-p",
                                               &r.mgmt));
        require_definitive(r.check("minter", "agent-p"), MinterVerdict::DenyInactive);
        require_definitive(r.check("minter", ""), MinterVerdict::DenyInactive);

        REQUIRE(r.auth_mgr.reactivate_user("minter"));
        require_definitive(r.check("minter", "agent-p"), MinterVerdict::Admit);
    }
    SECTION("inactive wins over a missing grant") {
        require_definitive(r.check("never-created", "agent-p"), MinterVerdict::DenyInactive);
    }
    SECTION("grant rows for a username with no account") {
        r.grant("never-created", "SmReader");
        require_definitive(r.check("never-created", "agent-p"), MinterVerdict::DenyInactive);
    }
}

TEST_CASE("service_minter_check: an SSO minter's grants and SCIM record",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    const std::string oidc = oidc::oidc_principal_id(kIss, "sub-1");
    r.sso_sign_in(oidc, kIss, "sub-1", "oidc");
    require_definitive(r.check(oidc, "agent-p"), MinterVerdict::DenyGrant);
    r.grant(oidc, "SmReader");
    require_definitive(r.check(oidc, "agent-p"), MinterVerdict::Admit);

    auto resource = r.scim.create_resource("sso-user", "ext-1");
    REQUIRE(resource);
    REQUIRE(r.scim.upsert_link(kIss, "sub-1", resource->scim_id));
    REQUIRE(r.scim.set_active(resource->scim_id, false));
    require_definitive(r.check(oidc, "agent-p"), MinterVerdict::DenyInactive);
}

TEST_CASE("service_minter_check: a failed read is Degraded and names its source",
          "[pg][authz][service_scope][minter]") {
    Rig r;
    r.account("minter");

    SECTION("account store") {
        r.grant("minter", "SmReader");
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        require_degraded(r.check("minter", "agent-p"), "account", "");
    }
    SECTION("SCIM read") {
        r.sql("ALTER TABLE scim_store.identity_links RENAME TO identity_links_gone");
        require_degraded(r.check(oidc::oidc_principal_id(kIss, "sub-1"), "agent-p"), "account", "");
    }
    SECTION("RBAC query, scoped and fleet-wide") {
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        require_degraded(r.check("minter", "agent-p"), "rbac_store", "query_error");
        require_degraded(r.check("minter", ""), "rbac_store", "query_error");
    }
    SECTION("RBAC pool acquire timeout") {
        PgPool one{{.conninfo = r.db.dsn(), .size = 1}};
        RbacStore starved{one};
        REQUIRE(starved.is_open());
        auto held = one.acquire();
        REQUIRE(held);
        require_degraded(authz::service_minter_check(r.auth_mgr, &r.scim, starved, &r.mgmt,
                                                     "minter", "GuaranteedState", "Read",
                                                     "agent-p"),
                         "rbac_store", "pool_acquire_timeout");
    }
    SECTION("management-group read") {
        r.sql("ALTER TABLE management_group_store.management_group_roles "
              "RENAME TO management_group_roles_gone");
        require_degraded(r.check("minter", "agent-p"), "mgmt_group_store", "");
    }
    SECTION("no management-group store: a group grant cannot be ruled out") {
        auto without_mgmt = [&](const std::string& agent_id) {
            return authz::service_minter_check(r.auth_mgr, &r.scim, r.rbac, nullptr, "minter",
                                               "GuaranteedState", "Read", agent_id);
        };
        require_degraded(without_mgmt("agent-p"), "mgmt_group_store", "");
        // The fleet-wide form never consults it, and a fleet-wide grant needs no group read.
        require_definitive(without_mgmt(""), MinterVerdict::DenyGrant);
        r.grant("minter", "SmReader");
        require_definitive(without_mgmt("agent-p"), MinterVerdict::Admit);
    }
}
