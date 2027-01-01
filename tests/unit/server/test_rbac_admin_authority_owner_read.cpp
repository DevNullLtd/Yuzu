/**
 * test_rbac_admin_authority_owner_read.cpp -- the owner read
 * RbacAdminAuthorityOwner::sso_principal_admin_authority (#5182), reached through RbacStore.
 *
 * Rows are written with raw SQL so each case states exactly the durable state it judges,
 * independently of the sign-in write path. Every case runs against a real throwaway Postgres
 * and SKIPs green without YUZU_TEST_POSTGRES_DSN.
 */

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include <yuzu/server/auth_types.hpp>

#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <chrono>
#include <string>
#include <vector>

using namespace yuzu::server;
namespace pg = yuzu::server::pg;
using yuzu::server::pg::PgPool;
using Authority = SsoAdminAuthority;

namespace {

#define OWNER_READ_FIXTURE(store_var, db_var)                                                      \
    yuzu::test::AuthDbPg db_var{0, false, &yuzu::test::auth_db_rbac_pg_template};                  \
    RbacStore store_var{db_var.pool()};                                                            \
    REQUIRE(store_var.is_open())

const std::string kIssuer = "https://idp.example";
const std::string kGroup = "Yuzu-Admins";
const std::string kAlice = "oidc:https://idp.example#alice";
constexpr std::chrono::seconds kMaxAge = std::chrono::hours(24 * 90);

void exec_raw(PgPool& pool, const std::string& sql, const std::vector<std::string>& params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult r = pg::exec_params(lease.get(), sql.c_str(), params);
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

// An account row. An empty `group` stores a NULL fact; `age_days` backdates the assertion.
void add_user(PgPool& pool, const std::string& name, const std::string& source = "oidc",
              const std::string& group = kGroup, int age_days = 0) {
    exec_raw(pool,
             "INSERT INTO auth.users(username, password_hash, salt_hex, role, identity_source, "
             "external_iss, external_sub, idp_admin_group, idp_admin_asserted_at) "
             "VALUES ($1, '', '', 'user', $2, $3, $1, NULLIF($4::text, ''), "
             "CASE WHEN $4::text <> '' THEN now() - make_interval(days => $5::int) END)",
             {name, source, kIssuer, group, std::to_string(age_days)});
}

void add_grant(PgPool& pool, const std::string& name, const std::string& type = "user") {
    exec_raw(pool,
             "INSERT INTO rbac_store.principal_roles(principal_type, principal_id, role_name) "
             "VALUES ($1, $2, 'Administrator')",
             {type, name});
}

Authority ask(const RbacStore& store, const std::string& name, const std::string& group = kGroup,
              const std::string& issuer = kIssuer, std::chrono::seconds max_age = kMaxAge) {
    return store.sso_principal_admin_authority(name, group, issuer, max_age);
}

} // namespace

TEST_CASE("SSO admin authority: held, and each missing condition", "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    PgPool& pool = db.pool();
    add_user(pool, kAlice);

    SECTION("fact without grant") {
        CHECK(ask(store, kAlice) == Authority::kNoGrant);
    }

    SECTION("group-type grant only") {
        add_grant(pool, kAlice, "group");
        CHECK(ask(store, kAlice) == Authority::kNoGrant);
    }

    SECTION("held, then the account is deactivated") {
        add_grant(pool, kAlice);
        CHECK(ask(store, kAlice) == Authority::kHeld);

        exec_raw(pool, "UPDATE auth.users SET is_active = FALSE WHERE username = $1", {kAlice});
        CHECK(ask(store, kAlice) == Authority::kNoGrant);
    }

    SECTION("grant without fact") {
        add_grant(pool, kAlice);
        exec_raw(pool,
                 "UPDATE auth.users SET idp_admin_group = NULL, idp_admin_asserted_at = NULL "
                 "WHERE username = $1",
                 {kAlice});
        CHECK(ask(store, kAlice) == Authority::kNoGroupFact);
    }

    SECTION("a group with no assertion time") {
        add_grant(pool, kAlice);
        exec_raw(pool, "UPDATE auth.users SET idp_admin_asserted_at = NULL WHERE username = $1",
                 {kAlice});
        CHECK(ask(store, kAlice) == Authority::kNoGroupFact);
    }

    SECTION("another configured group, then changed back") {
        add_grant(pool, kAlice);
        CHECK(ask(store, kAlice, "Other-Admins") == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice) == Authority::kHeld);
    }

    SECTION("another issuer") {
        add_grant(pool, kAlice);
        CHECK(ask(store, kAlice, kGroup, "https://other.example") == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice, kGroup, kIssuer + "/") == Authority::kNoGroupFact);
    }

    SECTION("unusable arguments") {
        add_grant(pool, kAlice);
        const std::string nul_tail("\0x", 2);
        CHECK(ask(store, kAlice, "") == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice, kGroup, "") == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice, kGroup + nul_tail) == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice, kGroup, kIssuer + nul_tail) == Authority::kNoGroupFact);
        CHECK(ask(store, kAlice, kGroup, kIssuer, std::chrono::seconds(0)) ==
              Authority::kNoGroupFact);
        CHECK(ask(store, kAlice + nul_tail) == Authority::kNoGrant);
        CHECK(ask(store, "OIDC:https://idp.example#alice") == Authority::kNoGrant);
        CHECK(ask(store, "oidc:https://idp.example#nobody") == Authority::kNoGrant);
    }
}

TEST_CASE("SSO admin authority: the fact's age is judged against the limit",
          "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    add_user(db.pool(), kAlice, "oidc", kGroup, /*age_days=*/91);
    add_grant(db.pool(), kAlice);

    CHECK(ask(store, kAlice) == Authority::kNoGroupFact);
    CHECK(ask(store, kAlice, kGroup, kIssuer, std::chrono::hours(24 * 92)) == Authority::kHeld);
}

TEST_CASE("SSO admin authority: the stored group matches as the sign-in matches it",
          "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    add_user(db.pool(), kAlice);
    add_grant(db.pool(), kAlice);

    const std::vector<std::string> configured{kGroup,       "yuzu-admins", kGroup + " ",
                                              " " + kGroup, "Yuzu",        "Yuzu-Admins\xCC\x81"};
    for (const auto& group : configured) {
        INFO("configured group: '" << group << "'");
        const bool sign_in_admin =
            auth::resolve_role_from_groups({kGroup}, group) == auth::Role::admin;
        CHECK(ask(store, kAlice, group) ==
              (sign_in_admin ? Authority::kHeld : Authority::kNoGroupFact));
    }
}

TEST_CASE("SSO admin authority: a SAML or local row is never an SSO administrator",
          "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    PgPool& pool = db.pool();

    // A real SAML principal first. Then an `oidc:` id, so the source clause alone decides.
    const std::string saml_id = "saml:https://idp.example#bob";
    add_user(pool, saml_id, "saml");
    add_grant(pool, saml_id);
    CHECK(ask(store, saml_id) == Authority::kNoGrant);

    add_user(pool, kAlice, "saml");
    add_grant(pool, kAlice);
    CHECK(ask(store, kAlice) == Authority::kNoGrant);

    exec_raw(pool, "UPDATE auth.users SET identity_source = 'local' WHERE username = $1", {kAlice});
    CHECK(ask(store, kAlice) == Authority::kNoGrant);
}

TEST_CASE("SSO admin authority: an unanswered read is unavailable",
          "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    add_user(db.pool(), kAlice);
    add_grant(db.pool(), kAlice);

    SECTION("no connection free inside the acquire bound") {
        PgPool small{{.conninfo = db.dsn(), .size = 1}};
        RbacStore small_store{small};
        REQUIRE(small_store.is_open());
        auto held = small.acquire();
        REQUIRE(held);
        const auto start = std::chrono::steady_clock::now();
        CHECK(ask(small_store, kAlice) == Authority::kUnavailable);
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(8));
    }

    SECTION("store not open") {
        PgPool bad{{.conninfo = "host=127.0.0.1 port=1 dbname=nope user=nope connect_timeout=1",
                    .size = 1}};
        RbacStore bad_store{bad};
        REQUIRE_FALSE(bad_store.is_open());
        CHECK(ask(bad_store, kAlice) == Authority::kUnavailable);
    }

    SECTION("query error") {
        exec_raw(db.pool(), "ALTER TABLE auth.users RENAME COLUMN idp_admin_group TO gone");
        CHECK(ask(store, kAlice) == Authority::kUnavailable);
    }
}

TEST_CASE("SSO admin authority: the read does not wait on a locked grant row",
          "[pg][auth_db][sso_authority]") {
    OWNER_READ_FIXTURE(store, db);
    add_user(db.pool(), kAlice);
    add_grant(db.pool(), kAlice);

    pg::PgConn holder{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(pg::PgResult{PQexec(holder.get(), "BEGIN")}.status() == PGRES_COMMAND_OK);
    REQUIRE(pg::PgResult{PQexec(holder.get(), "SELECT 1 FROM rbac_store.principal_roles pr "
                                              "JOIN auth.users u ON u.username = pr.principal_id "
                                              "FOR UPDATE OF pr, u")}
                .status() == PGRES_TUPLES_OK);

    CHECK(ask(store, kAlice) == Authority::kHeld);
    CHECK(pg::PgResult{PQexec(holder.get(), "ROLLBACK")}.status() == PGRES_COMMAND_OK);
}
