/**
 * test_outbound_submitter_authority_reads.cpp -- the production wiring of the sender's submitter
 * check (outbound_submitter_authority_reads.hpp), over a real throwaway Postgres: an AuthDbPg, an
 * RbacStore on the SAME pool and an AuthManager wired to both, the production composition. The
 * reads are built by make_submitter_authority_reads and the enforcement state is a fake the case
 * sets, so each case chooses the branch it exercises.
 *
 * With RBAC off the send-time check reads the local account's role column (the record submit
 * admission reads), not the `Administrator` grant row. Cases a to c give the two records
 * deliberately disagreeing answers; a read of the wrong record fails cases a and b, and case c
 * (a deactivated admin) is denied by the active-account check either way. Case d pins the
 * RBAC-enforced branch: there the grant decides and the role column is ignored.
 *
 * Every case SKIPs green without YUZU_TEST_POSTGRES_DSN, so a run is only evidence once the PG
 * case count is non-zero.
 *
 * Tags: [pg][auth_db][outbound_authority_reads]. `[auth_db]` places these in the PG shard that
 * selects `[pg][auth_db]`.
 */

#include "outbound_submitter_authority_reads.hpp"

#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include "session_store.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp" // clone already carries the rbac_store schema

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <chrono>
#include <optional>
#include <string>

using namespace yuzu::server;
using namespace yuzu::server::outbound;
using yuzu::server::auth::AuthManager;
using yuzu::server::auth::RemoveUserOutcome;
using yuzu::server::auth::Role;
using yuzu::server::auth::UpdateRoleOutcome;
using V = AuthorityVerdict;

namespace {

// The production composition: AuthDB + RbacStore + SessionStore on ONE pool, wired into an
// AuthManager; the reads are the ones server.cpp builds, with the enforcement state faked.
struct Fx {
    yuzu::test::AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    RbacStore rbac{db.pool()};
    SessionStore sessions{db.pool()};
    yuzu::MetricsRegistry metrics;
    AuthManager mgr;
    RbacEnforcement mode = RbacEnforcement::Off;

    Fx() {
        REQUIRE(rbac.is_open());
        REQUIRE(sessions.is_open());
        mgr.set_auth_db(db.get());
        mgr.set_session_store(&sessions);
        mgr.set_metrics_registry(&metrics);
        mgr.set_rbac_store(&rbac);
    }
    ~Fx() {
        mgr.set_metrics_registry(nullptr);
        mgr.set_rbac_store(nullptr);
        mgr.set_session_store(nullptr);
        mgr.set_auth_db(nullptr);
    }
    Fx(const Fx&) = delete;
    Fx& operator=(const Fx&) = delete;

    void seed(const std::string& name, Role role) {
        REQUIRE(db->upsert_user(name, "hash", "salt", role).has_value());
    }
    void grant(const std::string& name) {
        REQUIRE(rbac.assign_role({"user", name, "Administrator"}).has_value());
    }
    // The sender's check for `name`, through the production reads.
    V verdict(const std::string& name) {
        const OutboundSubmitterAuthority authority{
            make_submitter_authority_reads(mgr, &rbac, [this] { return mode; })};
        return authority.check(name);
    }
};

// The stored enforcement flag changed behind the store's back, the way another server's toggle
// would: `enabled` stored under a higher generation, or (std::nullopt) the row removed so that no
// refresh can read it.
void change_flag_elsewhere(const std::string& dsn, std::optional<bool> enabled) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    const std::string flag =
        enabled ? std::string{"INSERT INTO rbac_store.rbac_meta (key, value) VALUES "
                              "('rbac_enabled', '"} +
                      (*enabled ? "true" : "false") +
                      "') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
                : std::string{"DELETE FROM rbac_store.rbac_meta WHERE key = 'rbac_enabled'"};
    yuzu::server::pg::PgResult put{PQexec(c.get(), flag.c_str())};
    REQUIRE(put.ok());
    yuzu::server::pg::PgResult gen{
        PQexec(c.get(), "UPDATE rbac_store.rbac_meta SET value = (value::bigint + 5)::text "
                        "WHERE key = 'write_generation'")};
    REQUIRE(gen.ok());
}

// One statement on the test database, outside the store under test (no generation moves).
void run_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(c.get(), sql.c_str())};
    REQUIRE(r.ok());
}

} // namespace

TEST_CASE("submitter authority reads: RBAC off, a demoted admin with a leftover Administrator "
          "grant is denied",
          "[pg][auth_db][outbound_authority_reads]") {
    Fx f;
    f.seed("keeper", Role::admin); // so the last-administrator guard lets the demotion through
    f.seed("demoted", Role::admin);
    f.grant("demoted");
    REQUIRE(f.verdict("demoted") == V::Permitted); // the starting point: admin and granted

    // The guarded production path changes the role column only; the grant row stays.
    REQUIRE(f.mgr.update_role_checked("demoted", Role::user) == UpdateRoleOutcome::Updated);
    REQUIRE(f.mgr.holds_administrator_grant("demoted") == std::optional<bool>{true});
    REQUIRE(f.mgr.holds_local_admin_role("demoted") == std::optional<bool>{false});

    CHECK(f.verdict("demoted") == V::Denied);
}

TEST_CASE("submitter authority reads: RBAC off, a promoted admin with no grant row is permitted",
          "[pg][auth_db][outbound_authority_reads]") {
    Fx f;
    f.seed("keeper", Role::admin);
    f.seed("promoted", Role::user);
    REQUIRE(f.verdict("promoted") == V::Denied); // a plain user

    REQUIRE(f.mgr.update_role_checked("promoted", Role::admin) == UpdateRoleOutcome::Updated);
    REQUIRE(f.mgr.holds_administrator_grant("promoted") == std::optional<bool>{false});
    REQUIRE(f.mgr.holds_local_admin_role("promoted") == std::optional<bool>{true});

    CHECK(f.verdict("promoted") == V::Permitted);
}

TEST_CASE("submitter authority reads: RBAC off, a deactivated admin is denied",
          "[pg][auth_db][outbound_authority_reads]") {
    Fx f;
    f.seed("keeper", Role::admin);
    f.seed("gone", Role::admin);
    f.grant("gone");
    REQUIRE(f.verdict("gone") == V::Permitted);

    REQUIRE(f.mgr.remove_user_checked("gone") == RemoveUserOutcome::Removed);
    // The grant row survives the deactivation.
    REQUIRE(f.mgr.holds_administrator_grant("gone") == std::optional<bool>{true});
    REQUIRE(f.mgr.account_is_active("gone") == std::optional<bool>{false});

    CHECK(f.verdict("gone") == V::Denied);
    // An account that never existed is denied the same way.
    CHECK(f.verdict("nobody") == V::Denied);
}

TEST_CASE("submitter authority reads: RBAC enforced, OutboundRequest:Execute decides and the role "
          "column is ignored",
          "[pg][auth_db][outbound_authority_reads]") {
    Fx f;
    f.seed("keeper", Role::admin);
    f.grant("keeper"); // the enable-direction guard needs an authenticatable Administrator
    f.seed("granted_user", Role::user); // role column user, Administrator grant
    f.grant("granted_user");
    f.seed("column_admin", Role::admin); // role column admin, no grant
    REQUIRE(f.rbac.set_rbac_enabled(true).has_value());
    f.mode = RbacEnforcement::Enforced;

    CHECK(f.verdict("granted_user") == V::Permitted);
    CHECK(f.verdict("column_admin") == V::Denied);

    // The same two accounts with enforcement off answer the other way round.
    f.mode = RbacEnforcement::Off;
    CHECK(f.verdict("granted_user") == V::Denied);
    CHECK(f.verdict("column_admin") == V::Permitted);
}

TEST_CASE("submitter authority reads: RBAC enforced, a grant held through a group permits the "
          "member and not an account outside the group",
          "[pg][auth_db][outbound_authority_reads]") {
    Fx f;
    f.seed("keeper", Role::admin);
    f.grant("keeper"); // the enable-direction guard needs an authenticatable Administrator
    f.seed("group_member", Role::user);
    f.seed("outsider", Role::user);
    REQUIRE(f.rbac.create_group({"senders", "", "local", "", 0}).has_value());
    REQUIRE(f.rbac.add_group_member("senders", "group_member").has_value());
    REQUIRE(f.rbac.assign_role({"group", "senders", "Administrator"}).has_value());
    REQUIRE(f.rbac.set_rbac_enabled(true).has_value());
    f.mode = RbacEnforcement::Enforced;

    CHECK(f.verdict("group_member") == V::Permitted);
    CHECK(f.verdict("outsider") == V::Denied);
}

TEST_CASE("submitter authority reads: RBAC enforced on a view this server cannot confirm, a "
          "missing grant holds the request instead of ending it",
          "[pg][auth_db][outbound_authority_reads][unconfirmed_view]") {
    Fx f;
    f.seed("keeper", Role::admin);
    f.grant("keeper");
    f.seed("column_admin", Role::admin); // a local administrator with no grant row
    f.seed("granted_user", Role::user);
    f.grant("granted_user");
    REQUIRE(f.rbac.set_rbac_enabled(true).has_value());
    f.mode = RbacEnforcement::Enforced;

    // A confirmed view: the missing grant ends the request, a found grant sends it.
    REQUIRE_FALSE(f.rbac.rbac_enabled_view_degraded());
    CHECK(f.verdict("column_admin") == V::Denied);
    CHECK(f.verdict("granted_user") == V::Permitted);

    SECTION("RBAC was turned off elsewhere and this server's cached \"on\" has aged: Unknown, "
            "then permitted once the sender reads the off state") {
        change_flag_elsewhere(f.db.dsn(), false);
        f.rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
        REQUIRE(f.rbac.enforcement_view().enabled);
        REQUIRE(f.rbac.enforcement_view().stale);
        // The sender still reads Enforced (the state its own enforcement read gave). The grant
        // read is one statement that also reads the stored setting: RBAC is off there, so a
        // missing grant is not a refusal.
        CHECK(f.verdict("column_admin") == V::Unknown);
        // The next evaluation of the held request reads the off state: the local admin role
        // decides, and this account is an administrator.
        f.mode = RbacEnforcement::Off;
        CHECK(f.verdict("column_admin") == V::Permitted);
    }

    SECTION("RBAC is turned off and the grant removed after the sender's enforcement read, with "
            "this server's view fresh and on: Unknown, never Denied") {
        const std::string dsn = f.db.dsn();
        int hook_runs = 0;
        f.rbac.set_confirmed_check_hook_for_test([&] {
            ++hook_runs;
            run_sql(dsn, "UPDATE rbac_store.rbac_meta SET value = 'false' WHERE key = "
                         "'rbac_enabled'");
            run_sql(dsn, "DELETE FROM rbac_store.principal_roles WHERE principal_id = "
                         "'granted_user'");
        });
        CHECK(f.verdict("granted_user") == V::Unknown);
        CHECK(hook_runs == 1);
        CHECK_FALSE(f.rbac.rbac_enabled_view_degraded()); // the cached view was never told
    }

    SECTION("the flag cannot be read: a missing grant is Unknown, a found grant still permits") {
        change_flag_elsewhere(f.db.dsn(), std::nullopt);
        f.rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
        REQUIRE(f.rbac.enforcement_view().stale);
        CHECK(f.verdict("column_admin") == V::Unknown);
        CHECK(f.verdict("granted_user") == V::Permitted);
        REQUIRE(f.rbac.rbac_enabled_view_degraded());
    }
}
