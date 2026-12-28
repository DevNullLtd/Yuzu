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

#include "rbac_store.hpp"
#include "session_store.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp" // clone already carries the rbac_store schema

#include <catch2/catch_test_macros.hpp>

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
