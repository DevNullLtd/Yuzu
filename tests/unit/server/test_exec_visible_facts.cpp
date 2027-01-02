/**
 * test_exec_visible_facts.cpp - the store reads behind a session's Execution:Execute visible set
 * (exec_visible_facts.hpp): gather_exec_visible and exec_visible_reads_available, which
 * ServerImpl::derive_exec_visible and its availability probe forward to.
 *
 * [pg] cases: the real AuthDB, ScimStore, RbacStore, ManagementGroupStore and TagStore on one
 * database. A failed read is injected by renaming its table.
 */

#include "exec_visible_facts.hpp"
#include "management_group_store.hpp"
#include "oidc_principal.hpp"
#include "rbac_store.hpp"
#include "tag_store.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/scim_store.hpp>

#include "../test_helpers.hpp"
#include "test_auth_db_rbac_pg_template.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_set>

using namespace yuzu::server;
using authz::VisibleSet;
using yuzu::server::pg::PgPool;

namespace {

using Set = std::unordered_set<std::string>;

constexpr const char* kPassword = "correct-horse-battery-staple";
constexpr const char* kIss = "https://idp.example.com/";
constexpr const char* kEngine = "engine:vuln";

yuzu::test::PgTestTemplate exec_visible_tpl{
    "execvisible", [](const std::string& dsn) {
        yuzu::test::detail::setup_auth_db_rbac_pg_template(dsn);
        PgPool pool{{.conninfo = dsn, .size = 1}};
        ScimStore scim{pool};
        ManagementGroupStore mgmt{pool};
        TagStore tags{pool};
        if (!scim.is_open() || !mgmt.is_open() || !tags.is_open())
            throw std::runtime_error("exec visible template: a store failed to migrate");
    }};

/// Group P holds agent-p and agent-other, group S holds agent-s. The service "printers" tags
/// agent-p and agent-s; agent-other carries another service. Role Exec allows Execution:Execute.
struct Rig {
    yuzu::MetricsRegistry metrics; // before the stores that keep a pointer to it
    yuzu::test::AuthDbPg db{0, false, &exec_visible_tpl};
    RbacStore rbac{db.pool()};
    ManagementGroupStore mgmt{db.pool()};
    ScimStore scim{db.pool()};
    TagStore tags{db.pool()};
    auth::AuthManager auth_mgr{};
    std::string gP, gS;

    Rig() {
        REQUIRE(rbac.is_open());
        REQUIRE(mgmt.is_open());
        REQUIRE(scim.is_open());
        REQUIRE(tags.is_open());
        auth_mgr.set_auth_db(db.get());
        auth_mgr.set_rbac_store(&rbac); // the production deactivation path needs the guard
        rbac.set_rbac_enabled(true);

        REQUIRE(rbac.create_role({"Exec", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"Exec", "Execution", "Execute", "allow"}).has_value());

        gP = make_group("P");
        gS = make_group("S");
        REQUIRE(mgmt.add_member(gP, "agent-p").has_value());
        REQUIRE(mgmt.add_member(gP, "agent-other").has_value());
        REQUIRE(mgmt.add_member(gS, "agent-s").has_value());
        REQUIRE(tags.set_tag("agent-p", "service", "printers").has_value());
        REQUIRE(tags.set_tag("agent-s", "service", "printers").has_value());
        REQUIRE(tags.set_tag("agent-other", "service", "scanners").has_value());
    }

    std::string make_group(const std::string& name) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    void account(const std::string& name) {
        REQUIRE(auth_mgr.upsert_user(name, kPassword, auth::Role::user));
    }
    void grant(const std::string& user) {
        REQUIRE(rbac.assign_role({"user", user, "Exec"}).has_value());
    }
    void group_grant(const std::string& group, const std::string& user) {
        REQUIRE(mgmt.assign_role({group, "user", user, "Exec"}).has_value());
    }

    void sql(const std::string& statement) {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), statement.c_str())};
        REQUIRE(r.ok());
    }

    authz::ExecVisibleSources sources() {
        return {.auth_mgr = auth_mgr,
                .scim = &scim,
                .rbac = &rbac,
                .mgmt = &mgmt,
                .tags = &tags,
                .metrics = &metrics};
    }
    VisibleSet visible(const auth::Session& s) { return authz::gather_exec_visible(s, sources()); }
    bool available(const auth::Session& s) {
        return authz::exec_visible_reads_available(s, sources());
    }
    double minter_reach_refused(const char* reason) {
        return metrics.counter("yuzu_auth_service_token_minter_reach_refused_total", {{"reason", reason}})
            .value();
    }
    double tag_degraded() {
        return metrics
            .counter("yuzu_server_tag_store_degraded_total", {{"path", "derive_exec_visible"}})
            .value();
    }
};

/// A session of `name`; `service` non-empty makes it a service-scoped token session.
auth::Session session(const std::string& name, const std::string& service = {}) {
    auth::Session s;
    s.username = name;
    s.role = auth::Role::user;
    s.token_scope_service = service;
    return s;
}

auth::Session token(const std::string& minter) {
    return session(minter, "printers");
}

auth::Session engine_session() {
    auto s = session(kEngine);
    s.principal_kind = "engine";
    return s;
}

void elevate(auth::Session& s) {
    s.elevated_until = std::chrono::system_clock::now() + std::chrono::minutes(5);
    s.steady_elevated_until = std::chrono::steady_clock::now() + std::chrono::minutes(5);
    REQUIRE(auth::is_elevated(s));
}

/// Present and equal to `want`: a `nullopt` (unfiltered) never passes.
void require_confined(const VisibleSet& got, const Set& want) {
    REQUIRE(got.has_value());
    CHECK(*got == want);
}

} // namespace

TEST_CASE("exec visible facts: a service-scoped token reaches its tagged devices only as far as "
          "its minting account can execute now",
          "[pg][authz][service_scope][minter][exec_visible]") {
    Rig r;
    r.account("minter");
    const auto t = token("minter");

    SECTION("a fleet-wide grant: the whole tagged set, nothing outside it") {
        r.grant("minter");
        require_confined(r.visible(t), {"agent-p", "agent-s"});
        CHECK(r.minter_reach_refused("account_inactive") == 0.0);
        CHECK(r.minter_reach_refused("read_degraded") == 0.0);
        CHECK(r.available(t));
    }
    SECTION("a management-group grant: the tagged devices of that group") {
        r.group_grant(r.gP, "minter");
        require_confined(r.visible(t), {"agent-p"});
        CHECK(r.available(t));
    }
    SECTION("no grant: nothing, and that is a definite answer") {
        require_confined(r.visible(t), {});
        CHECK(r.available(t));
    }
    SECTION("a removed account whose grant survives: nothing, a definite answer") {
        r.grant("minter");
        REQUIRE(r.auth_mgr.remove_user_checked("minter") == auth::RemoveUserOutcome::Removed);
        REQUIRE(r.rbac.check_permission("minter", "Execution", "Execute"));
        REQUIRE(r.minter_reach_refused("account_inactive") == 0.0);
        require_confined(r.visible(t), {});
        CHECK(r.minter_reach_refused("account_inactive") == 1.0); // counted, no route answer of its own
        CHECK(r.minter_reach_refused("read_degraded") == 0.0);
        CHECK(r.available(t));
    }
    SECTION("the minting account cannot be read: nothing, reported unavailable") {
        r.grant("minter");
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        REQUIRE(r.minter_reach_refused("read_degraded") == 0.0);
        require_confined(r.visible(t), {});
        CHECK(r.minter_reach_refused("read_degraded") == 1.0);
        CHECK(r.minter_reach_refused("account_inactive") == 0.0);
        CHECK_FALSE(r.available(t));
    }
    SECTION("the service tags cannot be read: nothing, counted, reported unavailable") {
        r.grant("minter");
        REQUIRE(r.tag_degraded() == 0.0);
        r.sql("ALTER TABLE tag_store.tags RENAME TO tags_gone");
        require_confined(r.visible(t), {});
        CHECK(r.tag_degraded() == 1.0);
        CHECK_FALSE(r.available(t));
    }
    SECTION("the fleet-wide grants cannot be read: nothing, reported unavailable") {
        r.grant("minter");
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        require_confined(r.visible(t), {});
        CHECK_FALSE(r.available(t));
    }
    SECTION("the group grants cannot be read: nothing, reported unavailable") {
        r.group_grant(r.gP, "minter");
        r.sql("ALTER TABLE management_group_store.management_group_roles "
              "RENAME TO management_group_roles_gone");
        require_confined(r.visible(t), {});
        CHECK_FALSE(r.available(t));
    }
    SECTION("no tag store: nothing, reported unavailable") {
        r.grant("minter");
        auto src = r.sources();
        src.tags = nullptr;
        require_confined(authz::gather_exec_visible(t, src), {});
        CHECK_FALSE(authz::exec_visible_reads_available(t, src));
    }
    SECTION("no RBAC store: nothing, reported unavailable") {
        r.grant("minter");
        auto src = r.sources();
        src.rbac = nullptr;
        require_confined(authz::gather_exec_visible(t, src), {});
        CHECK_FALSE(authz::exec_visible_reads_available(t, src));
    }
    SECTION("RBAC off: a service-scoped token reaches nothing") {
        r.grant("minter");
        r.rbac.set_rbac_enabled(false);
        require_confined(r.visible(t), {});
        CHECK(r.available(t));
    }
    SECTION("JIT elevation never widens a service-scoped token") {
        auto elevated = t;
        elevate(elevated);
        require_confined(r.visible(elevated), {});
        CHECK(r.available(elevated));
    }
}

TEST_CASE("exec visible facts: an SSO minter follows its SCIM record",
          "[pg][authz][service_scope][minter][exec_visible]") {
    Rig r;
    const std::string sso = oidc::oidc_principal_id(kIss, "sub-1");
    // The row a real SSO sign-in writes: an SSO minter needs an active account row as well.
    REQUIRE(r.db.get()->upsert_sso_identity(sso, kIss, "sub-1", "Display", "oidc").has_value());
    r.grant(sso);
    const auto t = token(sso);
    auto resource = r.scim.create_resource("sso-user", "ext-1");
    REQUIRE(resource);
    REQUIRE(r.scim.upsert_link(kIss, "sub-1", resource->scim_id));
    require_confined(r.visible(t), {"agent-p", "agent-s"});

    REQUIRE(r.scim.set_active(resource->scim_id, false));
    require_confined(r.visible(t), {});
    CHECK(r.available(t));

    // The server passes no SCIM store when SCIM is not enabled, and the record is then not read.
    auto src = r.sources();
    src.scim = nullptr;
    require_confined(authz::gather_exec_visible(t, src), {"agent-p", "agent-s"});
}

TEST_CASE("exec visible facts: sessions that are not service-scoped follow their grants, "
          "without an account read",
          "[pg][authz][service_scope][minter][exec_visible]") {
    Rig r;
    const auto s = session("operator");

    SECTION("a fleet-wide grant: unfiltered") {
        r.grant("operator");
        CHECK_FALSE(r.visible(s).has_value());
        CHECK(r.available(s));
    }
    SECTION("a management-group grant: that group's devices, whatever their tags") {
        r.group_grant(r.gP, "operator");
        require_confined(r.visible(s), {"agent-p", "agent-other"});
        CHECK(r.available(s));
    }
    SECTION("no grant: nothing") {
        require_confined(r.visible(s), {});
        CHECK(r.available(s));
    }
    SECTION("unreadable account and tag tables change nothing") {
        r.group_grant(r.gP, "operator");
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        r.sql("ALTER TABLE tag_store.tags RENAME TO tags_gone");
        require_confined(r.visible(s), {"agent-p", "agent-other"});
        CHECK(r.available(s));
        CHECK(r.tag_degraded() == 0.0);
    }
    SECTION("RBAC off: unfiltered") {
        r.rbac.set_rbac_enabled(false);
        CHECK_FALSE(r.visible(s).has_value());
        CHECK(r.available(s));
    }
    SECTION("JIT elevation: unfiltered without a grant") {
        auto elevated = s;
        elevate(elevated);
        CHECK_FALSE(r.visible(elevated).has_value());
        CHECK(r.available(elevated));
    }
}

TEST_CASE("exec visible facts: the gathering reports a failed read of its own, apart from a "
          "caller that sees nothing",
          "[pg][authz][exec_visible]") {
    Rig r;
    const auto s = session("operator");
    bool failed = false;
    const auto gather = [&](const auth::Session& who) {
        return authz::gather_exec_visible(who, r.sources(), &failed);
    };

    SECTION("answered reads are not reported, a definite none included") {
        failed = true;
        require_confined(gather(s), {});
        CHECK_FALSE(failed);
        r.group_grant(r.gP, "operator");
        require_confined(gather(s), {"agent-p", "agent-other"});
        CHECK_FALSE(failed);
        r.grant("operator");
        CHECK_FALSE(gather(s).has_value());
        CHECK_FALSE(failed);
    }
    SECTION("a fleet-wide grant that cannot be read: nothing, reported") {
        r.grant("operator");
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        require_confined(gather(s), {});
        CHECK(failed);
    }
    SECTION("group grants that cannot be read: nothing, reported") {
        r.group_grant(r.gP, "operator");
        r.sql("ALTER TABLE management_group_store.management_group_roles "
              "RENAME TO management_group_roles_gone");
        require_confined(gather(s), {});
        CHECK(failed);
    }
    SECTION("RBAC off decides without the grant reads: not reported") {
        r.rbac.set_rbac_enabled(false);
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        CHECK_FALSE(gather(s).has_value());
        CHECK_FALSE(failed);
    }
    SECTION("a service-scoped token: an unreadable tag store is reported") {
        r.account("operator");
        r.grant("operator");
        require_confined(gather(token("operator")), {"agent-p", "agent-s"});
        CHECK_FALSE(failed);
        r.sql("ALTER TABLE tag_store.tags RENAME TO tags_gone");
        require_confined(gather(token("operator")), {});
        CHECK(failed);
    }
    SECTION("no RBAC store: nothing, reported") {
        auto src = r.sources();
        src.rbac = nullptr;
        require_confined(authz::gather_exec_visible(s, src, &failed), {});
        CHECK(failed);
    }
}

TEST_CASE("exec visible facts: an engine principal reaches only what RBAC grants it",
          "[pg][authz][service_scope][minter][exec_visible]") {
    Rig r;
    const auto e = engine_session();
    REQUIRE(e.is_engine());

    SECTION("no grant: nothing") {
        require_confined(r.visible(e), {});
        CHECK(r.available(e));
    }
    SECTION("a fleet-wide grant: unfiltered, and nothing with RBAC off") {
        REQUIRE(r.rbac.assign_role({"engine", kEngine, "Exec"}).has_value());
        CHECK_FALSE(r.visible(e).has_value());
        CHECK(r.available(e));

        r.rbac.set_rbac_enabled(false);
        require_confined(r.visible(e), {});
    }
    SECTION("an engine credential carrying a service scope reaches nothing") {
        REQUIRE(r.rbac.assign_role({"engine", kEngine, "Exec"}).has_value());
        auto scoped = e;
        scoped.token_scope_service = "printers";
        require_confined(r.visible(scoped), {});
    }
}
