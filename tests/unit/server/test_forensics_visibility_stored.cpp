// resolve_forensics_visible_stored: who may read Forensics-tier rows when all the server holds is a
// stored username (no request, no session). A background job asks it for its creator, so every
// branch must stay tri-state: Granted, Denied (present-empty) or Unknown. A Denied is never
// counted; every Unknown moves yuzu_server_forensics_tier_withheld_total once.

#include "authz_topology_floor.hpp"
#include "forensics_visibility_stored.hpp"
#include "management_group_store.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <expected>
#include <stdexcept>
#include <string>
#include <type_traits>

using yuzu::server::ArmingResult;
using yuzu::server::ForensicsUnknown;
using yuzu::server::ForensicsVisibility;
using yuzu::server::LegacyAdminFn;
using yuzu::server::ManagementGroup;
using yuzu::server::ManagementGroupStore;
using yuzu::server::RbacStore;
using yuzu::server::resolve_forensics_visible_stored;

// No httplib::Request: the whole point of the twin.
static_assert(std::is_same_v<decltype(&resolve_forensics_visible_stored),
                             ForensicsVisibility (*)(const RbacStore*, yuzu::MetricsRegistry*,
                                                     const std::string&, const LegacyAdminFn&)>);

namespace {

yuzu::test::PgTestTemplate forensics_vis_stored_tpl{
    "forensicsvisstored", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore rbac{pool};
        ManagementGroupStore mgmt{pool};
        if (!rbac.is_open() || !mgmt.is_open())
            throw std::runtime_error("forensics visibility stored template: failed to migrate");
    }};

bool is_granted(const ForensicsVisibility& r) { return r.has_value() && !r->has_value(); }
bool is_denied(const ForensicsVisibility& r) {
    return r.has_value() && r->has_value() && (*r)->empty();
}
bool is_unknown(const ForensicsVisibility& r, ForensicsUnknown why) {
    return !r.has_value() && r.error() == why;
}
double withheld(yuzu::MetricsRegistry& metrics, const char* reason) {
    return metrics.counter(yuzu::server::kForensicsTierWithheldMetric, {{"reason", reason}})
        .value();
}

/// A legacy_admin that answers `answer` and counts how often it was asked.
LegacyAdminFn counting_admin(int& calls, ArmingResult answer) {
    return [&calls, answer] {
        ++calls;
        return answer;
    };
}

} // namespace

TEST_CASE("forensics visibility stored: empty username is Denied, no store is Unknown",
          "[forensics_visibility_stored]") {
    yuzu::MetricsRegistry metrics;
    int calls = 0;
    const auto admin = counting_admin(calls, true);

    CHECK(is_denied(resolve_forensics_visible_stored(nullptr, &metrics, "", admin)));
    CHECK(withheld(metrics, "unwired") == 0.0);

    CHECK(is_unknown(resolve_forensics_visible_stored(nullptr, &metrics, "alice", admin),
                     ForensicsUnknown::Unwired));
    CHECK(withheld(metrics, "unwired") == 1.0);

    // A socket directory that does not exist: the connect fails at once, with no network.
    yuzu::server::pg::PgPool bad_pool{
        {.conninfo = "host=/nonexistent/yuzu_test_no_such_dir port=1 connect_timeout=1",
         .size = 1}};
    const RbacStore closed{bad_pool};
    REQUIRE_FALSE(closed.is_open());
    CHECK(is_unknown(resolve_forensics_visible_stored(&closed, &metrics, "alice", admin),
                     ForensicsUnknown::RbacUnavailable));
    CHECK(withheld(metrics, "rbac_unavailable") == 1.0);
    CHECK(calls == 0);

    // The metrics registry is optional.
    CHECK(is_unknown(resolve_forensics_visible_stored(nullptr, nullptr, "alice", admin),
                     ForensicsUnknown::Unwired));
}

TEST_CASE("forensics visibility stored: RBAC enforced takes only a global Forensics:Read",
          "[pg][forensics_visibility_stored]") {
    YUZU_REQUIRE_PG_DB_TPL(db_fx, forensics_vis_stored_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db_fx.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());
    ManagementGroupStore mgmt{pool};
    REQUIRE(mgmt.is_open());
    REQUIRE(rbac.set_rbac_enabled(true).has_value());

    REQUIRE(rbac.assign_role({"user", "adm", "Administrator"}).has_value());
    REQUIRE(rbac.assign_role({"user", "ana", "ForensicsAnalyst"}).has_value());
    REQUIRE(rbac.assign_role({"user", "ops", "Operator"}).has_value());
    REQUIRE(rbac.assign_role({"user", "vic", "Viewer"}).has_value());

    const auto group = mgmt.create_group(
        ManagementGroup{.name = "forensics-scope", .membership_type = "static"});
    REQUIRE(group.has_value());
    REQUIRE(mgmt.add_member(*group, "agent-1").has_value());
    // A custom role carries the pair: the store refuses the built-in Forensics roles at group
    // scope (#7858), and this case is about what the resolver does with a scoped grant that counts.
    REQUIRE(rbac.create_role({"ForensicsScoped", "", false, 0}).has_value());
    REQUIRE(rbac.set_permission({"ForensicsScoped", "Forensics", "Read", "allow"}).has_value());
    REQUIRE(mgmt.assign_role({*group, "user", "scoped", "ForensicsScoped"}).has_value());
    // The scoped grant is real: only the stored-row resolver ignores it.
    REQUIRE(rbac.check_scoped_permission("scoped", "Forensics", "Read", "agent-1", &mgmt));

    yuzu::MetricsRegistry metrics;
    int calls = 0;
    // Answers "admin" to show that enforced RBAC never consults the legacy role.
    const auto admin = counting_admin(calls, true);
    const auto ask = [&](const char* who) {
        return resolve_forensics_visible_stored(&rbac, &metrics, who, admin);
    };

    CHECK(is_granted(ask("adm")));
    CHECK(is_granted(ask("ana")));
    CHECK(is_denied(ask("ops")));
    CHECK(is_denied(ask("vic")));
    CHECK(is_denied(ask("legacy-admin-without-a-role")));
    CHECK(is_denied(ask("scoped")));
    CHECK(calls == 0);
    CHECK(withheld(metrics, "rbac_unavailable") == 0.0);
    CHECK(withheld(metrics, "unwired") == 0.0);
}

TEST_CASE("forensics visibility stored: a failed permission read is Unknown and counted once",
          "[pg][forensics_visibility_stored]") {
    YUZU_REQUIRE_PG_DB_TPL(db_fx, forensics_vis_stored_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db_fx.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(rbac.set_rbac_enabled(true).has_value());
    REQUIRE(rbac.assign_role({"user", "ana", "ForensicsAnalyst"}).has_value());

    // Drop the permission table out from under the live store (before any cached verdict).
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(db_fx.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult d{
            PQexec(conn.get(), "DROP TABLE rbac_store.role_permissions CASCADE")};
        REQUIRE(d.ok());
    }

    yuzu::MetricsRegistry metrics;
    CHECK(is_unknown(resolve_forensics_visible_stored(&rbac, &metrics, "ana", {}),
                     ForensicsUnknown::RbacUnavailable));
    CHECK(withheld(metrics, "rbac_unavailable") == 1.0);
}

TEST_CASE("forensics visibility stored: RBAC off keeps the administrator-only floor",
          "[pg][forensics_visibility_stored]") {
    // The RBAC-off branch IS the topology floor: if Forensics:Read ever leaves it, this branch
    // must be decided again.
    REQUIRE(yuzu::server::topology_floor_applies("Forensics", "Read"));

    YUZU_REQUIRE_PG_DB_TPL(db_fx, forensics_vis_stored_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db_fx.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(rbac.set_rbac_enabled(false).has_value());
    REQUIRE_FALSE(yuzu::server::rbac_enforcement_in_effect(&rbac));
    // An RBAC role grant does nothing while enforcement is off.
    REQUIRE(rbac.assign_role({"user", "ana", "ForensicsAnalyst"}).has_value());

    yuzu::MetricsRegistry metrics;
    const auto ask = [&](const char* who, const LegacyAdminFn& fn) {
        return resolve_forensics_visible_stored(&rbac, &metrics, who, fn);
    };

    int calls = 0;
    const auto admin = counting_admin(calls, true);
    CHECK(is_granted(ask("root", admin)));
    // Read every time, never cached.
    CHECK(is_granted(ask("root", admin)));
    CHECK(calls == 2);

    CHECK(is_denied(ask("ana", counting_admin(calls, false))));
    CHECK(is_denied(ask("ana", {})));

    int engine_calls = 0;
    CHECK(is_denied(ask("engine:nvd", counting_admin(engine_calls, true))));
    CHECK(engine_calls == 0);
    CHECK(withheld(metrics, "rbac_unavailable") == 0.0);

    CHECK(is_unknown(ask("root", counting_admin(calls, std::unexpected(std::string("auth store")))),
                     ForensicsUnknown::RbacUnavailable));
    CHECK(withheld(metrics, "rbac_unavailable") == 1.0);
    CHECK(withheld(metrics, "unwired") == 0.0);
}
