/**
 * test_authz_topology_floor.cpp — coverage for the #2376 "topology floor":
 * a fresh install runs with RBAC OFF, and with RBAC off
 * `AuthRoutes::require_permission`/`require_scoped_permission` fall through
 * to a legacy branch that allows every `Read` to any authenticated
 * non-engine session. That legacy rule handed a plain `user` fleet-wide read
 * of the authorization TOPOLOGY itself — the access-review export (SOC 2
 * CC6.2 evidence), the RBAC role graph, and the engine-principal grant
 * graph. `authz_topology_floor.hpp`'s `kTopologyFloor` set closes exactly
 * that gap, and ONLY inside the RBAC-off legacy fallback — it must never run
 * ahead of (or instead of) a live RBAC grant, or it destroys the very
 * `Reviewer`/`AccessReview:Read` carve-out #2324 cut the securable for.
 *
 * See `server/core/src/authz_topology_floor.hpp` for the full rationale and
 * `server/core/src/auth_routes.cpp`'s two (require_permission/
 * require_scoped_permission) legacy-branch call sites.
 */

#include "auth_routes.hpp"
#include "authz_topology_floor.hpp"

#include "api_token_store.hpp"
#include "approval_model.hpp"
#include "approval_probe_mapping.hpp"
#include "approval_routes.hpp"
#include "audit_store.hpp"
#include "dashboard_api_routes.hpp"
#include "engine_principal_store.hpp"
#include "forensics_visibility.hpp"
#include "instruction_authority.hpp"
#include "management_group_store.hpp"
#include "mcp_server.hpp"
#include "oidc_provider.hpp"
#include "rbac_store.hpp"
#include "rest_api_v1.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg
#include "test_approval_manager_pg_helper.hpp" // ApprovalManagerPg (read-tier surfaces, #4654)
#include "test_forensics_tier_fixture.hpp" // forensics_plugin_set (the catalogue-derived set)
#include "test_mgmt_group_pg_helper.hpp" // ManagementGroupStorePg
#include "test_rbac_store_pg_helper.hpp" // PG-backed RbacStore (ADR-0041)
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <httplib.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <memory>
#include <set>
#include <thread>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;

namespace {

// The conninfo of an RbacStore that is NOT open: its connect fails at once (a Unix-domain socket
// in a directory that does not exist, ENOENT, no network round trip), so the store's first lease
// is empty and it reports !is_open(), which is all these cases need. The former unroutable
// "host=192.0.2.1 port=1 connect_timeout=1" reached the same state only after libpq's 2 s
// connect_timeout floor, paid once per store.
constexpr const char* kUnopenableConninfo =
    "host=/nonexistent/yuzu_test_no_such_dir port=1 connect_timeout=1";

// AuditStore migrated to Postgres (ADR-0006) — mirrors
// test_auth_routes_hardened.cpp's HardenedHarness: a template-cloned
// ephemeral database + pool, cached once and cloned per fixture
// construction (12 TEST_CASEs below construct FloorFixture, so re-migrating
// from scratch each time would be wasteful). SKIPs the enclosing TEST_CASE
// when YUZU_TEST_POSTGRES_DSN is unset, FAILs when set but broken.
yuzu::test::PgTestTemplate authz_floor_audit_tpl{"authzflooraudit", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::AuditStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("authzflooraudit template: store failed to migrate");
}};

/// Wires a real SQLite-backed RbacStore + Postgres-backed AuditStore (ADR-0040)
/// behind AuthRoutes, so each test only has to mint a cookie session and call
/// require_permission/require_scoped_permission directly — no ApiTokenStore
/// (also PG-backed) or engine-principal machinery needed for the human-session
/// matrix below (`api_token_store=nullptr`; AuthRoutes null-guards it, and
/// resolve_session's cookie branch never touches it — mirrors
/// test_auth_routes_hardened.cpp's HardenedHarness).
struct FloorFixture {
    // RbacStore is a PG store (ADR-0041); the bundle SKIPs the TEST_CASE when
    // YUZU_TEST_POSTGRES_DSN is unset — declared first so that SKIP fires
    // before any other member construction. Every FloorFixture-constructing
    // TEST_CASE carries the `[pg]` tag.
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac_store = *rbac_bundle;
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    std::optional<yuzu::test::PostgresTestDb> audit_db;
    std::optional<yuzu::server::pg::PgPool> audit_pool;
    std::unique_ptr<AuditStore> audit_store;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;

    FloorFixture() {
        REQUIRE(rbac_store.is_open());
        audit_db.emplace(authz_floor_audit_tpl);
        INFO("[FloorFixture] audit db status (blank == ok): " << audit_db->error());
        REQUIRE(audit_db->available());
        audit_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = audit_db->dsn(), .size = 4});
        audit_store = std::make_unique<AuditStore>(*audit_pool);
        REQUIRE(audit_store->is_open());
        auth_mgr.set_metrics_registry(&metrics);
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac_store,
                                          /*api_token_store=*/nullptr, audit_store.get(),
                                          /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
    }

    /// Mint a cookie-authenticated request for a fresh user carrying the
    /// given legacy role. Each call needs a distinct `username` (AuthManager
    /// is keyed by username).
    httplib::Request session_request(const std::string& username, auth::Role role) {
        REQUIRE(auth_mgr.upsert_user(username, "password1234", role));
        auto token = auth_mgr.create_local_session_for_test(username, role, /*mfa_verified=*/true);
        httplib::Request req;
        req.headers.emplace("Cookie", "yuzu_session=" + token);
        return req;
    }

    /// Same as `session_request`, but the returned session carries an active
    /// JIT admin elevation (mirrors the production `/api/v1/elevate` route,
    /// minus the eligibility/MFA-step-up gates that route itself owns —
    /// `elevate_session`'s own contract puts eligibility on the caller).
    httplib::Request elevated_session_request(const std::string& username) {
        REQUIRE(auth_mgr.upsert_user(username, "password1234", auth::Role::user));
        auto token = auth_mgr.create_local_session_for_test(username, auth::Role::user, /*mfa_verified=*/true);
        REQUIRE(auth_mgr.elevate_session(token, std::chrono::seconds(300)).has_value());
        httplib::Request req;
        req.headers.emplace("Cookie", "yuzu_session=" + token);
        return req;
    }
};

/// Literal, INDEPENDENT copy of the documented floored pairs — used by
/// every test below that needs to enumerate "the floored set" for anything
/// other than `topology_floor_applies` itself. Deliberately NOT derived from
/// `kTopologyFloor`: a test that iterates the production array to build its
/// own expectations shrinks in lockstep with an accidentally-shrunk array
/// and silently stops covering the missing entry (a false-green closure —
/// verified: the very failure mode this file's mutation-test evidence
/// exists to rule out). Only the cardinality/membership test above is
/// allowed to reference `kTopologyFloor` directly.
struct FloorPair {
    const char* securable;
    const char* operation;
};
constexpr FloorPair kExpectedFloorPairs[] = {
    {"AccessReview", "Read"},
    {"UserManagement", "Read"},
    {"EnginePrincipal", "Read"},
    // #4028 (api-parity programme #2146) — Settings read-twins.
    {"TlsConfig", "Read"},
    {"PluginSigning", "Read"},
    {"ServerConfig", "Read"},
    {"AnalyticsConfig", "Read"},
    // #4031: Enrollment/OidcConfig moved off admin_fn_ onto perm_fn_ with a
    // freshly-minted Administrator-only securable — floored so RBAC-off
    // doesn't silently widen admin-only to any-authenticated-user.
    {"Enrollment", "Read"},
    {"OidcConfig", "Read"},
    // Wave 7 PR7.2 (app_usage) — see authz_topology_floor.hpp's kTopologyFloor
    // comment for the rationale.
    {"Forensics", "Read"},
    // #5771 — the audit trail (evidence-grade data).
    {"AuditLog", "Read"},
    // ADR-0070 R1 (slice 2b-1a) - registered CRL sources: operator-registered egress targets.
    {"RevocationSource", "Read"},
    // Outbound connections: the list names egress targets.
    {"OutboundConnection", "Read"},
    // Outbound requests: the list names what is sent and for whom.
    {"OutboundRequest", "Read"},
    // Outbound requests of every submitter: a caller holding this reads all rows.
    {"OutboundRequestAll", "Read"},
    // Stored outbound request packs: the versions and bytes the server recorded.
    {"OutboundPack", "Read"},
};

} // namespace

// ── 1. Lock the set ──────────────────────────────────────────────────────

TEST_CASE("topology_floor_applies: exactly the sixteen documented pairs are floored",
          "[authz][floor]") {
    // Positive: the sixteen floored pairs (a change to kTopologyFloor's
    // MEMBERSHIP must break these). #4028 (api-parity programme #2146)
    // added the four Settings read-twin securables to the original three;
    // #4031 added Enrollment/OidcConfig; Wave 7 PR7.2 added Forensics; #5771
    // added AuditLog:Read — see authz_topology_floor.hpp's file-header note
    // on why these PRs extended this floor beyond its original
    // "authorization topology" framing.
    CHECK(topology_floor_applies("AccessReview", "Read"));
    CHECK(topology_floor_applies("UserManagement", "Read"));
    CHECK(topology_floor_applies("EnginePrincipal", "Read"));
    CHECK(topology_floor_applies("TlsConfig", "Read"));
    CHECK(topology_floor_applies("PluginSigning", "Read"));
    CHECK(topology_floor_applies("ServerConfig", "Read"));
    CHECK(topology_floor_applies("AnalyticsConfig", "Read"));
    CHECK(topology_floor_applies("Enrollment", "Read"));
    CHECK(topology_floor_applies("OidcConfig", "Read"));
    CHECK(topology_floor_applies("Forensics", "Read"));
    CHECK(topology_floor_applies("AuditLog", "Read"));
    // ADR-0070 R1: the registered-egress-target class. Read only - Write is admin-only in the
    // legacy branch already.
    CHECK(topology_floor_applies("RevocationSource", "Read"));
    CHECK_FALSE(topology_floor_applies("RevocationSource", "Write"));
    CHECK(topology_floor_applies("OutboundConnection", "Read"));
    CHECK_FALSE(topology_floor_applies("OutboundConnection", "Write"));
    CHECK(topology_floor_applies("OutboundRequest", "Read"));
    CHECK_FALSE(topology_floor_applies("OutboundRequest", "Execute"));
    CHECK_FALSE(topology_floor_applies("OutboundRequest", "Write"));
    CHECK(topology_floor_applies("OutboundRequestAll", "Read"));
    CHECK_FALSE(topology_floor_applies("OutboundRequestAll", "Write"));
    CHECK_FALSE(topology_floor_applies("OutboundRequestAll", "Execute"));
    CHECK(topology_floor_applies("OutboundPack", "Read"));
    CHECK_FALSE(topology_floor_applies("OutboundPack", "Write"));
    CHECK_FALSE(topology_floor_applies("OutboundPack", "Delete"));

    // Negative: a representative spread of pairs that must NOT be floored —
    // proves the set is narrow, not "every Read" or "every op on these
    // securables".
    CHECK_FALSE(topology_floor_applies("Infrastructure", "Read"));
    CHECK_FALSE(topology_floor_applies("Security", "Read"));
    CHECK_FALSE(topology_floor_applies("AccessReview", "Attest"));
    CHECK_FALSE(topology_floor_applies("UserManagement", "Write"));
    CHECK_FALSE(topology_floor_applies("TlsConfig", "Write"));
    CHECK_FALSE(topology_floor_applies("PluginConfig", "Read")); // unrelated securable, not floored
    CHECK_FALSE(topology_floor_applies("Directory", "Read")); // #4031: NOT floored, see PR notes
    CHECK_FALSE(topology_floor_applies("Enrollment", "Write"));
    CHECK_FALSE(topology_floor_applies("Forensics", "Write"));
    CHECK_FALSE(topology_floor_applies("AuditLog", "Write")); // #5771: the READ pair only

    // Cardinality lock: a further pair silently added to kTopologyFloor
    // without updating this file's positive/negative lists must still break
    // this test even though every entry it DOES check still round-trips.
    CHECK(std::size(kTopologyFloor) == 16);
}

// ── 1b. Every floored securable must actually EXIST in the catalogue ─────
//
// The floor matches by STRING and has no compile-time tie to the securable
// names `seed_defaults()` registers (adversarial-review finding F5, Kimi).
// The membership test above pins kTopologyFloor against a hand-copied literal
// list, which catches a typo in ONE of them — but if a securable were renamed
// in rbac_store.cpp and the floor entry updated to match a name that is never
// seeded, both would agree and the floor would silently protect nothing:
// `check_permission` would be asked about a securable the store does not
// recognise, and on an RBAC-off install the legacy branch is what actually
// answers anyway.
//
// This closes that by asserting against the STORE's own registry rather than
// another copy of the same literals.
TEST_CASE("kTopologyFloor: every floored securable is a real, seeded securable type",
          "[authz][floor][pg]") {
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& store = *rbac_bundle;
    REQUIRE(store.is_open());

    const auto types = store.list_securable_types();
    const auto ops = store.list_operations();

    for (const auto& entry : kTopologyFloor) {
        const std::string securable{entry.securable};
        const std::string operation{entry.operation};
        INFO("floored pair " << securable << ":" << operation);
        CHECK(std::find(types.begin(), types.end(), securable) != types.end());
        CHECK(std::find(ops.begin(), ops.end(), operation) != ops.end());
    }
}

// ── 2. RBAC OFF + non-admin → 403 on every floored pair ─────────────────

TEST_CASE("require_permission: RBAC off, non-admin is denied on every floored pair",
          "[pg][authz][floor]") {
    FloorFixture fix;
    auto req = fix.session_request("mallory", auth::Role::user);
    REQUIRE_FALSE(fix.rbac_store.is_rbac_enabled()); // default-off — the hazard scenario

    for (const auto& entry : kExpectedFloorPairs) {
        httplib::Response res;
        INFO("securable=" << entry.securable << " operation=" << entry.operation);
        CHECK_FALSE(fix.ar->require_permission(req, res, entry.securable, entry.operation));
        CHECK(res.status == 403);
    }
}

// ── 3. RBAC OFF + non-admin → allowed on an UNFLOORED Read ──────────────

TEST_CASE("require_permission: RBAC off, non-admin still gets the ordinary legacy Read-allow "
          "on an unfloored securable",
          "[pg][authz][floor]") {
    FloorFixture fix;
    auto req = fix.session_request("frank", auth::Role::user);

    httplib::Response res;
    CHECK(fix.ar->require_permission(req, res, "Infrastructure", "Read"));
}

// ── 4. RBAC OFF + admin → allowed on every floored pair ──────────────────

TEST_CASE("require_permission: RBAC off, admin is allowed on every floored pair",
          "[pg][authz][floor]") {
    FloorFixture fix;
    auto req = fix.session_request("grace", auth::Role::admin);

    for (const auto& entry : kExpectedFloorPairs) {
        httplib::Response res;
        INFO("securable=" << entry.securable << " operation=" << entry.operation);
        CHECK(fix.ar->require_permission(req, res, entry.securable, entry.operation));
    }
}

// ── 5. RBAC ON + a real AccessReview:Read grant → allowed ───────────────
//
// The single most important assertion in this file: #2324 cut the dedicated
// AccessReview securable precisely so a non-admin Reviewer role could be
// seeded with AccessReview:Read. If the floor ever ran ahead of (or instead
// of) the live-RBAC branch, it would silently deny that seeded role and
// destroy the whole reason the securable exists.

TEST_CASE("require_permission: RBAC on, a non-admin with a real AccessReview:Read grant is "
          "allowed — the floor must never run ahead of a live RBAC grant",
          "[pg][authz][floor]") {
    FloorFixture fix;
    REQUIRE(fix.rbac_store.create_role({"ReviewerTest", "d", false, 0}).has_value());
    REQUIRE(fix.rbac_store.set_permission({"ReviewerTest", "AccessReview", "Read", "allow"})
                .has_value());
    REQUIRE(fix.rbac_store.assign_role({"user", "carol", "ReviewerTest"}).has_value());
    fix.rbac_store.set_rbac_enabled(true);

    auto req = fix.session_request("carol", auth::Role::user);
    httplib::Response res;
    CHECK(fix.ar->require_permission(req, res, "AccessReview", "Read"));
}

// ── 6. Same matrix through require_scoped_permission ─────────────────────
//
// No floored pair reaches this branch in production today — it is floored
// defensively so a FUTURE scoped topology read cannot silently bypass the
// floor. This is what stops that regressing.

TEST_CASE("require_scoped_permission: mirrors require_permission's floor (RBAC-off denial + "
          "RBAC-on granted-allow)",
          "[pg][authz][floor]") {
    FloorFixture fix;

    SECTION("RBAC off: non-admin is denied") {
        auto req = fix.session_request("dave", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_scoped_permission(req, res, "AccessReview", "Read", "agent-1"));
        CHECK(res.status == 403);
    }

    SECTION("RBAC on: a real AccessReview:Read grant is allowed") {
        REQUIRE(fix.rbac_store.create_role({"ReviewerTest2", "d", false, 0}).has_value());
        REQUIRE(fix.rbac_store.set_permission({"ReviewerTest2", "AccessReview", "Read", "allow"})
                    .has_value());
        REQUIRE(fix.rbac_store.assign_role({"user", "erin", "ReviewerTest2"}).has_value());
        fix.rbac_store.set_rbac_enabled(true);

        auto req = fix.session_request("erin", auth::Role::user);
        httplib::Response res;
        // A global grant short-circuits check_scoped_permission's step 1
        // (check_permission) regardless of agent_id/mgmt-group wiring — see
        // RbacStore::check_scoped_permission.
        CHECK(fix.ar->require_scoped_permission(req, res, "AccessReview", "Read", "agent-1"));
    }
}

// ── 7. JIT-elevated non-admin → allowed (elevation short-circuits above the floor) ──

TEST_CASE("require_permission: a JIT-elevated non-admin is allowed on every floored pair",
          "[pg][authz][floor]") {
    FloorFixture fix;
    auto req = fix.elevated_session_request("heidi");

    for (const auto& entry : kExpectedFloorPairs) {
        httplib::Response res;
        INFO("securable=" << entry.securable << " operation=" << entry.operation);
        CHECK(fix.ar->require_permission(req, res, entry.securable, entry.operation));
    }
}

// ── 9. Denial side-effects: audit reason + counter ────────────────────────

TEST_CASE("require_permission: a floored denial's audit reason and counter are distinguishable "
          "from an ordinary non-Read denial",
          "[pg][authz][floor]") {
    FloorFixture fix;

    SECTION("floored denial: audit reason starts 'topology floor: ' and the counter increments") {
        auto req = fix.session_request("ivan", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "AccessReview", "Read"));

        auto rows = fix.audit_store->query(AuditQuery{.action = "auth.permission_required", .limit = 1});
        REQUIRE(rows.has_value());
        REQUIRE_FALSE(rows->empty());
        CHECK(rows->front().detail.starts_with("topology floor: "));

        auto& counter = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                            {{"permission", "AccessReview:Read"}});
        CHECK(counter.value() == 1.0);
    }

    SECTION("ordinary non-Read denial: generic reason, counter does NOT bump") {
        auto req = fix.session_request("judy", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "Infrastructure", "Write"));

        auto rows = fix.audit_store->query(AuditQuery{.action = "auth.permission_required", .limit = 1});
        REQUIRE(rows.has_value());
        REQUIRE_FALSE(rows->empty());
        CHECK(rows->front().detail.starts_with("non-admin role denied "));
        CHECK_FALSE(rows->front().detail.starts_with("topology floor: "));

        auto& counter = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                            {{"permission", "Infrastructure:Write"}});
        CHECK(counter.value() == 0.0);
    }
}

// ── 9b. has_permission: the render-time probe (PR #5846 review; #5792) ─────

TEST_CASE("has_permission: gives require_permission's verdict and writes no denial row, while "
          "the gate still does (mutation: drop the probe guard in audit_log and the first "
          "assertion fails)",
          "[pg][authz][probe]") {
    FloorFixture fix;
    const AuditQuery denied_rows{.action = "auth.permission_required", .limit = 10};

    SECTION("a denied probe leaves no auth.permission_required row; the gate leaves one") {
        auto req = fix.session_request("kim", auth::Role::user);
        CHECK_FALSE(fix.ar->has_permission(req, "Infrastructure", "Write"));
        auto after_probe = fix.audit_store->query(denied_rows);
        REQUIRE(after_probe.has_value());
        CHECK(after_probe->empty());

        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "Infrastructure", "Write"));
        auto after_gate = fix.audit_store->query(denied_rows);
        REQUIRE(after_gate.has_value());
        CHECK(after_gate->size() == 1);

        // The suppression does not outlive the probe: a second probe adds nothing and a later
        // gate denial is recorded again.
        CHECK_FALSE(fix.ar->has_permission(req, "Infrastructure", "Write"));
        httplib::Response res2;
        CHECK_FALSE(fix.ar->require_permission(req, res2, "Infrastructure", "Write"));
        auto after_both = fix.audit_store->query(denied_rows);
        REQUIRE(after_both.has_value());
        CHECK(after_both->size() == 2);
    }

    SECTION("the probe answers exactly as the gate does: admit, role denial, floored denial, "
            "elevation") {
        struct Case {
            const char* user;
            auth::Role role;
            const char* securable;
            const char* operation;
            bool elevated;
        };
        const Case cases[] = {
            {"lee", auth::Role::user, "Infrastructure", "Read", false},    // legacy Read allowed
            {"mo", auth::Role::user, "Execution", "Execute", false},       // legacy needs admin
            {"ned", auth::Role::user, "AccessReview", "Read", false},      // topology floor
            {"ola", auth::Role::admin, "Execution", "Execute", false},     // admin
            {"pat", auth::Role::user, "Execution", "Execute", true},       // JIT elevation
        };
        for (const auto& c : cases) {
            INFO(c.user << " " << c.securable << ":" << c.operation);
            auto req = c.elevated ? fix.elevated_session_request(c.user)
                                  : fix.session_request(c.user, c.role);
            httplib::Response res;
            const bool gate = fix.ar->require_permission(req, res, c.securable, c.operation);
            const bool probe = fix.ar->has_permission(req, c.securable, c.operation);
            CHECK(probe == gate);
        }
    }

    SECTION("an unauthenticated request is simply not permitted, and nothing is written") {
        httplib::Request anon;
        CHECK_FALSE(fix.ar->has_permission(anon, "Infrastructure", "Read"));
        auto rows = fix.audit_store->query(denied_rows);
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
    }
}

TEST_CASE("probe_fleet_read / probe_permission: the gate's verdict with no denial row (PR #5859 "
          "review; mutation: drop the AuditProbeScope in either and the row counts fail)",
          "[pg][authz][probe]") {
    FloorFixture fix;
    const AuditQuery fleet_rows{.action = "auth.fleet_read_required", .limit = 10};
    const AuditQuery perm_rows{.action = "auth.permission_required", .limit = 10};

    SECTION("a denied fleet-read probe writes no row; the gate writes one") {
        auto req = fix.session_request("quin", auth::Role::user);
        httplib::Response probe_res;
        // A non-Read operation is the gate's deterministic, audited refusal.
        auto probed = fix.ar->probe_fleet_read(req, probe_res, "Infrastructure", "Write");
        CHECK_FALSE(probed.has_value());
        CHECK(probe_res.status == 403); // the response is still written, for the caller to read
        auto after_probe = fix.audit_store->query(fleet_rows);
        REQUIRE(after_probe.has_value());
        CHECK(after_probe->empty());

        httplib::Response gate_res;
        auto gated = fix.ar->require_fleet_read(req, gate_res, "Infrastructure", "Write");
        CHECK_FALSE(gated.has_value());
        auto after_gate = fix.audit_store->query(fleet_rows);
        REQUIRE(after_gate.has_value());
        CHECK(after_gate->size() == 1);
    }

    SECTION("the probe answers with the gate's own verdict and status (this fixture has no "
            "management-group store, so the fleet gate fails closed for both; the admit path "
            "of the shared decision is covered by the has_permission cases above)") {
        for (auto role : {auth::Role::user, auth::Role::admin}) {
            auto req = fix.session_request(role == auth::Role::admin ? "rae" : "ray", role);
            httplib::Response a, b;
            auto probed = fix.ar->probe_fleet_read(req, a, "Infrastructure", "Read");
            auto gated = fix.ar->require_fleet_read(req, b, "Infrastructure", "Read");
            CHECK(probed.has_value() == gated.has_value());
            CHECK(a.status == b.status);
            if (probed && gated)
                CHECK(probed->visible_for_query() == gated->visible_for_query());
        }
    }

    SECTION("probe_permission keeps the gate's status and writes no row") {
        auto req = fix.session_request("sam", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->probe_permission(req, res, "Execution", "Execute"));
        CHECK(res.status == 403);
        auto rows = fix.audit_store->query(perm_rows);
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
    }
}

TEST_CASE("probe_permission / probe_fleet_read: a token caller keeps its denial row while a cookie "
          "sign-in does not (mutation: drop the denial_row_may_be_withheld check in audit_log)",
          "[pg][authz][probe]") {
    FloorFixture fix;
    yuzu::server::ApiTokenStore tokens{*fix.audit_pool};
    REQUIRE(tokens.is_open());
    REQUIRE(fix.auth_mgr.upsert_user("tess", "password1234", auth::Role::user));
    const auto expiry = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count() +
                        3600;
    auto raw = tokens.create_token("probe-token", "tess", expiry);
    REQUIRE(raw.has_value());
    AuthRoutes ar(fix.cfg, fix.auth_mgr, &fix.rbac_store, &tokens, fix.audit_store.get(),
                  /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr, /*analytics_store=*/nullptr,
                  fix.oidc_mu, fix.oidc_provider);
    const AuditQuery perm_rows{.action = "auth.permission_required", .limit = 20};
    const AuditQuery fleet_rows{.action = "auth.fleet_read_required", .limit = 20};
    auto count = [&](const AuditQuery& q) {
        auto r = fix.audit_store->query(q);
        REQUIRE(r.has_value());
        return r->size();
    };

    httplib::Request bearer;
    bearer.headers.emplace("Authorization", "Bearer " + *raw);

    httplib::Response r1;
    CHECK_FALSE(ar.probe_permission(bearer, r1, "Execution", "Execute"));
    CHECK(count(perm_rows) == 1); // the token caller's denial is on the record

    httplib::Response r2;
    CHECK_FALSE(ar.probe_fleet_read(bearer, r2, "Infrastructure", "Write").has_value());
    CHECK(count(fleet_rows) == 1);

    // The same questions from an interactive cookie sign-in add nothing.
    auto cookie = fix.session_request("cora", auth::Role::user);
    httplib::Response r3, r4;
    CHECK_FALSE(ar.probe_permission(cookie, r3, "Execution", "Execute"));
    CHECK_FALSE(ar.probe_fleet_read(cookie, r4, "Infrastructure", "Write").has_value());
    CHECK(count(perm_rows) == 1);
    CHECK(count(fleet_rows) == 1);
}

TEST_CASE("probe_fleet_read: an elevated session is admitted exactly as the gate admits it, "
          "with the same scope",
          "[pg][authz][probe]") {
    FloorFixture fix;
    auto req = fix.elevated_session_request("elena");
    httplib::Response a, b;
    auto probed = fix.ar->probe_fleet_read(req, a, "Infrastructure", "Read");
    auto gated = fix.ar->require_fleet_read(req, b, "Infrastructure", "Read");
    REQUIRE(gated.has_value()); // guard: a vacuous both-denied must not pass
    REQUIRE(probed.has_value());
    CHECK(probed->visible_for_query() == gated->visible_for_query());
}

TEST_CASE("denial_row_may_be_withheld: only an interactive cookie sign-in qualifies",
          "[authz][probe]") {
    auto session = [](const char* source, const char* kind) {
        auth::Session s;
        s.auth_source = source;
        s.principal_kind = kind;
        return s;
    };
    CHECK(yuzu::server::denial_row_may_be_withheld(session("local", "user")));
    CHECK(yuzu::server::denial_row_may_be_withheld(session("oidc", "user")));
    CHECK(yuzu::server::denial_row_may_be_withheld(session("saml", "user")));
    // A machine credential or an engine principal keeps its denial rows.
    CHECK_FALSE(yuzu::server::denial_row_may_be_withheld(session("api_token", "user")));
    CHECK_FALSE(yuzu::server::denial_row_may_be_withheld(session("mcp_token", "user")));
    CHECK_FALSE(yuzu::server::denial_row_may_be_withheld(session("engine_token", "engine")));
    CHECK_FALSE(yuzu::server::denial_row_may_be_withheld(session("local", "engine")));
}

// ── 10. Securable seeding ─────────────────────────────────────────────────

TEST_CASE("RbacStore::seed_defaults: EnginePrincipal is seeded with Administrator+Viewer Read",
          "[pg][authz][floor]") {
    FloorFixture fix;

    auto types = fix.rbac_store.list_securable_types();
    CHECK(std::find(types.begin(), types.end(), "EnginePrincipal") != types.end());

    REQUIRE(fix.rbac_store.assign_role({"user", "kevin", "Administrator"}).has_value());
    CHECK(fix.rbac_store.check_permission("kevin", "EnginePrincipal", "Read"));

    REQUIRE(fix.rbac_store.assign_role({"user", "linda", "Viewer"}).has_value());
    CHECK(fix.rbac_store.check_permission("linda", "EnginePrincipal", "Read"));
}

// ── 7b. The UPGRADE path — the claim the no-migration decision rests on ──
//
// #2376 deliberately ships NO schema migration for the new `EnginePrincipal`
// securable. The whole justification is that `seed_defaults()` runs
// unconditionally on every construction and its `types[]` / Administrator-CRUD
// / `viewer_types[]` loops are all `INSERT OR IGNORE`, so an EXISTING
// deployment picks the securable and its grants up on the next boot with no
// migration at all — exactly how `AccessReview` and `SoftwareLicensing` were
// introduced. (A migration is needed only where a change cannot be an
// idempotent additive re-seed: `rbac_store.cpp`'s v4 DELETEs rows, which is
// why that one had to be one.)
//
// The seeding test above only proves that on a FRESH store. That is not the
// claim — the claim is about a database that already exists and predates the
// securable. This reconstructs that database (open, then delete the
// EnginePrincipal rows so the file looks pre-#2376 while its `schema_version`
// stays where it was), reopens it, and asserts the next boot restores
// everything. If someone later makes `seed_defaults()` conditional — a
// run-once guard, a version gate — this fails, which is the point: it would
// silently strand every upgraded deployment without the securable, and the
// engine-principal routes would 403 for Administrator and Viewer alike.
TEST_CASE("RbacStore: an EXISTING pre-#2376 database gains EnginePrincipal on the next boot, "
          "with no migration — the no-migration decision's actual claim",
          "[authz][floor][pg]") {
    // The pre-migrated, pre-seeded clone IS "boot once so the file exists and
    // is fully seeded/migrated" — the template's own setup already performed
    // that boot; every clone inherits its state.
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::rbac_store_pg_template);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());

    // Strip the securable back out, and confirm the strip actually took — all
    // through raw SQL with NO RbacStore open, because merely constructing one
    // re-seeds and would restore the rows. An earlier draft of this test put a
    // store construction between the strip and the assertion; that made the
    // "upgrade boot" the third open and the test passed for the wrong reason.
    // Child-first delete order: role_permissions references securable_types.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto* c = lease.get();
        REQUIRE(yuzu::server::pg::exec_params(c,
                                              "DELETE FROM rbac_store.role_permissions "
                                              "WHERE securable_type = $1",
                                              std::vector<std::string>{"EnginePrincipal"})
                    .ok());
        REQUIRE(yuzu::server::pg::exec_params(c,
                                              "DELETE FROM rbac_store.securable_types "
                                              "WHERE name = $1",
                                              std::vector<std::string>{"EnginePrincipal"})
                    .ok());

        auto count_of = [&](const char* sql) {
            yuzu::server::pg::PgResult r =
                yuzu::server::pg::exec_params(c, sql, std::vector<std::string>{"EnginePrincipal"});
            REQUIRE(r.ok());
            return std::atoi(PQgetvalue(r.get(), 0, 0));
        };
        REQUIRE(count_of("SELECT COUNT(*) FROM rbac_store.securable_types WHERE name = $1") == 0);
        REQUIRE(count_of("SELECT COUNT(*) FROM rbac_store.role_permissions "
                        "WHERE securable_type = $1")
                == 0);
    }

    // The upgrade boot — the FIRST store construction since the strip.
    RbacStore upgraded{pool};
    REQUIRE(upgraded.is_open());

    auto types = upgraded.list_securable_types();
    CHECK(std::find(types.begin(), types.end(), "EnginePrincipal") != types.end());

    REQUIRE(upgraded.assign_role({"user", "morag", "Administrator"}).has_value());
    CHECK(upgraded.check_permission("morag", "EnginePrincipal", "Read"));

    REQUIRE(upgraded.assign_role({"user", "niall", "Viewer"}).has_value());
    CHECK(upgraded.check_permission("niall", "EnginePrincipal", "Read"));
}

// ── 8. Engine principal → still denied, behaviour unchanged by the floor ──
//
// PG-gated (ApiTokenStore + EnginePrincipalStore are both Postgres-backed —
// ADR-0006/ADR-0031): SKIPs when YUZU_TEST_POSTGRES_DSN is unset, FAILs when
// it is set but broken (the standard skip-vs-fail contract, test_helpers.hpp).
// The engine branch in require_permission/require_scoped_permission resolves
// BEFORE the legacy fallback the floor lives in (auth_routes.cpp: engine
// sessions return from their own RBAC-only block), so the floor's addition
// must be a complete no-op for an engine session — this locks that.

TEST_CASE("require_permission: an engine principal is still denied Read on every floored pair "
          "when RBAC is off — the floor never reaches the engine branch",
          "[pg][authz][floor]") {
    YUZU_REQUIRE_PG_DB(db);

    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    EnginePrincipalStore engine_store{pool};
    REQUIRE(engine_store.is_open());
    ApiTokenStore api_tokens{pool};
    REQUIRE(api_tokens.is_open());

    REQUIRE(engine_store
                .create("Floor Test Engine", "alice", "authz topology floor coverage", "internal",
                       "admin", "engine:floor-test")
                .has_value());
    api_tokens.set_engine_referent_check(
        [&](const std::string& id) { return engine_store.get_for_auth(id).status; });
    const auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    auto raw = api_tokens.create_token("engine-floor-token", "engine:floor-test", now_epoch + 3600,
                                       "", "readonly", "engine");
    REQUIRE(raw.has_value());

    Config cfg{};
    auth::AuthManager auth_mgr{};
    // RbacStore migrates+seeds its own `rbac_store` schema beside the
    // engine-principal/api-token schemas already open on this same fresh DB —
    // no second database needed.
    RbacStore rbac_store{pool};
    REQUIRE(rbac_store.is_open());
    REQUIRE_FALSE(rbac_store.is_rbac_enabled()); // default-off — the hazard scenario

    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    AuthRoutes ar(cfg, auth_mgr, &rbac_store, &api_tokens, /*audit_store=*/nullptr,
                 /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr, /*analytics_store=*/nullptr,
                 oidc_mu, oidc_provider);
    ar.set_engine_principal_store(&engine_store);

    for (const auto& entry : kExpectedFloorPairs) {
        httplib::Request req;
        req.headers.emplace("Authorization", "Bearer " + *raw);
        httplib::Response res;
        INFO("securable=" << entry.securable << " operation=" << entry.operation);
        CHECK_FALSE(ar.require_permission(req, res, entry.securable, entry.operation));
        CHECK(res.status == 403);
    }
}

// ── 11. Forensics:Read (Wave 7 PR7.2) — the new pair's own matrix ────────
//
// Forensics is deliberately absent from the Viewer read-list (rbac_store.cpp
// seed_defaults) — Administrator-only by design (docs/authz-model.md §4).
// This locks all three legs the app_usage read path depends on: the
// RBAC-off admin allow (the ordinary admin-role fast path, unaffected by the
// floor), the RBAC-on seeded-Administrator allow (the floor must never run
// ahead of a live grant — same principle section 5 locks for AccessReview),
// and the RBAC-on no-grant deny (a plain user, even with RBAC on, never
// gets Forensics:Read without an explicit grant).

TEST_CASE("require_permission: Forensics:Read — RBAC-off admin allowed, RBAC-on seeded "
          "Administrator grant allowed, RBAC-on no grant denied",
          "[pg][authz][floor]") {
    FloorFixture fix;

    SECTION("RBAC off: an admin cookie session is allowed") {
        auto req = fix.session_request("oscar", auth::Role::admin);
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "Forensics", "Read"));
    }

    SECTION("RBAC on: a user assigned the seeded Administrator role is allowed") {
        REQUIRE(fix.rbac_store.assign_role({"user", "peggy", "Administrator"}).has_value());
        fix.rbac_store.set_rbac_enabled(true);
        auto req = fix.session_request("peggy", auth::Role::user);
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "Forensics", "Read"));
    }

    SECTION("RBAC on: a non-admin with no Forensics grant is denied") {
        fix.rbac_store.set_rbac_enabled(true);
        auto req = fix.session_request("quentin", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "Forensics", "Read"));
        CHECK(res.status == 403);
    }
}

// ── 12. AuditLog:Read (#5771) — the audit trail's own matrix ──────────────
//
// The audit trail was the one evidence store readable by ANY signed-in
// session on the RBAC-off default. The generic matrix tests above iterate
// kExpectedFloorPairs, so they already cover the pair; this case pins what is
// specific to it — the pair-labelled counter and `topology floor:` audit
// reason — and the RBAC-on legs the floor must leave alone: a seeded holder
// and a custom grant are still admitted, and a non-holder's denial is an
// ordinary RBAC denial, never a floored one.

TEST_CASE("require_permission: AuditLog:Read — RBAC-off non-admin floored with the pair's own "
          "reason and counter; RBAC-on seeded and custom holders still admitted",
          "[pg][authz][floor]") {
    FloorFixture fix;

    SECTION("RBAC off: a non-admin is denied; the audit reason and counter name AuditLog:Read") {
        REQUIRE_FALSE(fix.rbac_store.is_rbac_enabled());
        auto req = fix.session_request("rita", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        CHECK(res.status == 403);

        auto rows = fix.audit_store->query(AuditQuery{.action = "auth.permission_required", .limit = 1});
        REQUIRE(rows.has_value());
        REQUIRE_FALSE(rows->empty());
        CHECK(rows->front().detail.starts_with(
            "topology floor: non-admin role denied AuditLog:Read"));

        auto& counter = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                            {{"permission", "AuditLog:Read"}});
        CHECK(counter.value() == 1.0);
    }

    SECTION("RBAC off: an admin is admitted and the counter does not move") {
        auto req = fix.session_request("adam", auth::Role::admin);
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        auto& counter = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                            {{"permission", "AuditLog:Read"}});
        CHECK(counter.value() == 0.0);
    }

    SECTION("RBAC on: users holding the seeded Operator and Viewer roles are admitted") {
        REQUIRE(fix.rbac_store.assign_role({"user", "olivia", "Operator"}).has_value());
        REQUIRE(fix.rbac_store.assign_role({"user", "vince", "Viewer"}).has_value());
        fix.rbac_store.set_rbac_enabled(true);
        for (const char* name : {"olivia", "vince"}) {
            INFO("user=" << name);
            auto req = fix.session_request(name, auth::Role::user);
            httplib::Response res;
            CHECK(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        }
    }

    SECTION("RBAC on: a custom role granted the pair is admitted") {
        REQUIRE(fix.rbac_store.create_role({"AuditorTest", "d", false, 0}).has_value());
        REQUIRE(fix.rbac_store.set_permission({"AuditorTest", "AuditLog", "Read", "allow"})
                    .has_value());
        REQUIRE(fix.rbac_store.assign_role({"user", "carmen", "AuditorTest"}).has_value());
        fix.rbac_store.set_rbac_enabled(true);
        auto req = fix.session_request("carmen", auth::Role::user);
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "AuditLog", "Read"));
    }

    SECTION("RBAC on: a non-holder is denied by the ordinary RBAC branch, not the floor") {
        fix.rbac_store.set_rbac_enabled(true);
        auto req = fix.session_request("nell", auth::Role::user);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        CHECK(res.status == 403);

        auto rows = fix.audit_store->query(AuditQuery{.action = "auth.permission_required", .limit = 1});
        REQUIRE(rows.has_value());
        REQUIRE_FALSE(rows->empty());
        CHECK(rows->front().detail == "RBAC denied AuditLog:Read");
        auto& counter = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                            {{"permission", "AuditLog:Read"}});
        CHECK(counter.value() == 0.0);
    }
}

// ── 13. Every REST audit surface, through the real chokepoint (#5771) ─────
//
// The floor keys on the (securable, operation) STRING each surface passes to
// `require_permission`, so a surface re-gated on any other securable would
// silently escape it. The route tests elsewhere stub the gate; this one wires
// the REAL `AuthRoutes::require_permission` behind the four REST audit
// surfaces and checks the acceptance behaviour directly: a non-admin cookie
// session gets 403 on each while RBAC is off, an admin session is still
// admitted, and each denial is a FLOORED denial (counter == one per route).
// The MCP twins are pinned in test_mcp_server.cpp.

TEST_CASE("AuditLog:Read floor: the four REST audit surfaces refuse a non-admin session while "
          "RBAC is off and admit an admin, through the real require_permission",
          "[pg][authz][floor]") {
    FloorFixture fix;
    REQUIRE_FALSE(fix.rbac_store.is_rbac_enabled());

    auto auth_fn = [&fix](const httplib::Request& req, httplib::Response& res) {
        return fix.ar->require_auth(req, res);
    };
    auto perm_fn = [&fix](const httplib::Request& req, httplib::Response& res,
                          const std::string& securable, const std::string& operation) {
        return fix.ar->require_permission(req, res, securable, operation);
    };

    yuzu::server::test::TestRouteSink sink;

    dashboard_api::Deps deps;
    deps.auth_fn = auth_fn;
    deps.perm_fn = perm_fn;
    deps.visible_agents_json_fn = [](const std::string&) { return nlohmann::json::array(); };
    deps.rbac_store = &fix.rbac_store;
    deps.audit_store = fix.audit_store.get();
    dashboard_api::register_dashboard_api_routes(sink, std::move(deps));

    RestApiV1 api;
    api.register_routes(
        sink, auth_fn, perm_fn,
        [](const httplib::Request&, const std::string&, const std::string&, const std::string&,
           const std::string&, const std::string&) { return true; },
        &fix.rbac_store, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
        /*quarantine_store=*/nullptr, /*response_store=*/nullptr, /*instruction_store=*/nullptr,
        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
        /*tag_store=*/nullptr, /*audit_store=*/fix.audit_store.get());

    const std::unordered_map<std::string, std::string> user_headers{
        {"Cookie", fix.session_request("uma", auth::Role::user).get_header_value("Cookie")}};
    const std::unordered_map<std::string, std::string> admin_headers{
        {"Cookie", fix.session_request("ada", auth::Role::admin).get_header_value("Cookie")}};
    REQUIRE_FALSE(user_headers.at("Cookie").empty());
    REQUIRE_FALSE(admin_headers.at("Cookie").empty());

    const std::vector<std::string> surfaces = {
        "/api/audit",
        "/api/v1/audit",
        "/api/v1/audit/auth-sample",
        "/api/v1/engine-principals/audit/no-admin",
    };

    for (const auto& path : surfaces) {
        INFO("non-admin: " << path);
        auto res = sink.Get(path, user_headers);
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    auto& floored = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                        {{"permission", "AuditLog:Read"}});
    CHECK(floored.value() == static_cast<double>(surfaces.size()));

    for (const auto& path : surfaces) {
        INFO("admin: " << path);
        auto res = sink.Get(path, admin_headers);
        REQUIRE(res);
        // Admitted by the gate. The no-admin auditor then answers 503 because
        // no engine-principal store is wired in this fixture; the point is
        // that it is not a 401/403.
        CHECK(res->status != 401);
        CHECK(res->status != 403);
    }
    CHECK(floored.value() == static_cast<double>(surfaces.size())); // admin never bumps it
}

// ── 14. The floor runs BEFORE the audit filter validation (#5771 x filter parity) ──
//
// The audit filters and paging bounds (since/until/target_*/offset) answer 400 on
// bad input. A non-admin on a default (RBAC-off) install must be refused 403 first,
// valid filters or not: a 400/200 from the validation layer would tell a caller
// that has no AuditLog:Read about the query surface and its limits. The admin
// control proves each malformed query really is a 400 when the gate admits it.

TEST_CASE("AuditLog:Read floor: a non-admin is refused 403 on filtered and malformed audit "
          "queries, ahead of the 400 validation",
          "[pg][authz][floor][audit]") {
    FloorFixture fix;
    REQUIRE_FALSE(fix.rbac_store.is_rbac_enabled());

    auto auth_fn = [&fix](const httplib::Request& req, httplib::Response& res) {
        return fix.ar->require_auth(req, res);
    };
    auto perm_fn = [&fix](const httplib::Request& req, httplib::Response& res,
                          const std::string& securable, const std::string& operation) {
        return fix.ar->require_permission(req, res, securable, operation);
    };

    yuzu::server::test::TestRouteSink sink;

    dashboard_api::Deps deps;
    deps.auth_fn = auth_fn;
    deps.perm_fn = perm_fn;
    deps.visible_agents_json_fn = [](const std::string&) { return nlohmann::json::array(); };
    deps.rbac_store = &fix.rbac_store;
    deps.audit_store = fix.audit_store.get();
    dashboard_api::register_dashboard_api_routes(sink, std::move(deps));

    RestApiV1 api;
    api.register_routes(
        sink, auth_fn, perm_fn,
        [](const httplib::Request&, const std::string&, const std::string&, const std::string&,
           const std::string&, const std::string&) { return true; },
        &fix.rbac_store, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
        /*quarantine_store=*/nullptr, /*response_store=*/nullptr, /*instruction_store=*/nullptr,
        /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
        /*tag_store=*/nullptr, /*audit_store=*/fix.audit_store.get());

    const std::unordered_map<std::string, std::string> user_headers{
        {"Cookie", fix.session_request("uma", auth::Role::user).get_header_value("Cookie")}};
    const std::unordered_map<std::string, std::string> admin_headers{
        {"Cookie", fix.session_request("ada", auth::Role::admin).get_header_value("Cookie")}};
    REQUIRE_FALSE(user_headers.at("Cookie").empty());
    REQUIRE_FALSE(admin_headers.at("Cookie").empty());

    // Each query is a 400 for an admitted caller (bad paging bound, unparseable bound, inverted or
    // negative window, a NUL in a string filter, target_id without target_type) except the
    // last, a valid filter.
    const std::vector<std::pair<std::string, int>> queries = {
        {"/api/audit?offset=10001", 400},
        {"/api/audit?since=abc", 400},
        // PR #5870 review: a decoded NUL would truncate the bound value (the v1/MCP twins refuse
        // it), and a negative or inverted window is a client error, not a query.
        {"/api/audit?principal=a%00b", 400},
        {"/api/audit?action=a%00b", 400},
        {"/api/audit?target_type=a%00b", 400},
        {"/api/audit?target_id=a%00b", 400},
        // Invalid UTF-8 would fail the Postgres bind: a false 503 and a false degrade count.
        {"/api/audit?principal=%C3%28", 400},
        {"/api/audit?target_id=%FF", 400},
        {"/api/audit?since=-1", 400},
        {"/api/audit?until=-5", 400},
        {"/api/audit?since=9&until=3", 400},
        {"/api/v1/audit?offset=10001", 400},
        {"/api/v1/audit?since=9&until=3", 400},
        {"/api/v1/audit?target_id=x", 400},
        {"/api/v1/audit?target_type=Tag&target_id=t1&since=1&until=9&offset=0", 200},
    };

    for (const auto& [path, admin_status] : queries) {
        INFO("admin: " << path);
        auto res = sink.Get(path, admin_headers);
        REQUIRE(res);
        CHECK(res->status == admin_status);
    }
    auto& floored = fix.metrics.counter("yuzu_auth_topology_floor_denied_total",
                                        {{"permission", "AuditLog:Read"}});
    CHECK(floored.value() == 0.0); // the admin control never bumps the floor counter

    for (const auto& [path, admin_status] : queries) {
        INFO("non-admin: " << path << " (admin status " << admin_status << ")");
        auto res = sink.Get(path, user_headers);
        REQUIRE(res);
        CHECK(res->status == 403);
    }
    CHECK(floored.value() == static_cast<double>(queries.size()));
}

// ═══════════════════════════════════════════════════════════════════════════
// #4990: the production Forensics-visibility resolver (forensics_visibility.hpp).
//
// These drive the REAL `resolve_forensics_visible` over a real AuthRoutes, a real PG RbacStore, a real
// ManagementGroupStore and real API-token / engine-principal sessions, so a regression in which
// gate family decides the global proof (the floored `has_permission`, never an fleet-read gate that
// admits everyone while RBAC is off) fails here. A stub function that records calls proves nothing.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

yuzu::test::PgTestTemplate forensics_vis_engine_tpl{
    "epforensicsvis", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        EnginePrincipalStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("forensicsvis template: engine principal store failed to migrate");
    }};

std::int64_t forensics_vis_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// The resolver's tri-state answer (forensics_visibility.hpp): Granted global / Denied
// (present-empty) are values, Unknown is the error. There is no subset answer.
bool is_present_empty(const ForensicsVisibility& r) {
    return r.has_value() && r->has_value() && (*r)->empty();
}
bool is_global(const ForensicsVisibility& r) { return r.has_value() && !r->has_value(); }
bool is_unknown(const ForensicsVisibility& r, ForensicsUnknown why) {
    return !r.has_value() && r.error() == why;
}

struct ForensicsVisRig {
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac = *rbac_bundle;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    yuzu::test::PostgresTestDb engine_db{forensics_vis_engine_tpl};
    std::optional<yuzu::server::pg::PgPool> engine_pool;
    std::unique_ptr<EnginePrincipalStore> engines;
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;
    std::string group_id; // management group G = {agent-1, agent-2}

    ForensicsVisRig() {
        REQUIRE(rbac.is_open());
        INFO("[ForensicsVisRig] engine db status (blank == ok): " << engine_db.error());
        REQUIRE(engine_db.available());
        engine_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = engine_db.dsn(), .size = 2});
        engines = std::make_unique<EnginePrincipalStore>(*engine_pool);
        REQUIRE(engines->is_open());
        seed_forensics_tier_metrics(metrics); // as ServerImpl does at start: every reason at 0
        auth_mgr.set_metrics_registry(&metrics);
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, &mgmt, /*tag_store=*/nullptr,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
        ar->set_engine_principal_store(engines.get());
        api_tokens->set_engine_referent_check(
            [this](const std::string& id) { return engines->get_for_auth(id).status; });

        // A custom role holding Forensics:Read, granted on one management group below. It exists to
        // prove a group-scoped Forensics:Read is NEVER consulted by the resolver (W1, #4990): the
        // store layer can still author one (create_role/set_permission), the resolver ignores it.
        REQUIRE(rbac.create_role({"ForensicsScoped", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"ForensicsScoped", "Forensics", "Read", "allow"}).has_value());
        ManagementGroup g;
        g.name = "G";
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        group_id = *id;
        REQUIRE(mgmt.add_member(group_id, "agent-1").has_value());
        REQUIRE(mgmt.add_member(group_id, "agent-2").has_value());
    }

    ForensicsVisibilityDeps deps() {
        return {.auth_routes = ar.get(), .metrics = &metrics};
    }

    // The withheld counter for `reason` (0 when the series was never created).
    double withheld(const std::string& reason) {
        return metrics.counter(kForensicsTierWithheldMetric, {{"reason", reason}}).value();
    }

    httplib::Request cookie_request(const std::string& username, auth::Role role) {
        REQUIRE(auth_mgr.upsert_user(username, "password1234", role));
        auto token = auth_mgr.create_local_session_for_test(username, role, /*mfa_verified=*/true);
        httplib::Request req;
        req.headers.emplace("Cookie", "yuzu_session=" + token);
        return req;
    }

    httplib::Request bearer_request(const std::string& raw) {
        httplib::Request req;
        req.headers.emplace("Authorization", "Bearer " + raw);
        return req;
    }
};

} // namespace

TEST_CASE("yuzu_server_forensics_tier_withheld_total: every closed reason is pre-seeded at 0, HELP is "
          "7-bit ASCII",
          "[auth_routes][authz_topology_floor][forensics][metrics]") {
    yuzu::MetricsRegistry metrics;
    seed_forensics_tier_metrics(metrics);
    const std::string text = metrics.serialize();
    for (const auto why : kForensicsUnknownReasons) {
        const std::string series = std::string(kForensicsTierWithheldMetric) + "{reason=\"" +
                                   std::string(to_string(why)) + "\"} 0";
        INFO(series);
        CHECK(text.find(series) != std::string::npos);
    }
    // Exactly the closed set: no free-form series.
    std::size_t n = 0;
    for (std::size_t pos = 0; (pos = text.find("yuzu_server_forensics_tier_withheld_total{", pos)) !=
                              std::string::npos;
         ++pos)
        ++n;
    CHECK(n == std::size(kForensicsUnknownReasons));
    const auto help_at = text.find(std::string("# HELP ") + kForensicsTierWithheldMetric);
    REQUIRE(help_at != std::string::npos);
    const auto help_end = text.find('\n', help_at);
    CHECK(std::all_of(text.begin() + static_cast<std::ptrdiff_t>(help_at),
                      text.begin() + static_cast<std::ptrdiff_t>(help_end),
                      [](char c) { return static_cast<unsigned char>(c) < 0x80; }));
}

TEST_CASE("forensics visibility: RBAC off - an ordinary user sees no Forensics row, an admin sees all",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(false);

    // The legacy fallback admits every Read to any authenticated session; the topology floor is what
    // keeps Forensics:Read admin-only. A resolver built on a fleet-read gate would return nullopt here.
    auto viewer = rig.cookie_request("viewer1", auth::Role::user);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), viewer)));

    auto admin = rig.cookie_request("admin1", auth::Role::admin);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), admin))); // nullopt = global
}

TEST_CASE("forensics visibility: RBAC on - Viewer none, Administrator and JIT elevation global",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);

    auto viewer = rig.cookie_request("viewer2", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "viewer2", "Viewer"}).has_value());
    // Viewer holds Response:Read (the point of the bug) but no Forensics grant.
    CHECK(rig.rbac.check_permission("viewer2", "Response", "Read"));
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), viewer)));

    auto admin = rig.cookie_request("admin2", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "admin2", "Administrator"}).has_value());
    CHECK(is_global(resolve_forensics_visible(rig.deps(), admin)));

    // JIT elevation is a full-admin window (require_permission short-circuits on it).
    REQUIRE(rig.auth_mgr.upsert_user("elev1", "password1234", auth::Role::user));
    auto token = rig.auth_mgr.create_local_session_for_test("elev1", auth::Role::user, true);
    REQUIRE(rig.auth_mgr.elevate_session(token, std::chrono::seconds(300)).has_value());
    httplib::Request elevated;
    elevated.headers.emplace("Cookie", "yuzu_session=" + token);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), elevated)));
}

TEST_CASE("forensics visibility: RBAC on - a group-scoped Forensics:Read grant is Denied, never rows "
          "and never a group lookup",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);

    auto scoped = rig.cookie_request("scoped1", auth::Role::user);
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "scoped1", "ForensicsScoped"}).has_value());
    // Not a global grant, so the global probe says no...
    CHECK_FALSE(rig.rbac.check_permission("scoped1", "Forensics", "Read"));
    // ...and the grant is real: the store-level scoped lookup still resolves it to the group's
    // agents. The resolver must not use it (there is no scoped Forensics read tier).
    auto lookup = rig.rbac.visible_agents_for_permission("scoped1", "Forensics", "Read", &rig.mgmt);
    REQUIRE(lookup.has_value());
    CHECK(std::set<std::string>(lookup->begin(), lookup->end()) ==
          std::set<std::string>{"agent-1", "agent-2"});
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), scoped)));

    // A user with no grant on the group gets the same answer.
    auto other = rig.cookie_request("scoped2", auth::Role::user);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), other)));

    // With enforcement OFF it is Denied too (the floor is administrator-only).
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), scoped)));

    // A definitive denial is correct behavior, never counted.
    for (const auto why : kForensicsUnknownReasons)
        CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
}

TEST_CASE("forensics visibility: the resolver's dependencies are the auth routes and a metrics sink only",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    // Spelled out with ONLY these two members: a definitive global denial performs no
    // management-group (or other store) lookup because the resolver has no store to look in.
    const ForensicsVisibilityDeps deps{.auth_routes = rig.ar.get(), .metrics = &rig.metrics};

    auto viewer = rig.cookie_request("viewer20", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "viewer20", "Viewer"}).has_value());
    CHECK(is_present_empty(resolve_forensics_visible(deps, viewer)));

    auto admin = rig.cookie_request("admin20", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "admin20", "Administrator"}).has_value());
    CHECK(is_global(resolve_forensics_visible(deps, admin)));

    // An unreachable management-group store behind the auth routes does not turn a definitive
    // denial into Unknown: the resolver never reads it.
    yuzu::server::pg::PgPool bad_pool{
        {.conninfo = kUnopenableConninfo, .size = 1}};
    ManagementGroupStore bad_mgmt(bad_pool);
    REQUIRE_FALSE(bad_mgmt.is_open());
    AuthRoutes ar_bad_mgmt(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                           /*audit_store=*/nullptr, &bad_mgmt, /*tag_store=*/nullptr,
                           /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
    const ForensicsVisibilityDeps bad_deps{.auth_routes = &ar_bad_mgmt, .metrics = &rig.metrics};
    auto scoped = rig.cookie_request("scoped20", auth::Role::user);
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "scoped20", "ForensicsScoped"}).has_value());
    CHECK(is_present_empty(resolve_forensics_visible(bad_deps, scoped)));
    CHECK(is_present_empty(resolve_forensics_visible(bad_deps, viewer)));
    for (const auto why : kForensicsUnknownReasons)
        CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
}

TEST_CASE("forensics visibility: a service-scoped token never inherits its minter's Forensics authority",
          "[pg][auth_routes][authz_topology_floor][forensics][service_scope]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("minter", "password1234", auth::Role::admin));
    // The minter holds BOTH a global Administrator grant and a scoped Forensics grant...
    REQUIRE(rig.rbac.assign_role({"user", "minter", "Administrator"}).has_value());
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "minter", "ForensicsScoped"}).has_value());
    auto minter_cookie = rig.cookie_request("minter", auth::Role::admin);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), minter_cookie))); // sanity: global

    // ...yet a token it mints scoped to a service carries neither.
    auto raw = rig.api_tokens->create_token("svc", "minter", forensics_vis_now() + 3600, "billing");
    REQUIRE(raw.has_value());
    auto svc = rig.bearer_request(*raw);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), svc)));

    // A plain (non-service) token of the same user keeps the user's global authority.
    auto plain = rig.api_tokens->create_token("plain", "minter", forensics_vis_now() + 3600);
    REQUIRE(plain.has_value());
    auto plain_req = rig.bearer_request(*plain);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), plain_req)));
}

TEST_CASE("forensics visibility: an engine principal without a grant sees nothing",
          "[pg][auth_routes][authz_topology_floor][forensics][engine_principal]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("owner1", "password1234", auth::Role::admin));
    REQUIRE(rig.engines->create("Vuln Sync", "owner1", "forensics visibility test", "internal",
                                "admin", "engine:vuln")
                .has_value());
    auto raw = rig.api_tokens->create_token("engine-token", "engine:vuln",
                                            forensics_vis_now() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto req = rig.bearer_request(*raw);
    // Prove this really is an engine session, so the assertion below is not a "no session" pass.
    auto session = rig.ar->resolve_session(req);
    REQUIRE(session.has_value());
    REQUIRE(session->is_engine());
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), req)));

    // RBAC off: an engine principal has no legacy authority either.
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), req)));
}

TEST_CASE("forensics visibility: RBAC on - a ForensicsAnalyst holder is global, a Viewer is still nothing "
          "(#4990)",
          "[pg][auth_routes][authz_topology_floor][forensics][forensics_analyst]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);

    auto analyst = rig.cookie_request("ana1", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "ana1", "ForensicsAnalyst"}).has_value());
    CHECK(rig.rbac.check_permission("ana1", "Forensics", "Read"));
    CHECK(is_global(resolve_forensics_visible(rig.deps(), analyst)));

    // The sibling read roles are unchanged: Viewer and Operator hold no Forensics grant.
    auto viewer = rig.cookie_request("viewer9", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "viewer9", "Viewer"}).has_value());
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), viewer)));
    auto op = rig.cookie_request("op9", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "op9", "Operator"}).has_value());
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), op)));

    // Operator + ForensicsAnalyst combine to a global Forensics read.
    REQUIRE(rig.rbac.assign_role({"user", "op9", "ForensicsAnalyst"}).has_value());
    CHECK(is_global(resolve_forensics_visible(rig.deps(), op)));

    // The grant is revocable: unassigning returns the holder to nothing.
    REQUIRE(rig.rbac.unassign_role("user", "ana1", "ForensicsAnalyst").has_value());
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), analyst)));
}

TEST_CASE("forensics visibility: RBAC off - an assigned ForensicsAnalyst grant does nothing, the floor stands "
          "(#4990)",
          "[pg][auth_routes][authz_topology_floor][forensics][forensics_analyst]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto analyst = rig.cookie_request("ana2", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "ana2", "ForensicsAnalyst"}).has_value());
    REQUIRE(is_global(resolve_forensics_visible(rig.deps(), analyst))); // sanity: honored while enforced

    // Enforcement off: the legacy fallback plus the topology floor decide, and the floor keeps
    // Forensics:Read administrator-only. The stored grant is inert, not honored and not erased.
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), analyst)));
    CHECK(rig.rbac.get_principal_roles("user", "ana2").size() == 1);

    // Back on, the same grant works again.
    rig.rbac.set_rbac_enabled(true);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), analyst)));
}

TEST_CASE("forensics visibility: a service-scoped token minted by a ForensicsAnalyst holder carries nothing "
          "(#4990)",
          "[pg][auth_routes][authz_topology_floor][forensics][forensics_analyst][service_scope]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("ana3", "password1234", auth::Role::user));
    REQUIRE(rig.rbac.assign_role({"user", "ana3", "ForensicsAnalyst"}).has_value());

    auto plain = rig.api_tokens->create_token("plain", "ana3", forensics_vis_now() + 3600);
    REQUIRE(plain.has_value());
    auto plain_req = rig.bearer_request(*plain);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), plain_req))); // a plain token is the user

    auto svc = rig.api_tokens->create_token("svc", "ana3", forensics_vis_now() + 3600, "billing");
    REQUIRE(svc.has_value());
    auto svc_req = rig.bearer_request(*svc);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), svc_req)));
}

TEST_CASE("forensics visibility: a degraded or unwired input is Unknown, a definitive refusal is Denied, neither is ever global",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto scoped = rig.cookie_request("scoped3", auth::Role::user);
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "scoped3", "ForensicsScoped"}).has_value());
    auto healthy = resolve_forensics_visible(rig.deps(), scoped);
    REQUIRE(healthy.has_value());
    REQUIRE(healthy->has_value());
    CHECK((*healthy)->empty()); // healthy baseline: a scoped-only holder is Denied (present-empty)

    SECTION("auth routes not wired (even for an administrator)") {
        ForensicsVisibilityDeps d = rig.deps();
        d.auth_routes = nullptr;
        auto admin = rig.cookie_request("admin3", auth::Role::admin);
        CHECK(is_unknown(resolve_forensics_visible(d, admin), ForensicsUnknown::Unwired));
    }
    SECTION("an unauthenticated request is a definitive refusal, and a refusal is never counted") {
        httplib::Request anonymous;
        CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), anonymous)));
        auto viewer = rig.cookie_request("viewer9", auth::Role::user);
        CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), viewer)));
        for (const auto why : kForensicsUnknownReasons)
            CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
    }
    SECTION("an unavailable authorization store reads Unknown for an ordinary session too") {
        // The RBAC store behind the gate is not open. The global Forensics:Read proof cannot be
        // answered, which is NOT a definitive refusal: the resolver answers Unknown(RbacUnavailable)
        // for an ordinary session exactly as it does for an engine principal, so a surface shows
        // the retryable error or notice instead of a 200 with the Forensics rows silently missing.
        yuzu::server::pg::PgPool bad_pool{
            {.conninfo = kUnopenableConninfo, .size = 1}};
        RbacStore bad_rbac(bad_pool);
        REQUIRE_FALSE(bad_rbac.is_open());
        AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(),
                          /*audit_store=*/nullptr, &rig.mgmt, /*tag_store=*/nullptr,
                          /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
        ForensicsVisibilityDeps d{.auth_routes = &bad_ar, .metrics = &rig.metrics};
        CHECK(is_unknown(resolve_forensics_visible(d, scoped), ForensicsUnknown::RbacUnavailable));
        CHECK(rig.withheld("rbac_unavailable") == 1.0);
    }
    SECTION("an unavailable authorization store answers 503 to an engine principal: Unknown") {
        REQUIRE(rig.auth_mgr.upsert_user("owner2", "password1234", auth::Role::admin));
        REQUIRE(rig.engines->create("Vuln Sync 2", "owner2", "forensics visibility test", "internal",
                                    "admin", "engine:vuln2")
                    .has_value());
        auto raw = rig.api_tokens->create_token("engine-token2", "engine:vuln2",
                                                forensics_vis_now() + 3600, "", "readonly", "engine");
        REQUIRE(raw.has_value());
        auto req = rig.bearer_request(*raw);
        yuzu::server::pg::PgPool bad_pool{
            {.conninfo = kUnopenableConninfo, .size = 1}};
        RbacStore bad_rbac(bad_pool);
        REQUIRE_FALSE(bad_rbac.is_open());
        AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(),
                          /*audit_store=*/nullptr, &rig.mgmt, /*tag_store=*/nullptr,
                          /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
        bad_ar.set_engine_principal_store(rig.engines.get());
        ForensicsVisibilityDeps d{.auth_routes = &bad_ar, .metrics = &rig.metrics};
        CHECK(is_unknown(resolve_forensics_visible(d, req), ForensicsUnknown::RbacUnavailable));
        CHECK(rig.withheld("rbac_unavailable") == 1.0);
    }
}

// ── #9402: the real resolver composed with the authoring decision for a policy check on a restricted
// action. The decision takes the resolver's own answer, so these cases pin the production
// composition: every caller class, and a degraded or unwired input, never read as allowed.
namespace {

std::optional<InstructionAuthority> restricted_check_refusal(const ForensicsVisibilityDeps& deps,
                                                            const httplib::Request& req,
                                                            std::string_view plugin = "certificates") {
    return restricted_verdict_refusal(&yuzu::server::test::forensics_plugin_set(), plugin, "discover",
                                      [&] { return resolve_forensics_visible(deps, req); });
}

void check_forensics_read_required(const std::optional<InstructionAuthority>& r) {
    REQUIRE(r.has_value());
    CHECK_FALSE(r->ok);
    CHECK(r->status == 403);
    CHECK(r->denial_reason == kForensicsReadRequiredReason);
}

void check_authorization_unavailable(const std::optional<InstructionAuthority>& r) {
    REQUIRE(r.has_value());
    CHECK_FALSE(r->ok);
    CHECK(r->status == 503);
    CHECK(r->denial_reason.empty());
}

} // namespace

TEST_CASE("restricted check authoring: RBAC off - an ordinary user is refused, an administrator is allowed (#9402)",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(false);
    auto user = rig.cookie_request("author1", auth::Role::user);
    check_forensics_read_required(restricted_check_refusal(rig.deps(), user));
    auto admin = rig.cookie_request("author2", auth::Role::admin);
    CHECK_FALSE(restricted_check_refusal(rig.deps(), admin));
}

TEST_CASE("restricted check authoring: RBAC on - Viewer and a group-scoped grant are refused, an analyst and "
          "an administrator are allowed (#9402)",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);

    auto viewer = rig.cookie_request("author3", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "author3", "Viewer"}).has_value());
    check_forensics_read_required(restricted_check_refusal(rig.deps(), viewer));

    auto analyst = rig.cookie_request("author4", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "author4", "ForensicsAnalyst"}).has_value());
    CHECK_FALSE(restricted_check_refusal(rig.deps(), analyst));

    auto admin = rig.cookie_request("author5", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "author5", "Administrator"}).has_value());
    CHECK_FALSE(restricted_check_refusal(rig.deps(), admin));

    // A scoped Forensics grant is not the global one: there is no scoped Forensics read tier.
    auto scoped = rig.cookie_request("author6", auth::Role::user);
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "author6", "ForensicsScoped"}).has_value());
    check_forensics_read_required(restricted_check_refusal(rig.deps(), scoped));
}

TEST_CASE("restricted check authoring: a service-scoped token minted by an administrator is refused (#9402)",
          "[pg][auth_routes][authz_topology_floor][forensics][service_scope]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("minter2", "password1234", auth::Role::admin));
    REQUIRE(rig.rbac.assign_role({"user", "minter2", "Administrator"}).has_value());
    auto svc = rig.api_tokens->create_token("svc", "minter2", forensics_vis_now() + 3600, "billing");
    REQUIRE(svc.has_value());
    check_forensics_read_required(restricted_check_refusal(rig.deps(), rig.bearer_request(*svc)));
    auto plain = rig.api_tokens->create_token("plain", "minter2", forensics_vis_now() + 3600);
    REQUIRE(plain.has_value());
    CHECK_FALSE(restricted_check_refusal(rig.deps(), rig.bearer_request(*plain)));
}

TEST_CASE("restricted check authoring: an unavailable or unwired resolver is refused with 503, never allowed "
          "(#9402)",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto admin = rig.cookie_request("author7", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "author7", "Administrator"}).has_value());

    SECTION("auth routes not wired") {
        ForensicsVisibilityDeps d = rig.deps();
        d.auth_routes = nullptr;
        check_authorization_unavailable(restricted_check_refusal(d, admin));
    }
    SECTION("the authorization store is not open") {
        yuzu::server::pg::PgPool bad_pool{{.conninfo = kUnopenableConninfo, .size = 1}};
        RbacStore bad_rbac(bad_pool);
        REQUIRE_FALSE(bad_rbac.is_open());
        AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(),
                          /*audit_store=*/nullptr, &rig.mgmt, /*tag_store=*/nullptr,
                          /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
        const ForensicsVisibilityDeps d{.auth_routes = &bad_ar, .metrics = &rig.metrics};
        check_authorization_unavailable(restricted_check_refusal(d, admin));
    }
}

TEST_CASE("restricted check authoring: an ordinary plugin is allowed for an ordinary user and asks nothing "
          "(#9402)",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(false);
    auto user = rig.cookie_request("author8", auth::Role::user);
    int asked = 0;
    CHECK_FALSE(restricted_verdict_refusal(&yuzu::server::test::forensics_plugin_set(),
                                           yuzu::server::test::kOrdinaryPlugin, "run", [&] {
                                               ++asked;
                                               return resolve_forensics_visible(rig.deps(), user);
                                           }));
    CHECK(asked == 0);
}

// ── Unavailable is not denied (#4990, typed RBAC outcome) ───────────────────────────────
namespace {

// A SECOND RbacStore replica over the rig's database, on its own one-connection pool, with its own
// AuthRoutes. The rig's grants are visible to it (same database); the pool, the permission cache
// and the breaker are its own, so each case can starve the pool, open the breaker or break the role
// read on THIS replica without touching the rig's healthy store.
struct DegradedReplica {
    // Declaration order is destruction order in reverse: the store keeps a pointer to the metrics
    // registry (set_metrics) and a connection pool, so both are declared BEFORE it and outlive it.
    yuzu::server::pg::PgPool pool;
    yuzu::MetricsRegistry store_metrics;
    RbacStore store;
    AuthRoutes ar;

    // `audit` (optional) is the audit sink this replica's AuthRoutes writes its denial rows to, for
    // the cases that assert the audit trail; the default keeps the existing cases audit-free.
    explicit DegradedReplica(ForensicsVisRig& rig, AuditStore* audit = nullptr)
        : DegradedReplica(rig, audit, rig.rbac_bundle.dsn()) {}
    // The same replica over ANOTHER rbac_store database (`rbac_dsn`), for a case that needs two
    // durable RBAC states at once; everything else (sessions, tokens, engines) is the rig's.
    DegradedReplica(ForensicsVisRig& rig, AuditStore* audit, const std::string& rbac_dsn)
        : pool{{.conninfo = rbac_dsn, .size = 1}}, store{pool},
          ar{rig.cfg,           rig.auth_mgr,          &store,        rig.api_tokens.get(),
             audit,             &rig.mgmt,             /*tag_store=*/nullptr,
             /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider} {
        REQUIRE(store.is_open());
        store.set_metrics(&store_metrics);
        ar.set_engine_principal_store(rig.engines.get());
    }

    double degrade(const char* reason) {
        return store_metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", reason}})
            .value();
    }
    ForensicsVisibilityDeps deps(ForensicsVisRig& rig) {
        return {.auth_routes = &ar, .metrics = &rig.metrics};
    }
};

// `rbac_store.principal_roles` moved aside and back: the role read (the first query of a
// permission-cache miss) genuinely fails while every other read keeps working.
struct RoleReadFault {
    std::string dsn;
    // The `rbac_store` table moved aside. The default breaks the role read; `rbac_meta` breaks the
    // generation/enabled-flag REFRESH while every role and permission read keeps working (the
    // degraded-view-with-a-healthy-grant-read state).
    std::string table;
    bool armed{false};
    explicit RoleReadFault(std::string d, std::string t = "principal_roles")
        : dsn(std::move(d)), table(std::move(t)) {}
    void run(const char* sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), sql)};
        REQUIRE(r.ok());
    }
    void arm() {
        run(("ALTER TABLE rbac_store." + table + " RENAME TO " + table + "_gone").c_str());
        armed = true;
    }
    void repair() noexcept {
        if (!armed)
            return;
        try {
            yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
            if (PQstatus(conn.get()) == CONNECTION_OK) {
                const std::string sql =
                    "ALTER TABLE rbac_store." + table + "_gone RENAME TO " + table;
                yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
                if (r.ok())
                    armed = false;
            }
        } catch (...) {
        }
    }
    ~RoleReadFault() { repair(); }
};

nlohmann::json gate_body(const httplib::Response& res) { return nlohmann::json::parse(res.body); }

} // namespace

TEST_CASE("AuthRoutes: probe_permission_unavailable_aware answers 503 where an unavailable RBAC read "
          "is a 403 for require_permission, has_permission and probe_permission",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "ana", "ForensicsAnalyst"}).has_value());
    REQUIRE(rig.rbac.assign_role({"user", "vic", "Viewer"}).has_value());
    auto ana = rig.cookie_request("ana", auth::Role::user);
    auto vic = rig.cookie_request("vic", auth::Role::user);

    // The three entry points that keep ADR-0041's 403 on an unavailable read.
    auto expect_default_403 = [](DegradedReplica& d, const httplib::Request& req) {
        httplib::Response probe_res;
        CHECK_FALSE(d.ar.probe_permission(req, probe_res, "Forensics", "Read"));
        CHECK(probe_res.status == 403);
        CHECK_FALSE(d.ar.has_permission(req, "Forensics", "Read"));
        httplib::Response gate_res;
        CHECK_FALSE(d.ar.require_permission(req, gate_res, "Forensics", "Read"));
        CHECK(gate_res.status == 403);
    };
    // The opt-in probe: a retryable 503, no `permission` field.
    auto expect_aware_503 = [](DegradedReplica& d, const httplib::Request& req) {
        httplib::Response res;
        CHECK_FALSE(d.ar.probe_permission_unavailable_aware(req, res, "Forensics", "Read"));
        CHECK(res.status == 503);
        const auto body = gate_body(res);
        CHECK(body["error"]["code"] == 503);
        CHECK(body["error"]["retry_after_ms"] == 5000);
        CHECK_FALSE(body["error"].contains("permission"));
    };

    SECTION("healthy store: a grant, a definitive denial and an empty role set are NOT 503") {
        DegradedReplica d(rig);
        httplib::Response ok_res;
        CHECK(d.ar.probe_permission_unavailable_aware(ana, ok_res, "Forensics", "Read"));
        CHECK(d.ar.probe_permission(ana, ok_res, "Forensics", "Read"));
        for (const auto* who : {&vic}) {
            httplib::Response denied;
            CHECK_FALSE(d.ar.probe_permission_unavailable_aware(*who, denied, "Forensics", "Read"));
            CHECK(denied.status == 403);
            httplib::Response plain;
            CHECK_FALSE(d.ar.probe_permission(*who, plain, "Forensics", "Read"));
            CHECK(plain.status == 403);
        }
        // A user with no role at all is the healthy-empty case: a definitive 403, not a 503.
        auto nobody = rig.cookie_request("nobody", auth::Role::user);
        httplib::Response empty_res;
        CHECK_FALSE(d.ar.probe_permission_unavailable_aware(nobody, empty_res, "Forensics", "Read"));
        CHECK(empty_res.status == 403);
        CHECK(d.degrade("query_error") == 0.0);
    }

    SECTION("a failed role query") {
        DegradedReplica d(rig);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        expect_aware_503(d, ana); // first, so the counter below is this one failure
        CHECK(d.degrade("query_error") == 1.0);
        expect_default_403(d, ana);
        // A non-cookie session takes the same path.
        auto raw = rig.api_tokens->create_token("t", "ana", forensics_vis_now() + 3600);
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        expect_aware_503(d, bearer);
    }

    SECTION("a failed role query then recovery: the same caller is granted again") {
        DegradedReplica d(rig);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        expect_aware_503(d, ana); // one failure: the breaker (threshold 2) stays closed
        fault.repair();
        httplib::Response res;
        CHECK(d.ar.probe_permission_unavailable_aware(ana, res, "Forensics", "Read"));
    }

    SECTION("a starved pool, an open breaker, and a service-scoped token over a starved pool") {
        // Three replicas, each with its own one-connection pool, breaker and counters, share ONE
        // 1.1 s wait for their refresh gates to clear instead of one wait each; each scenario then
        // starves its own pool and keeps the assertions it had as its own section.
        REQUIRE(rig.auth_mgr.upsert_user("minter", "password1234", auth::Role::admin));
        REQUIRE(rig.rbac.assign_role({"user", "minter", "Administrator"}).has_value());
        auto raw = rig.api_tokens->create_token("svc", "minter", forensics_vis_now() + 3600, "billing");
        REQUIRE(raw.has_value());
        auto svc = rig.bearer_request(*raw);
        DegradedReplica starved(rig);
        DegradedReplica breaker(rig);
        DegradedReplica svc_replica(rig);
        std::this_thread::sleep_for(std::chrono::milliseconds(1100)); // clear the refresh gates
        // Each scenario must still see a FRESH view when it starts (its answer comes from the
        // starved read, not the stale-view path): on a starved runner the shared wait plus the
        // earlier scenarios could outlast the 5 s stale bound, and that must fail here, loudly,
        // rather than pass by the other path.

        { // a starved pool
            DegradedReplica& d = starved;
            REQUIRE_FALSE(d.store.rbac_enabled_view_degraded());
            auto held = d.pool.acquire();
            REQUIRE(held);
            expect_aware_503(d, ana);
            expect_default_403(d, ana);
        }
        { // an open breaker
            DegradedReplica& d = breaker;
            REQUIRE_FALSE(d.store.rbac_enabled_view_degraded());
            auto held = d.pool.acquire();
            REQUIRE(held);
            // Two uncached misses reach the trip threshold.
            CHECK_FALSE(d.store.check_permission("ana", "Forensics", "Write"));
            CHECK_FALSE(d.store.check_permission("ana", "Forensics", "Delete"));
            REQUIRE(d.store_metrics.gauge("yuzu_server_rbac_breaker_open").value() == 1.0);
            expect_aware_503(d, ana);
            expect_default_403(d, ana);
        }
        { // a service-scoped token is unchanged: a degraded read is still a definitive 403
            DegradedReplica& d = svc_replica;
            REQUIRE_FALSE(d.store.rbac_enabled_view_degraded());
            auto held = d.pool.acquire();
            REQUIRE(held);
            httplib::Response res;
            CHECK_FALSE(d.ar.probe_permission_unavailable_aware(svc, res, "Forensics", "Read"));
            CHECK(res.status == 403); // the allow-list refuses it whatever the store says
        }
    }

    SECTION("a store that is not open") {
        yuzu::server::pg::PgPool bad_pool{
            {.conninfo = kUnopenableConninfo, .size = 1}};
        RbacStore bad_rbac(bad_pool);
        REQUIRE_FALSE(bad_rbac.is_open());
        AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(),
                          /*audit_store=*/nullptr, &rig.mgmt, /*tag_store=*/nullptr,
                          /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
        httplib::Response aware;
        CHECK_FALSE(bad_ar.probe_permission_unavailable_aware(ana, aware, "Forensics", "Read"));
        CHECK(aware.status == 503);
        httplib::Response plain;
        CHECK_FALSE(bad_ar.probe_permission(ana, plain, "Forensics", "Read"));
        CHECK(plain.status == 403);
    }

    SECTION("an engine principal: a query-level failure is a 403 by default, a 503 when opted in") {
        REQUIRE(rig.auth_mgr.upsert_user("owner9", "password1234", auth::Role::admin));
        REQUIRE(rig.engines->create("Vuln Sync 9", "owner9", "typed unavailable test", "internal",
                                    "admin", "engine:vuln9")
                    .has_value());
        auto raw = rig.api_tokens->create_token("engine-token9", "engine:vuln9",
                                                forensics_vis_now() + 3600, "", "readonly", "engine");
        REQUIRE(raw.has_value());
        auto req = rig.bearer_request(*raw);
        DegradedReplica d(rig);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        expect_aware_503(d, req);
        expect_default_403(d, req);
    }

}

TEST_CASE("AuthRoutes: an engine principal's gate decides 'RBAC is off' from the enforcement view, "
          "not the raw cached flag, so an unavailable read is never a definitive denial (#4990)",
          "[pg][auth_routes][authz_topology_floor][forensics][engine_principal]") {
    ForensicsVisRig rig;
    REQUIRE_FALSE(rig.rbac.is_rbac_enabled()); // fresh install: RBAC off
    REQUIRE(rig.auth_mgr.upsert_user("owner8", "password1234", auth::Role::admin));
    REQUIRE(rig.engines->create("Vuln Sync 8", "owner8", "engine gate enforcement view", "internal",
                                "admin", "engine:vuln8")
                .has_value());
    // A custom (non built-in-admin) role is the only way an engine holds the global proof.
    REQUIRE(rig.rbac.create_role({"EngineForensicsRead", "", false, 0}).has_value());
    REQUIRE(rig.rbac.set_permission({"EngineForensicsRead", "Forensics", "Read", "allow"})
                .has_value());
    REQUIRE(rig.rbac.assign_role({"engine", "engine:vuln8", "EngineForensicsRead"}).has_value());
    auto raw = rig.api_tokens->create_token("engine-token8", "engine:vuln8",
                                            forensics_vis_now() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto req = rig.bearer_request(*raw);

    auto expect_status = [&](DegradedReplica& d, int aware_status, int default_status) {
        httplib::Response aware;
        const bool aware_ok = d.ar.probe_permission_unavailable_aware(req, aware, "Forensics", "Read");
        CHECK(aware_ok == (aware_status == 200));
        if (aware_status != 200)
            CHECK(aware.status == aware_status);
        httplib::Response plain;
        const bool plain_ok = d.ar.require_permission(req, plain, "Forensics", "Read");
        CHECK(plain_ok == (default_status == 200));
        if (default_status != 200)
            CHECK(plain.status == default_status);
    };

    SECTION("a genuinely disabled, fresh view is a definitive 403 under both mappings") {
        DegradedReplica d(rig);
        expect_status(d, 403, 403);
        CHECK(d.degrade("query_error") == 0.0);
        // The resolver answers Denied, not Unknown.
        CHECK(is_present_empty(resolve_forensics_visible(d.deps(rig), req)));
        CHECK(rig.withheld("rbac_unavailable") == 0.0);
    }

    SECTION("RBAC enforced and the role query fails: 503 when opted in, 403 by default") {
        rig.rbac.set_rbac_enabled(true);
        DegradedReplica d(rig);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        expect_status(d, 503, 403);
        CHECK(d.degrade("query_error") >= 1.0);
    }

    SECTION("RBAC enforced, healthy: the granted engine is admitted") {
        rig.rbac.set_rbac_enabled(true);
        DegradedReplica d(rig);
        expect_status(d, 200, 200);
        CHECK(is_global(resolve_forensics_visible(d.deps(rig), req)));
    }

    SECTION("a stale-false view whose refresh succeeds adopts the enable and admits the granted "
            "engine; one whose refresh keeps failing is Unknown under the opt-in, 403 by default") {
        // Two replicas, each with its own pool and cache, loaded together and aged through ONE
        // window: `adopts` is checked once its refresh gate clears, `starved` once past the bound.
        DegradedReplica adopts(rig);  // loaded while RBAC was off: cached false
        DegradedReplica starved(rig); // likewise
        const auto loaded = std::chrono::steady_clock::now();
        rig.rbac.set_rbac_enabled(true); // another replica enables
        // `starved` cannot observe it: its pool's one connection is held, which starves its
        // refresh and every role read on it. `adopts` has its own pool and reads freely.
        auto held = starved.pool.acquire();
        REQUIRE(held);

        std::this_thread::sleep_for(std::chrono::milliseconds(1100)); // clear the refresh gate
        expect_status(adopts, 200, 200);

        DegradedReplica& d = starved;
        // Past kRbacStaleServeBoundMs the cached false is no longer proof of "disabled".
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        std::this_thread::sleep_until(loaded + std::chrono::milliseconds(5200));
        while (!d.store.rbac_enabled_view_degraded() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        REQUIRE(d.store.rbac_enabled_view_degraded());
        REQUIRE_FALSE(d.store.is_rbac_enabled()); // the raw flag is still the stale false
        expect_status(d, 503, 403);
        CHECK(is_unknown(resolve_forensics_visible(d.deps(rig), req), ForensicsUnknown::RbacUnavailable));
        CHECK(rig.withheld("rbac_unavailable") == 1.0);
    }
}

// The four enforcement-view states the engine branch of require_permission decides admission in
// that the case above leaves unpinned (security-guardian pass 5b, Q4 a-d). Every section asserts
// the exact outcome of BOTH mappings (the default `require_permission` and the opt-in
// `probe_permission_unavailable_aware`): status, body, the audit row and the resolver's answer.
TEST_CASE("AuthRoutes: an engine principal's gate - a degraded view admits no engine (403 by default, "
          "a retryable 503 under the opt-in mapping) whatever the grant and whether RBAC is on or "
          "off in the database; a stale-false view inside the bound is a definitive 403; a store "
          "that is not open is a 503 (#4990)",
          "[pg][auth_routes][authz_topology_floor][forensics][engine_principal]") {
    ForensicsVisRig rig;
    REQUIRE_FALSE(rig.rbac.is_rbac_enabled()); // fresh install: RBAC off
    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    INFO("[engine gate states] audit db status (blank == ok): " << audit_db.error());
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());

    REQUIRE(rig.auth_mgr.upsert_user("owner10", "password1234", auth::Role::admin));
    REQUIRE(rig.engines->create("Vuln Sync 10", "owner10", "engine gate states", "internal", "admin",
                                "engine:vuln10")
                .has_value());
    REQUIRE(rig.engines->create("Vuln Sync 11", "owner10", "engine gate states, no grant", "internal",
                                "admin", "engine:vuln11")
                .has_value());
    // A custom (non built-in-admin) role is the only way an engine holds the global proof.
    REQUIRE(rig.rbac.create_role({"EngineForensicsRead10", "", false, 0}).has_value());
    REQUIRE(rig.rbac.set_permission({"EngineForensicsRead10", "Forensics", "Read", "allow"})
                .has_value());
    REQUIRE(rig.rbac.assign_role({"engine", "engine:vuln10", "EngineForensicsRead10"}).has_value());
    auto granted_raw = rig.api_tokens->create_token("engine-token10", "engine:vuln10",
                                                    forensics_vis_now() + 3600, "", "readonly",
                                                    "engine");
    REQUIRE(granted_raw.has_value());
    auto granted = rig.bearer_request(*granted_raw);
    auto ungranted_raw = rig.api_tokens->create_token("engine-token11", "engine:vuln11",
                                                      forensics_vis_now() + 3600, "", "readonly",
                                                      "engine");
    REQUIRE(ungranted_raw.has_value());
    auto ungranted = rig.bearer_request(*ungranted_raw);

    // One gate call with its observable effects: HTTP status, parsed A4 body, and the denial rows
    // `auth.permission_required` gained (count, newest detail, newest result).
    struct Outcome {
        bool ok{false};
        int status{0};
        nlohmann::json body;
        std::size_t rows_added{0};
        std::string detail;
        std::string result;
    };
    auto denial_rows = [&] {
        auto rows = audit.query(AuditQuery{.action = "auth.permission_required", .limit = 1000});
        REQUIRE(rows.has_value());
        return *rows;
    };
    auto gate = [&](AuthRoutes& ar, const httplib::Request& r, bool opt_in) {
        Outcome o;
        const auto before = denial_rows().size();
        httplib::Response res;
        o.ok = opt_in ? ar.probe_permission_unavailable_aware(r, res, "Forensics", "Read")
                      : ar.require_permission(r, res, "Forensics", "Read");
        o.status = o.ok ? 200 : res.status;
        if (!o.ok)
            o.body = gate_body(res);
        const auto after = denial_rows();
        o.rows_added = after.size() - before;
        if (o.rows_added > 0) {
            o.detail = after.front().detail; // newest first
            o.result = after.front().result;
        }
        return o;
    };
    // The resolver's answer, with the denial rows it added (it is a quiet probe only for cookie
    // sessions; an engine bearer's denial is always recorded).
    auto resolve = [&](DegradedReplica& d, const httplib::Request& r, std::size_t& rows_added) {
        const auto before = denial_rows().size();
        auto v = resolve_forensics_visible(d.deps(rig), r);
        rows_added = denial_rows().size() - before;
        return v;
    };
    auto expect_admitted = [&](const Outcome& o) {
        CHECK(o.ok);
        CHECK(o.status == 200);
        CHECK(o.rows_added == 0);
    };
    auto expect_403 = [&](const Outcome& o) {
        CHECK_FALSE(o.ok);
        CHECK(o.status == 403);
        CHECK(o.body["error"]["code"] == 403);
        CHECK(o.body["error"]["permission"].get<std::string>() == "Forensics:Read");
        CHECK(o.rows_added == 1);
        CHECK(o.detail == "engine principal denied Forensics:Read");
        CHECK(o.result == "denied");
    };
    // The opt-in mapping's answer when the enforcement state cannot be confirmed: still a
    // refusal, but the retryable outage it is. No `permission` field (granting it cannot fix an
    // outage) and a `retry_after_ms` hint; the audit row names the outage, never the grant.
    auto expect_unavailable_503 = [&](const Outcome& o) {
        CHECK_FALSE(o.ok);
        CHECK(o.status == 503);
        CHECK(o.body["error"]["code"] == 503);
        CHECK(o.body["error"]["retry_after_ms"] == 5000);
        CHECK_FALSE(o.body["error"].contains("permission"));
        CHECK(o.rows_added == 1);
        CHECK(o.detail == "engine principal denied: RBAC unavailable resolving Forensics:Read");
        CHECK(o.result == "denied");
    };
    auto no_withheld = [&] {
        for (const auto why : kForensicsUnknownReasons)
            CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
    };

    // The replica loaded while RBAC was off (cached false); another replica then enables it; the
    // refresh on THIS replica cannot read `rbac_meta`, while every role and permission read works.
    // `not_before` is a time taken AFTER the replica was constructed (its last successful
    // refresh), so sleeping until 5.2 s past it puts the replica past kRbacStaleServeBoundMs.
    auto wait_until_view_degraded = [&](DegradedReplica& d,
                                        std::chrono::steady_clock::time_point not_before) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        std::this_thread::sleep_until(not_before + std::chrono::milliseconds(5200));
        while (!d.store.rbac_enabled_view_degraded() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        REQUIRE(d.store.rbac_enabled_view_degraded());
        REQUIRE_FALSE(d.store.is_rbac_enabled()); // the raw flag is still the stale false
        REQUIRE(rbac_enforcement_label(&d.store) == RbacEnforcementLabel::kDegraded);
    };

    SECTION("a cached false view whose refresh keeps failing, the grant read healthy: inside the "
            "5 s bound a definitive 403; past it NO engine is admitted, granted or not, with RBAC "
            "ON or OFF in the database - a definitive 403 by default, a retryable 503 and an "
            "Unknown resolver answer under the opt-in") {
        // Four replicas, one per scenario, each with its own pool, cache and degrade counters,
        // age through ONE stale-serve window instead of one window each (each window is a real
        // 5 s of kRbacStaleServeBoundMs). Every scenario keeps the assertions it had as its own
        // section; the counters it reads are its replica's own or are compared before/after.
        //
        // `rbac_off_bundle` is a second rbac_store database whose durable flag STAYS OFF, holding
        // the same engine grant: the RBAC-off scenario needs a database in that state while the
        // rig's database is enabled for the others. (A replica cannot read `rbac_meta` in either
        // database once the fault is armed; the database state is what the scenario is about.)
        yuzu::test::RbacStorePg rbac_off_bundle;
        RbacStore& rbac_off = *rbac_off_bundle;
        REQUIRE(rbac_off.create_role({"EngineForensicsRead10", "", false, 0}).has_value());
        REQUIRE(rbac_off.set_permission({"EngineForensicsRead10", "Forensics", "Read", "allow"})
                    .has_value());
        REQUIRE(rbac_off.assign_role({"engine", "engine:vuln10", "EngineForensicsRead10"})
                    .has_value());
        REQUIRE_FALSE(rbac_off.is_rbac_enabled());

        // All loaded while RBAC is off in both databases: cached false.
        DegradedReplica on_granted(rig, &audit);
        DegradedReplica on_ungranted(rig, &audit);
        DegradedReplica off_granted(rig, &audit, rbac_off_bundle.dsn());
        DegradedReplica within(rig, &audit);
        const auto loaded = std::chrono::steady_clock::now();
        rig.rbac.set_rbac_enabled(true); // the rig's database only; rbac_off stays off
        RoleReadFault fault(rig.rbac_bundle.dsn(), "rbac_meta");
        fault.arm();
        RoleReadFault off_fault(rbac_off_bundle.dsn(), "rbac_meta");
        off_fault.arm();

        // (1) INSIDE the bound: a stale-false view with the refresh failing is a definitive 403.
        // The narrowed window b3293b2d8's message overstates ("only a view proven fresh and
        // disabled is refused"): "fresh" means refreshed within kRbacStaleServeBoundMs, so a
        // stale-false replica whose refreshes are failing still answers the definitive 403 until
        // the bound passes. It fails CLOSED (a refusal, never an admission), identically to the
        // ordinary RBAC branch; the opt-in mapping cannot report 503 because the typed check is
        // never reached. This pins that boundary so a later change to it is deliberate. Checked
        // first, so nothing below has moved the withheld counters yet.
        {
            DegradedReplica& d = within;
            std::this_thread::sleep_for(std::chrono::milliseconds(1100)); // clear the refresh gate
            REQUIRE_FALSE(d.store.is_rbac_enabled()); // attempts the refresh, which fails; still false
            REQUIRE_FALSE(d.store.rbac_enabled_view_degraded()); // ~1.1 s < the 5 s bound
            REQUIRE(rbac_enforcement_label(&d.store) == RbacEnforcementLabel::kDisabled);
            CHECK(d.degrade("generation_refresh_failed_within_bound") >= 1.0);
            expect_403(gate(d.ar, granted, /*opt_in=*/false));
            expect_403(gate(d.ar, granted, /*opt_in=*/true)); // even the GRANTED engine
            std::size_t rows = 0;
            CHECK(is_present_empty(resolve(d, granted, rows)));
            CHECK(rows == 1);
            no_withheld();
        }

        // (2) Durable RBAC enabled, the cached false view degraded past the bound, the refresh
        // failing, the grant read healthy - the GRANTED engine is NOT admitted.
        {
            DegradedReplica& d = on_granted;
            wait_until_view_degraded(d, loaded);
            CHECK(d.degrade("generation_refresh_failed") >= 1.0); // the refresh really is failing
            // The enforcement state is unconfirmed, so `engine_grant_checked` refuses before it
            // reads any grant (the same answer the list-read and fleet-read engine gates give).
            // The default mapping keeps the terminal 403; only the opt-in mapping reports the
            // outage.
            expect_403(gate(d.ar, granted, /*opt_in=*/false));
            expect_unavailable_503(gate(d.ar, granted, /*opt_in=*/true));
            const auto before = rig.withheld("rbac_unavailable");
            std::size_t rows = 0;
            CHECK(is_unknown(resolve(d, granted, rows), ForensicsUnknown::RbacUnavailable));
            CHECK(rows == 1);
            CHECK(rig.withheld("rbac_unavailable") == before + 1.0);
            CHECK(d.degrade("query_error") == 0.0); // no grant read was attempted or failed
        }

        // (3) The same degraded view with NO grant: the same answers as the granted engine,
        // because no grant is read.
        {
            DegradedReplica& d = on_ungranted;
            wait_until_view_degraded(d, loaded);
            expect_403(gate(d.ar, ungranted, /*opt_in=*/false));
            expect_unavailable_503(gate(d.ar, ungranted, /*opt_in=*/true));
            const auto before = rig.withheld("rbac_unavailable");
            std::size_t rows = 0;
            CHECK(is_unknown(resolve(d, ungranted, rows), ForensicsUnknown::RbacUnavailable));
            CHECK(rows == 1);
            CHECK(rig.withheld("rbac_unavailable") == before + 1.0);
            CHECK(d.degrade("query_error") == 0.0);
        }

        // (4) RBAC OFF in the database, the cached false view degraded past the bound, the grant
        // read healthy - the granted engine is NOT admitted. The case the unconfirmed state exists
        // for: the view cannot say whether RBAC is on, and here it is off. An engine holds no
        // legacy fallback, so admitting it on its grant alone would grant authority a fresh view
        // would refuse.
        {
            DegradedReplica& d = off_granted;
            wait_until_view_degraded(d, loaded);
            expect_403(gate(d.ar, granted, /*opt_in=*/false));
            expect_unavailable_503(gate(d.ar, granted, /*opt_in=*/true));
            const auto before = rig.withheld("rbac_unavailable");
            std::size_t rows = 0;
            CHECK(is_unknown(resolve(d, granted, rows), ForensicsUnknown::RbacUnavailable));
            CHECK(rows == 1);
            CHECK(rig.withheld("rbac_unavailable") == before + 1.0);
        }
    }

    SECTION("a healthy, enforced view: the granted engine is admitted and the ungranted one is a "
            "definitive 403, so the gate still admits on a confirmed view") {
        rig.rbac.set_rbac_enabled(true);
        // A fresh replica opened after enabling: the cached flag is true and not stale.
        DegradedReplica fresh(rig, &audit);
        REQUIRE(rbac_enforcement_label(&fresh.store) == RbacEnforcementLabel::kEnabled);
        expect_admitted(gate(fresh.ar, granted, /*opt_in=*/false));
        expect_admitted(gate(fresh.ar, granted, /*opt_in=*/true));
        expect_403(gate(fresh.ar, ungranted, /*opt_in=*/false));
        expect_403(gate(fresh.ar, ungranted, /*opt_in=*/true));
        no_withheld();
    }

    SECTION("a store that is not open: 503 under both mappings, with the permission field") {
        yuzu::server::pg::PgPool bad_pool{
            {.conninfo = kUnopenableConninfo, .size = 1}};
        RbacStore bad_rbac(bad_pool);
        REQUIRE_FALSE(bad_rbac.is_open());
        AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(), &audit, &rig.mgmt,
                          /*tag_store=*/nullptr, /*analytics_store=*/nullptr, rig.oidc_mu,
                          rig.oidc_provider);
        bad_ar.set_engine_principal_store(rig.engines.get());
        // This pre-existing 503 predates the enforcement-view change and differs from the
        // unavailable-read 503: it names the permission and carries no retry hint.
        auto expect_store_503 = [&](const Outcome& o) {
            CHECK_FALSE(o.ok);
            CHECK(o.status == 503);
            CHECK(o.body["error"]["code"] == 503);
            CHECK(o.body["error"]["permission"].get<std::string>() == "Forensics:Read");
            CHECK(o.rows_added == 1);
            CHECK(o.detail == "engine principal denied: RBAC store unavailable");
            CHECK(o.result == "denied");
        };
        expect_store_503(gate(bad_ar, granted, /*opt_in=*/false));
        expect_store_503(gate(bad_ar, granted, /*opt_in=*/true));
        const auto before = denial_rows().size();
        ForensicsVisibilityDeps deps{.auth_routes = &bad_ar, .metrics = &rig.metrics};
        CHECK(is_unknown(resolve_forensics_visible(deps, granted), ForensicsUnknown::RbacUnavailable));
        CHECK(denial_rows().size() == before + 1);
        CHECK(rig.withheld("rbac_unavailable") == 1.0);
    }
}

TEST_CASE("forensics visibility: an unavailable global proof is Unknown for sessions, tokens and engines, "
          "counted, and recovers; a definitive refusal stays Denied",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "ana", "ForensicsAnalyst"}).has_value());
    REQUIRE(rig.rbac.assign_role({"user", "vic", "Viewer"}).has_value());
    auto ana = rig.cookie_request("ana", auth::Role::user);
    auto vic = rig.cookie_request("vic", auth::Role::user);

    SECTION("a failed role query: the analyst is Unknown, not silently Denied; recovery grants again") {
        DegradedReplica d(rig);
        const auto deps = d.deps(rig);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        CHECK(is_unknown(resolve_forensics_visible(deps, ana), ForensicsUnknown::RbacUnavailable));
        CHECK(rig.withheld("rbac_unavailable") == 1.0);
        CHECK(d.degrade("query_error") >= 1.0);
        fault.repair();
        CHECK(is_global(resolve_forensics_visible(deps, ana)));
        CHECK(rig.withheld("rbac_unavailable") == 1.0); // no further movement once healthy
    }

    SECTION("a starved pool: ordinary cookie session and bearer token are both Unknown") {
        DegradedReplica d(rig);
        const auto deps = d.deps(rig);
        auto raw = rig.api_tokens->create_token("t2", "ana", forensics_vis_now() + 3600);
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        auto held = d.pool.acquire();
        REQUIRE(held);
        CHECK(is_unknown(resolve_forensics_visible(deps, ana), ForensicsUnknown::RbacUnavailable));
        CHECK(is_unknown(resolve_forensics_visible(deps, bearer), ForensicsUnknown::RbacUnavailable));
        CHECK(rig.withheld("rbac_unavailable") == 2.0);
    }

    SECTION("a healthy store: a Viewer and a role-less user are Denied, never counted") {
        DegradedReplica d(rig);
        const auto deps = d.deps(rig);
        auto nobody = rig.cookie_request("nobody", auth::Role::user);
        CHECK(is_present_empty(resolve_forensics_visible(deps, vic)));
        CHECK(is_present_empty(resolve_forensics_visible(deps, nobody)));
        CHECK(is_global(resolve_forensics_visible(deps, ana)));
        for (const auto why : kForensicsUnknownReasons)
            CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
        CHECK(d.degrade("query_error") == 0.0);
    }
}

// ── A scoped grant is never consulted, for any caller class (#4990, W1) ───────────────
// There is no scoped Forensics read tier: the resolver has one global proof and nothing else.
// Each of these cases gives the OWNER a scoped-only Forensics:Read grant (no global one) and
// asserts that NO caller class derived from that owner (cookie session, plain token, service-scoped
// token, MCP-tier token, engine principal) is handed a subset: every one is Denied (present-empty).
// A Denied answer is silent: no counter moves. These are regression pins against a future change
// that reintroduces a per-caller-class scoped composition.

TEST_CASE("forensics visibility: a scoped-grant holder gets nothing on any session or token, including "
          "a service-scoped token",
          "[pg][auth_routes][authz_topology_floor][forensics][service_scope]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("sk1", "password1234", auth::Role::user));
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "sk1", "ForensicsScoped"}).has_value());

    auto cookie = rig.cookie_request("sk1", auth::Role::user);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), cookie)));

    auto plain = rig.api_tokens->create_token("plain", "sk1", forensics_vis_now() + 3600);
    REQUIRE(plain.has_value());
    auto plain_req = rig.bearer_request(*plain);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), plain_req)));

    auto svc = rig.api_tokens->create_token("svc", "sk1", forensics_vis_now() + 3600, "billing");
    REQUIRE(svc.has_value());
    auto svc_req = rig.bearer_request(*svc);
    auto session = rig.ar->resolve_session(svc_req);
    REQUIRE(session.has_value());
    REQUIRE_FALSE(session->token_scope_service.empty()); // prove it really is a service-scoped session
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), svc_req)));

    for (const auto why : kForensicsUnknownReasons)
        CHECK(rig.withheld(std::string(to_string(why))) == 0.0); // a refusal is never counted
}

TEST_CASE("forensics visibility: an MCP-tier token minted by a scoped-grant holder gets nothing, "
          "and a global holder's MCP-tier token keeps the global read",
          "[pg][auth_routes][authz_topology_floor][forensics]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("mk1", "password1234", auth::Role::user));
    REQUIRE(rig.mgmt.assign_role({rig.group_id, "user", "mk1", "ForensicsScoped"}).has_value());

    auto mcp = rig.api_tokens->create_token("mcp", "mk1", forensics_vis_now() + 3600, "", "readonly");
    REQUIRE(mcp.has_value());
    auto mcp_req = rig.bearer_request(*mcp);
    auto session = rig.ar->resolve_session(mcp_req);
    REQUIRE(session.has_value());
    REQUIRE_FALSE(session->mcp_tier.empty()); // prove it really is an MCP-tier session
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), mcp_req)));

    // A user who holds the GLOBAL read keeps it through a read-tier MCP token (Read is allowed at
    // the readonly tier; the tier narrows operations, it does not remove a global grant).
    REQUIRE(rig.auth_mgr.upsert_user("mk2", "password1234", auth::Role::user));
    REQUIRE(rig.rbac.assign_role({"user", "mk2", "ForensicsAnalyst"}).has_value());
    auto mcp2 = rig.api_tokens->create_token("mcp2", "mk2", forensics_vis_now() + 3600, "", "readonly");
    REQUIRE(mcp2.has_value());
    auto mcp2_req = rig.bearer_request(*mcp2);
    CHECK(is_global(resolve_forensics_visible(rig.deps(), mcp2_req)));

    for (const auto why : kForensicsUnknownReasons)
        CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
}

TEST_CASE("forensics visibility: an engine principal holding only a scoped grant gets nothing",
          "[pg][auth_routes][authz_topology_floor][forensics][engine_principal]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("owner3", "password1234", auth::Role::admin));
    REQUIRE(rig.engines->create("Vuln Sync 3", "owner3", "forensics visibility test", "internal",
                                "admin", "engine:vuln3")
                .has_value());
    // The store API refuses a scoped engine grant ("engine principals cannot hold scoped role
    // assignments"), so the only way such a row can exist is direct SQL. Insert one and prove the
    // resolver still gives the engine nothing: the resolver never reads scoped grants, so the store
    // guard is not what this case depends on.
    auto refused = rig.mgmt.assign_role({rig.group_id, "engine", "engine:vuln3", "ForensicsScoped"});
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().find("cannot hold scoped") != std::string::npos);
    {
        yuzu::server::pg::PgPool pool{{.conninfo = rig.mgmt_bundle.dsn(), .size = 1}};
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(),
                    "INSERT INTO management_group_store.management_group_roles "
                    "(group_id, principal_type, principal_id, role_name) VALUES ($1, 'engine', "
                    "'engine:vuln3', 'ForensicsScoped')",
                    std::vector<std::string>{rig.group_id})
                    .status() == PGRES_COMMAND_OK);
    }
    auto raw = rig.api_tokens->create_token("engine-token3", "engine:vuln3",
                                            forensics_vis_now() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto req = rig.bearer_request(*raw);
    auto session = rig.ar->resolve_session(req);
    REQUIRE(session.has_value());
    REQUIRE(session->is_engine());
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), req)));
    for (const auto why : kForensicsUnknownReasons)
        CHECK(rig.withheld(std::string(to_string(why))) == 0.0);
}

TEST_CASE("forensics visibility: an engine principal cannot be granted a Forensics read fleet-wide "
          "through a built-in role",
          "[pg][auth_routes][authz_topology_floor][forensics][engine_principal][forensics_analyst]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("owner4", "password1234", auth::Role::admin));
    REQUIRE(rig.engines->create("Vuln Sync 4", "owner4", "forensics visibility test", "internal",
                                "admin", "engine:vuln4")
                .has_value());
    // The delegable role is a built-in system role, so the engine-principal bar refuses it; the
    // resolver therefore never sees an engine principal with a global Forensics:Read from it.
    CHECK_FALSE(rig.rbac.assign_role({"engine", "engine:vuln4", "ForensicsAnalyst"}).has_value());
    auto raw = rig.api_tokens->create_token("engine-token4", "engine:vuln4",
                                            forensics_vis_now() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto req = rig.bearer_request(*raw);
    CHECK(is_present_empty(resolve_forensics_visible(rig.deps(), req)));
}

// ── The approval read-tier probe (#4654, owner ruling R6, 2026-12-12) ─────────────────────
//
// `probe_permission_for_read_tier` is `probe_permission_unavailable_aware`'s decision path with the
// response discarded and EVERY audit row withheld, for every credential class. Existing probes
// keep their rows for token callers: the contrast assertions below pin that `probe_permission`
// still does.
TEST_CASE("AuthRoutes: probe_permission_for_read_tier answers allowed, denied or unavailable and "
          "writes no audit row for any credential class",
          "[pg][auth_routes][authz_topology_floor][approval][read_tier]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "opr", "Operator"}).has_value()); // holds Approval:Approve
    REQUIRE(rig.rbac.assign_role({"user", "vic", "Viewer"}).has_value());   // does not
    auto opr = rig.cookie_request("opr", auth::Role::user);
    auto vic = rig.cookie_request("vic", auth::Role::user);

    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    INFO("[read_tier] audit db status (blank == ok): " << audit_db.error());
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());
    const AuditQuery denial_rows{.action = "auth.permission_required", .limit = 50};
    auto rows = [&]() {
        auto r = audit.query(denial_rows);
        REQUIRE(r.has_value());
        return r->size();
    };
    const auto now = forensics_vis_now() + 3600;

    SECTION("a cookie session: allowed, and a denial leaves no row") {
        DegradedReplica d(rig, &audit);
        CHECK(d.ar.probe_permission_for_read_tier(opr, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kAllowed);
        CHECK(d.ar.probe_permission_for_read_tier(vic, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kDenied);
        CHECK(rows() == 0);
        // The suppression does not outlive the call: the loud gate still records its denial.
        httplib::Response res;
        CHECK_FALSE(d.ar.require_permission(vic, res, "Approval", "Approve"));
        CHECK(rows() == 1);
    }

    SECTION("an ordinary API token: a denial leaves no row, while probe_permission still does") {
        DegradedReplica d(rig, &audit);
        auto raw = rig.api_tokens->create_token("t-vic", "vic", now);
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        CHECK(d.ar.probe_permission_for_read_tier(bearer, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kDenied);
        CHECK(rows() == 0);
        // Unchanged behaviour of the existing probe: a token caller keeps its denial row.
        httplib::Response res;
        CHECK_FALSE(d.ar.probe_permission(bearer, res, "Approval", "Approve"));
        CHECK(rows() == 1);
        // And an allowed token caller is allowed.
        auto raw_ok = rig.api_tokens->create_token("t-opr", "opr", now);
        REQUIRE(raw_ok.has_value());
        CHECK(d.ar.probe_permission_for_read_tier(rig.bearer_request(*raw_ok), "Approval",
                                                  "Approve") == AuthRoutes::TierProbe::kAllowed);
        CHECK(rows() == 1);
    }

    SECTION("a readonly MCP token whose owner holds Approval:Approve is denied, with no row") {
        DegradedReplica d(rig, &audit);
        auto raw = rig.api_tokens->create_token("mcp-ro", "opr", now, "", "readonly");
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        // The owner's own cookie session is allowed: the answer follows the credential.
        REQUIRE(d.ar.probe_permission_for_read_tier(opr, "Approval", "Approve") ==
                AuthRoutes::TierProbe::kAllowed);
        CHECK(d.ar.probe_permission_for_read_tier(bearer, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kDenied);
        CHECK(rows() == 0);
        httplib::Response res;
        CHECK_FALSE(d.ar.probe_permission(bearer, res, "Approval", "Approve"));
        CHECK(rows() == 1); // the existing probe keeps the MCP token's row
    }

    SECTION("an engine principal: denied, with no row") {
        DegradedReplica d(rig, &audit);
        REQUIRE(rig.auth_mgr.upsert_user("owner-rt", "password1234", auth::Role::admin));
        REQUIRE(rig.engines->create("Read Tier Engine", "owner-rt", "read tier test", "internal",
                                    "admin", "engine:rt")
                    .has_value());
        auto raw = rig.api_tokens->create_token("engine-rt", "engine:rt", now, "", "readonly",
                                                "engine");
        REQUIRE(raw.has_value());
        CHECK(d.ar.probe_permission_for_read_tier(rig.bearer_request(*raw), "Approval", "Approve") ==
              AuthRoutes::TierProbe::kDenied);
        CHECK(rows() == 0);
    }

    SECTION("an RBAC store that cannot be read is unavailable, not denied, and writes no row") {
        DegradedReplica d(rig, &audit);
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        CHECK(d.ar.probe_permission_for_read_tier(opr, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kUnavailable);
        CHECK(rows() == 0);
        // A token session takes the same path.
        auto raw = rig.api_tokens->create_token("t-unavail", "opr", now);
        REQUIRE(raw.has_value());
        CHECK(d.ar.probe_permission_for_read_tier(rig.bearer_request(*raw), "Approval",
                                                  "Approve") == AuthRoutes::TierProbe::kUnavailable);
        CHECK(rows() == 0);
    }

    SECTION("no credential at all cannot be confirmed: unavailable, not denied, with no row") {
        // The probe's own session lookup found no session (401). Every real caller has already
        // authenticated, so this is "could not confirm", never "lacks the permission" (adb-1).
        DegradedReplica d(rig, &audit);
        httplib::Request anonymous;
        CHECK(d.ar.probe_permission_for_read_tier(anonymous, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kUnavailable);
        CHECK(rows() == 0);
    }

    SECTION("a cookie session that ends after the route resolved it is unavailable, not denied") {
        DegradedReplica d(rig, &audit);
        auto ends = rig.cookie_request("opr", auth::Role::user);
        REQUIRE(d.ar.resolve_session(ends).has_value()); // the route's own lookup succeeds
        CHECK(d.ar.probe_permission_for_read_tier(ends, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kAllowed);
        const std::string cookie = ends.get_header_value("Cookie");
        const std::string prefix = "yuzu_session=";
        REQUIRE(cookie.rfind(prefix, 0) == 0);
        REQUIRE(rig.auth_mgr.invalidate_session(cookie.substr(prefix.size())));
        CHECK_FALSE(d.ar.resolve_session(ends).has_value()); // premise: the credential is dead
        CHECK(d.ar.probe_permission_for_read_tier(ends, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kUnavailable);
        CHECK(d.ar.probe_permission_for_read_tier(ends, "Approval", "Read") ==
              AuthRoutes::TierProbe::kUnavailable);
        CHECK(rows() == 0);
        // A live credential for a principal without the grant is still a definitive refusal.
        CHECK(d.ar.probe_permission_for_read_tier(vic, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kDenied);
    }

    SECTION("an API token that is revoked after the route resolved it is unavailable, not denied") {
        DegradedReplica d(rig, &audit);
        auto raw = rig.api_tokens->create_token("t-gone", "opr", now);
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        REQUIRE(d.ar.resolve_session(bearer).has_value());
        auto listed = rig.api_tokens->list_tokens("opr");
        REQUIRE(listed.has_value());
        const auto it = std::find_if(listed->begin(), listed->end(), [](const auto& t) {
            return t.name == "t-gone";
        });
        REQUIRE(it != listed->end());
        REQUIRE(rig.api_tokens->revoke_token(it->token_id).value_or(false));
        CHECK_FALSE(d.ar.resolve_session(bearer).has_value()); // premise: the credential is dead
        CHECK(d.ar.probe_permission_for_read_tier(bearer, "Approval", "Approve") ==
              AuthRoutes::TierProbe::kUnavailable);
        CHECK(rows() == 0);
    }
}

// ── The approval read tier through the REAL probe, per credential class (#4654) ────────────
//
// The surfaces' own tests stub the Approval:Approve answer. These cases wire the production
// shape instead (`probe_permission_for_read_tier` behind the legacy list and the MCP list) so
// the credential, not the account behind it, picks the tier, and so a tier answer leaves no
// `auth.permission_required` row for any credential class.
namespace {

struct ApprovalTierSurfaces {
    ForensicsVisRig& rig;
    DegradedReplica d;
    yuzu::test::ApprovalManagerPg approvals;
    std::string own_id;   // submitted by "opr"
    std::string other_id; // submitted by "submitter1"
    std::vector<std::string> audit_details; // approval.read rows from either surface
    // Every audit call from every surface as "action|result|detail" (owner admission, #4654 R8).
    std::vector<std::string> all_audit;
    yuzu::server::test::TestRouteSink sink;
    yuzu::server::test::TestRouteSink v1_sink;
    RestApiV1 api;
    // build_handler binds these by reference and reads them live: they must outlive the handler.
    bool mcp_read_only{false};
    bool mcp_disabled{false};
    yuzu::server::mcp::McpServer mcp;
    yuzu::server::mcp::McpServer::HandlerFn mcp_handler;

    static std::string mint(ApprovalManager& mgr, const std::string& submitter) {
        auto id = mgr.submit_bound("guardian.deploy.r1", submitter, "ostype = 'windows'",
                                   ApprovalOrigin::kGuardianDeploy,
                                   BoundRequest{R"({"definition":{"name":"Block RDP"},)"
                                                R"("targets":["host-1","host-2"]})",
                                                {"designer1"}});
        REQUIRE(id.has_value());
        return *id;
    }

    /// `owner_admission` wires the PRODUCTION gate (`require_permission`) and the owner-admission
    /// probe (#4654 R8) instead of the always-grant gate the read-tier cases use.
    ApprovalTierSurfaces(ForensicsVisRig& r, AuditStore* audit, bool owner_admission = false,
                         bool seed_tickets = true)
        : rig(r), d(r, audit) {
        if (seed_tickets) {
            own_id = mint(*approvals, "opr");
            other_id = mint(*approvals, "submitter1");
        }

        auto gate = [this, owner_admission](const httplib::Request& req, httplib::Response& res,
                                            const std::string& type, const std::string& op) {
            return !owner_admission || d.ar.require_permission(req, res, type, op);
        };
        approval::Deps deps;
        deps.approval_manager = approvals.get();
        deps.perm_fn = gate;
        deps.resolve_session_fn = [this](const httplib::Request& req) {
            return d.ar.resolve_session(req);
        };
        deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&, const std::string&,
                               const std::string& detail) {
            all_audit.push_back(action + "|" + result + "|" + detail);
            if (action == "approval.read")
                audit_details.push_back(detail);
            return true;
        };
        deps.tier_fn = tier_fn();
        if (owner_admission)
            deps.read_probe_fn = read_probe_fn();
        approval::register_approval_routes(sink, deps);

        auto auth_fn = [this](const httplib::Request& req,
                              httplib::Response&) -> std::optional<auth::Session> {
            return d.ar.resolve_session(req);
        };
        auto perm_fn = gate;
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string&, const std::string&,
                               const std::string& detail) {
            all_audit.push_back(action + "|" + result + "|" + detail);
            if (detail.rfind("surface=list", 0) == 0 && result == "success")
                audit_details.push_back(detail);
            return true;
        };
        auto agents_fn = []() -> nlohmann::json { return nlohmann::json::array(); };
        api.set_approval_tier_fn(tier_fn());
        if (owner_admission) {
            api.set_approval_read_probe_fn(read_probe_fn());
            mcp.set_approval_read_probe_fn(read_probe_fn());
        }
        api.register_routes(v1_sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr, /*approval_manager=*/approvals.get(),
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr);
        mcp.set_approval_tier_fn(tier_fn());
        mcp_handler = mcp.build_handler(
            std::move(auth_fn), std::move(perm_fn), std::move(audit_fn), std::move(agents_fn),
            /*rbac_store=*/&rig.rbac,
            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr, /*audit_store=*/nullptr, /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr, /*policy_store=*/nullptr, /*mgmt_store=*/nullptr,
            /*approval_manager=*/approvals.get(), /*schedule_engine=*/nullptr,
            mcp_read_only, mcp_disabled);
    }

    /// Runs, once per probe and BEFORE the real probe, when set: the route has already resolved the
    /// caller's session by then, so ending the credential here is "route session valid, probe
    /// lookup refused" (#4654 adb-4, CH-1).
    std::function<void(const httplib::Request&)> before_probe;

    /// The production wiring of server.cpp's `approval_tier_fn`: the real probe, through the same
    /// `tier_authority_from_probe` mapping server.cpp calls.
    ApprovalTierFn tier_fn() {
        return [this](const httplib::Request& req) -> std::optional<TierAuthority> {
            if (before_probe)
                before_probe(req);
            return tier_authority_from_probe(
                d.ar.probe_permission_for_read_tier(req, "Approval", "Approve"));
        };
    }

    /// The production owner-admission probe (server.cpp's `approval_read_probe_fn`), same mapping.
    ApprovalReadProbeFn read_probe_fn() {
        return [this](const httplib::Request& req) -> ApprovalReadProbe {
            if (before_probe)
                before_probe(req);
            return read_probe_from_probe(
                d.ar.probe_permission_for_read_tier(req, "Approval", "Read"));
        };
    }

    static std::unordered_map<std::string, std::string> creds(const httplib::Request& cred) {
        std::unordered_map<std::string, std::string> headers;
        for (const char* name : {"Cookie", "Authorization"})
            if (cred.has_header(name))
                headers[name] = cred.get_header_value(name);
        return headers;
    }

    /// One MCP tools/call as `cred`, answered raw (the owner cases assert status and body).
    httplib::Response mcp_call(const httplib::Request& cred, const std::string& tool,
                               const std::string& arguments = "{}") {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = R"({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":")" + tool +
                   R"(","arguments":)" + arguments + "}}";
        req.set_header("Content-Type", "application/json");
        for (const char* name : {"Cookie", "Authorization"})
            if (cred.has_header(name))
                req.set_header(name, cred.get_header_value(name));
        httplib::Response res;
        res.status = 200;
        mcp_handler(req, res);
        return res;
    }

    /// The ids of a row array, whatever the tier.
    static std::set<std::string> ids_of(const nlohmann::json& rows) {
        std::set<std::string> out;
        REQUIRE(rows.is_array());
        for (const auto& row : rows)
            out.insert(row["id"].get<std::string>());
        return out;
    }

    /// True if any audit call on any surface carried this fragment.
    bool audited(const std::string& fragment) const {
        return std::any_of(all_audit.begin(), all_audit.end(), [&](const std::string& a) {
            return a.find(fragment) != std::string::npos;
        });
    }

    /// The set of ids shown IN FULL (a `request` member), per surface, for one credential.
    std::set<std::string> full_ids(const nlohmann::json& rows) {
        std::set<std::string> out;
        REQUIRE(rows.is_array());
        for (const auto& row : rows) {
            REQUIRE(row.contains("id"));
            if (row.contains("request"))
                out.insert(row["id"].get<std::string>());
            else
                CHECK(row["redacted"] == true);
        }
        return out;
    }

    std::set<std::string> legacy_full(const httplib::Request& cred) {
        std::unordered_map<std::string, std::string> headers;
        for (const char* name : {"Cookie", "Authorization"})
            if (cred.has_header(name))
                headers[name] = cred.get_header_value(name);
        auto res = sink.Get("/api/approvals", headers);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return full_ids(nlohmann::json::parse(res->body)["approvals"]);
    }

    std::set<std::string> v1_full(const httplib::Request& cred) {
        std::unordered_map<std::string, std::string> headers;
        for (const char* name : {"Cookie", "Authorization"})
            if (cred.has_header(name))
                headers[name] = cred.get_header_value(name);
        auto res = v1_sink.Get("/api/v1/approvals", headers);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return full_ids(nlohmann::json::parse(res->body)["data"]);
    }

    std::set<std::string> mcp_full(const httplib::Request& cred) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = R"({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"list_pending_approvals","arguments":{"status":"pending"}}})";
        req.set_header("Content-Type", "application/json");
        for (const char* name : {"Cookie", "Authorization"})
            if (cred.has_header(name))
                req.set_header(name, cred.get_header_value(name));
        httplib::Response res;
        res.status = 200;
        mcp_handler(req, res);
        auto body = nlohmann::json::parse(res.body);
        INFO("MCP answer: " << res.body);
        REQUIRE(body.contains("result"));
        return full_ids(body["result"]["structuredContent"]["approvals"]);
    }
};

} // namespace

TEST_CASE("read tier: the tier follows the CREDENTIAL, on the legacy list, v1 list and MCP list, and a tier "
          "answer writes no denial row",
          "[pg][auth_routes][authz_topology_floor][approval][read_tier]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "opr", "Operator"}).has_value()); // holds Approval:Approve
    REQUIRE(rig.rbac.assign_role({"user", "vic", "Viewer"}).has_value());   // does not
    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());
    const AuditQuery denial_rows{.action = "auth.permission_required", .limit = 50};
    auto denials = [&]() {
        auto r = audit.query(denial_rows);
        REQUIRE(r.has_value());
        return r->size();
    };
    const auto now = forensics_vis_now() + 3600;
    // The replica caches the RBAC enabled flag when it is built, so each section settles the flag
    // BEFORE it builds the surfaces.
    std::optional<ApprovalTierSurfaces> surfaces;
    auto make = [&]() -> ApprovalTierSurfaces& {
        surfaces.emplace(rig, &audit);
        return *surfaces;
    };
    const std::set<std::string> none;

    SECTION("a cookie session whose role holds Approval:Approve: everything in full") {
        auto& s = make();
        const std::set<std::string> both{s.own_id, s.other_id};
        auto opr = rig.cookie_request("opr", auth::Role::user);
        CHECK(s.legacy_full(opr) == both);
        CHECK(s.v1_full(opr) == both);
        CHECK(s.mcp_full(opr) == both);
    }
    SECTION("a cookie session without Approval:Approve: only the ticket it submitted in full") {
        auto& s = make();
        const auto vic_id = ApprovalTierSurfaces::mint(*s.approvals, "vic");
        auto vic = rig.cookie_request("vic", auth::Role::user);
        const std::set<std::string> mine{vic_id};
        CHECK(s.legacy_full(vic) == mine);
        CHECK(s.v1_full(vic) == mine);
        CHECK(s.mcp_full(vic) == mine);
    }
    SECTION("a readonly MCP token of an Operator owner: another's ticket reduced, its own full") {
        auto& s = make();
        const std::set<std::string> own_only{s.own_id};
        auto raw = rig.api_tokens->create_token("mcp-ro", "opr", now, "", "readonly");
        REQUIRE(raw.has_value());
        auto bearer = rig.bearer_request(*raw);
        CHECK(s.mcp_full(bearer) == own_only);
    }
    SECTION("an operator-tier MCP token of an Operator owner: another's ticket reduced, own full") {
        auto& s = make();
        const std::set<std::string> own_only{s.own_id};
        auto raw = rig.api_tokens->create_token("mcp-op", "opr", now, "", "operator");
        REQUIRE(raw.has_value());
        CHECK(s.mcp_full(rig.bearer_request(*raw)) == own_only);
    }
    SECTION("a supervised MCP token of an Operator owner: everything in full") {
        auto& s = make();
        const std::set<std::string> both{s.own_id, s.other_id};
        auto raw = rig.api_tokens->create_token("mcp-sup", "opr", now, "", "supervised");
        REQUIRE(raw.has_value());
        CHECK(s.mcp_full(rig.bearer_request(*raw)) == both);
    }
    SECTION("an ordinary API token follows its owner's grant") {
        auto& s = make();
        const std::set<std::string> both{s.own_id, s.other_id};
        auto raw = rig.api_tokens->create_token("t-opr", "opr", now);
        REQUIRE(raw.has_value());
        CHECK(s.legacy_full(rig.bearer_request(*raw)) == both);
        CHECK(s.v1_full(rig.bearer_request(*raw)) == both);
        auto raw_vic = rig.api_tokens->create_token("t-vic", "vic", now);
        REQUIRE(raw_vic.has_value());
        CHECK(s.legacy_full(rig.bearer_request(*raw_vic)) == none);
        CHECK(s.v1_full(rig.bearer_request(*raw_vic)) == none);
    }
    SECTION("RBAC off: an admin sees full rows, a non-admin only the ticket it submitted") {
        rig.rbac.set_rbac_enabled(false);
        auto& s = make();
        const std::set<std::string> both{s.own_id, s.other_id};
        const std::set<std::string> own_only{s.own_id};
        auto admin = rig.cookie_request("admin1", auth::Role::admin);
        CHECK(s.legacy_full(admin) == both);
        CHECK(s.v1_full(admin) == both);
        CHECK(s.mcp_full(admin) == both);
        // "opr" is a plain user with RBAC off: reduced except its own ticket.
        auto opr = rig.cookie_request("opr", auth::Role::user);
        CHECK(s.legacy_full(opr) == own_only);
        CHECK(s.v1_full(opr) == own_only);
        CHECK(s.mcp_full(opr) == own_only);
    }

    // No credential class, allowed or denied, left a denial row (owner ruling R6).
    CHECK(denials() == 0);
}

// ── Owner admission through the REAL gate and probe (#4654 R8/R8a) ─────────────────────────
//
// A submitter who does not hold Approval:Read reads only their OWN tickets, on the legacy list and
// count, the v1 list, count and detail, and the two MCP tools. A service-scoped token and an
// engine principal never do, in either RBAC state; an RBAC store that cannot be read is a 503.
// The surfaces' own tests stub the probe and the gate; these wire the production pair
// (`require_permission` + `probe_permission_for_read_tier`) over a real RbacStore.
TEST_CASE("owner admission: a user with no Approval:Read reads only their own tickets on every "
          "surface, and every refusal leaves the standard denial row",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());
    auto denials = [&]() {
        auto r = audit.query(AuditQuery{.action = "auth.permission_required", .limit = 200});
        REQUIRE(r.has_value());
        return r->size();
    };

    // "nora" has no role at all under RBAC on.
    auto nora = rig.cookie_request("nora", auth::Role::user);
    ApprovalTierSurfaces s(rig, &audit, /*owner_admission=*/true);
    const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "nora");
    const auto mine2 = ApprovalTierSurfaces::mint(*s.approvals, "nora");
    // Premise: she is definitively refused Approval:Read (not unavailable).
    REQUIRE(s.d.ar.probe_permission_for_read_tier(nora, "Approval", "Read") ==
            AuthRoutes::TierProbe::kDenied);
    const std::set<std::string> own{mine, mine2};
    const auto creds = ApprovalTierSurfaces::creds(nora);

    SECTION("lists answer exactly her own tickets, in full, with admission=owner") {
        auto legacy = s.sink.Get("/api/approvals", creds);
        REQUIRE(legacy);
        REQUIRE(legacy->status == 200);
        const auto lbody = nlohmann::json::parse(legacy->body);
        const auto lrows = lbody["approvals"];
        CHECK(ApprovalTierSurfaces::ids_of(lrows) == own);
        CHECK(s.full_ids(lrows) == own); // every one in full
        REQUIRE(lbody.contains("admission"));
        CHECK(lbody["admission"] == "owner"); // #4654 arch-1: the owner marker, top level
        auto v1 = s.v1_sink.Get("/api/v1/approvals", creds);
        REQUIRE(v1);
        REQUIRE(v1->status == 200);
        const auto v1body = nlohmann::json::parse(v1->body);
        CHECK(ApprovalTierSurfaces::ids_of(v1body["data"]) == own);
        REQUIRE(v1body.contains("admission"));
        CHECK(v1body["admission"] == "owner");
        auto mcp = s.mcp_call(nora, "list_pending_approvals", R"({"status":"pending"})");
        REQUIRE(mcp.status == 200);
        const auto mbody = nlohmann::json::parse(mcp.body);
        REQUIRE(mbody.contains("result"));
        CHECK(ApprovalTierSurfaces::ids_of(mbody["result"]["structuredContent"]["approvals"]) == own);
        REQUIRE(mbody.contains("result"));
        REQUIRE(mbody["result"].contains("structuredContent"));
        REQUIRE(mbody["result"]["structuredContent"].contains("admission"));
        CHECK(mbody["result"]["structuredContent"]["admission"] == "owner");
        // content[].text stays the bare approvals array, so the marker is not there (it has no
        // object to live in); structuredContent is the channel that carries it.
        CHECK(nlohmann::json::parse(mbody["result"]["content"][0]["text"].get<std::string>())
                  .is_array());
        CHECK(s.audited("approval.read|success|surface=legacy_list count=2 full=2 reduced=0 admission=owner"));
        CHECK(s.audited("approval.read|success|surface=list count=2 full=2 reduced=0 admission=owner"));
        CHECK(s.audited("mcp.list_pending_approvals|success|surface=list count=2 full=2 reduced=0 admission=owner"));
        CHECK(denials() == 0); // owner admission is not a refused attempt
    }
    SECTION("counts answer her own pending count") {
        auto legacy = s.sink.Get("/api/approvals/pending/count", creds);
        REQUIRE(legacy);
        REQUIRE(legacy->status == 200);
        const auto lbody = nlohmann::json::parse(legacy->body);
        CHECK(lbody["count"] == 2); // the fleet has 4
        REQUIRE(lbody.contains("admission"));
        CHECK(lbody["admission"] == "owner");
        auto v1 = s.v1_sink.Get("/api/v1/approvals/pending/count", creds);
        REQUIRE(v1);
        REQUIRE(v1->status == 200);
        const auto v1body = nlohmann::json::parse(v1->body);
        CHECK(v1body["data"]["count"] == 2);
        REQUIRE(v1body.contains("admission"));
        CHECK(v1body["admission"] == "owner");
        auto mcp = s.mcp_call(nora, "get_pending_approval_count");
        REQUIRE(mcp.status == 200);
        const auto mbody = nlohmann::json::parse(mcp.body);
        CHECK(mbody["result"]["structuredContent"]["count"] == 2);
        REQUIRE(mbody.contains("result"));
        REQUIRE(mbody["result"].contains("structuredContent"));
        REQUIRE(mbody["result"]["structuredContent"].contains("admission"));
        CHECK(mbody["result"]["structuredContent"]["admission"] == "owner");
        // The text channel of the count is the same object, so it carries the marker too.
        const auto text = nlohmann::json::parse(mbody["result"]["content"][0]["text"].get<std::string>());
        REQUIRE(text.contains("admission"));
        CHECK(text["admission"] == "owner");
        CHECK(s.audited("approval.read|success|surface=count count=2 admission=owner"));
        CHECK(s.audited("mcp.get_pending_approval_count|success|surface=count count=2 admission=owner"));
        CHECK(denials() == 0);
    }
    SECTION("the single-ticket route serves her own ticket and refuses anyone else's and a missing id") {
        auto own_res = s.v1_sink.Get("/api/v1/approvals/" + mine, creds);
        REQUIRE(own_res);
        REQUIRE(own_res->status == 200);
        const auto row = nlohmann::json::parse(own_res->body)["data"];
        CHECK(row["id"] == mine);
        CHECK(row.contains("request")); // full
        CHECK(nlohmann::json::parse(own_res->body)["admission"] == "owner");
        CHECK(s.audited("approval.read|success|status=pending tier=full admission=owner"));
        CHECK(denials() == 0);

        auto theirs = s.v1_sink.Get("/api/v1/approvals/" + s.other_id, creds);
        REQUIRE(theirs);
        CHECK(theirs->status == 403);
        CHECK(theirs->body.find("host-1") == std::string::npos);
        CHECK(denials() == 1); // the standard auth.permission_required row
        auto missing = s.v1_sink.Get("/api/v1/approvals/0123456789abcdef0123456789abcdef", creds);
        REQUIRE(missing);
        CHECK(missing->status == 403); // never 404: indistinguishable from another caller's id
        CHECK(denials() == 2);
    }
    SECTION("a submitted_by naming someone else is refused with the standard denial row") {
        auto legacy = s.sink.Get("/api/approvals?submitted_by=submitter1", creds);
        REQUIRE(legacy);
        CHECK(legacy->status == 403);
        auto v1 = s.v1_sink.Get("/api/v1/approvals?submitted_by=submitter1", creds);
        REQUIRE(v1);
        CHECK(v1->status == 403);
        auto mcp = s.mcp_call(nora, "list_pending_approvals", R"({"submitted_by":"submitter1"})");
        CHECK(mcp.status == 403);
        CHECK(denials() == 3);
        CHECK(s.all_audit.empty()); // no approval.read row for a refusal
    }
}

// #4654 qe-1 (ruling R8a): a caller WITHOUT Approval:Read who has submitted NOTHING is not refused:
// every surface answers 200 with an empty list or a count of 0, marked admission:"owner", plus a
// success audit row. Pinned so changing it (a 403, say) is a deliberate decision.
TEST_CASE("owner admission: a caller with no Approval:Read and no tickets gets an empty or zero "
          "answer marked admission owner on every surface, never a refusal",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());

    auto nora = rig.cookie_request("nora", auth::Role::user); // no role: no Approval:Read
    // The fleet is NOT empty (two tickets by others); nora has submitted none.
    ApprovalTierSurfaces s(rig, &audit, /*owner_admission=*/true, /*seed_tickets=*/true);
    REQUIRE(s.d.ar.probe_permission_for_read_tier(nora, "Approval", "Read") ==
            AuthRoutes::TierProbe::kDenied);
    const auto creds = ApprovalTierSurfaces::creds(nora);

    auto legacy_list = s.sink.Get("/api/approvals", creds);
    REQUIRE(legacy_list);
    REQUIRE(legacy_list->status == 200);
    const auto ll = nlohmann::json::parse(legacy_list->body);
    CHECK(ll["approvals"].is_array());
    CHECK(ll["approvals"].empty());
    REQUIRE(ll.contains("admission"));
    CHECK(ll["admission"] == "owner");

    auto legacy_count = s.sink.Get("/api/approvals/pending/count", creds);
    REQUIRE(legacy_count);
    REQUIRE(legacy_count->status == 200);
    const auto lc = nlohmann::json::parse(legacy_count->body);
    CHECK(lc["count"] == 0); // the fleet has 2
    REQUIRE(lc.contains("admission"));
    CHECK(lc["admission"] == "owner");

    auto v1_list = s.v1_sink.Get("/api/v1/approvals", creds);
    REQUIRE(v1_list);
    REQUIRE(v1_list->status == 200);
    const auto vl = nlohmann::json::parse(v1_list->body);
    CHECK(vl["data"].is_array());
    CHECK(vl["data"].empty());
    CHECK(vl["pagination"]["total"] == 0);
    REQUIRE(vl.contains("admission"));
    CHECK(vl["admission"] == "owner");

    auto v1_count = s.v1_sink.Get("/api/v1/approvals/pending/count", creds);
    REQUIRE(v1_count);
    REQUIRE(v1_count->status == 200);
    const auto vc = nlohmann::json::parse(v1_count->body);
    CHECK(vc["data"]["count"] == 0);
    REQUIRE(vc.contains("admission"));
    CHECK(vc["admission"] == "owner");

    auto mcp_list = s.mcp_call(nora, "list_pending_approvals", R"({"status":"pending"})");
    REQUIRE(mcp_list.status == 200);
    const auto ml = nlohmann::json::parse(mcp_list.body);
    REQUIRE(ml.contains("result"));
    CHECK(ml["result"]["structuredContent"]["approvals"].empty());
    REQUIRE(ml.contains("result"));
    REQUIRE(ml["result"].contains("structuredContent"));
    REQUIRE(ml["result"]["structuredContent"].contains("admission"));
    CHECK(ml["result"]["structuredContent"]["admission"] == "owner");

    auto mcp_count = s.mcp_call(nora, "get_pending_approval_count");
    REQUIRE(mcp_count.status == 200);
    const auto mc = nlohmann::json::parse(mcp_count.body);
    REQUIRE(mc.contains("result"));
    CHECK(mc["result"]["structuredContent"]["count"] == 0);
    REQUIRE(mc.contains("result"));
    REQUIRE(mc["result"].contains("structuredContent"));
    REQUIRE(mc["result"]["structuredContent"].contains("admission"));
    CHECK(mc["result"]["structuredContent"]["admission"] == "owner");

    // The reads are audited as ordinary owner reads, and nothing was refused.
    CHECK(s.audited("approval.read|success|surface=legacy_list count=0 full=0 reduced=0 admission=owner"));
    CHECK(s.audited("approval.read|success|surface=list count=0 full=0 reduced=0 admission=owner"));
    CHECK(s.audited("approval.read|success|surface=count count=0 admission=owner"));
    CHECK(s.audited("mcp.list_pending_approvals|success|surface=list count=0 full=0 reduced=0 admission=owner"));
    CHECK(s.audited("mcp.get_pending_approval_count|success|surface=count count=0 admission=owner"));
    auto denial = audit.query(AuditQuery{.action = "auth.permission_required", .limit = 50});
    REQUIRE(denial.has_value());
    CHECK(denial->empty());
}

// #4654 qe-3 (ruling 2026-12-12): an ordinary, non-service-scoped user API token or MCP token whose
// OWNER lacks Approval:Read reads its owner's own tickets, through the real gate and the real
// probe. This is the access-widening arm of owner admission, so it is pinned with an executing
// test: the token's session is its owner's, and nothing else is shown.
TEST_CASE("owner admission: an ordinary API token and an ordinary MCP token whose owner lacks "
          "Approval:Read read only their owner's tickets, marked admission owner",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    const auto now = forensics_vis_now() + 3600;
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
    REQUIRE(audit_db.available());
    yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit(audit_pool);
    REQUIRE(audit.is_open());
    (void)rig.cookie_request("nora", auth::Role::user); // the account exists; it holds no role

    ApprovalTierSurfaces s(rig, &audit, /*owner_admission=*/true); // two tickets by others
    const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "nora");
    const auto mine2 = ApprovalTierSurfaces::mint(*s.approvals, "nora");
    const std::set<std::string> own{mine, mine2};

    auto plain = rig.api_tokens->create_token("t-nora", "nora", now);
    REQUIRE(plain.has_value());
    auto mcp_ro = rig.api_tokens->create_token("t-nora-mcp", "nora", now, "", "readonly");
    REQUIRE(mcp_ro.has_value());
    auto denied_row_count = [&]() {
        auto r = audit.query(AuditQuery{.action = "auth.permission_required", .limit = 200});
        REQUIRE(r.has_value());
        return r->size();
    };

    SECTION("a plain API token, on the legacy routes, v1 and MCP") {
        const auto bearer = rig.bearer_request(*plain);
        // Premise: the credential resolves to nora and is refused Approval:Read, definitively.
        REQUIRE(s.d.ar.probe_permission_for_read_tier(bearer, "Approval", "Read") ==
                AuthRoutes::TierProbe::kDenied);
        const auto creds = ApprovalTierSurfaces::creds(bearer);

        auto legacy = s.sink.Get("/api/approvals", creds);
        REQUIRE(legacy);
        REQUIRE(legacy->status == 200);
        const auto lb = nlohmann::json::parse(legacy->body);
        CHECK(ApprovalTierSurfaces::ids_of(lb["approvals"]) == own);
        REQUIRE(lb.contains("admission"));
        CHECK(lb["admission"] == "owner");
        auto legacy_count = s.sink.Get("/api/approvals/pending/count", creds);
        REQUIRE(legacy_count);
        REQUIRE(legacy_count->status == 200);
        CHECK(nlohmann::json::parse(legacy_count->body)["count"] == 2);

        auto v1 = s.v1_sink.Get("/api/v1/approvals", creds);
        REQUIRE(v1);
        REQUIRE(v1->status == 200);
        const auto vb = nlohmann::json::parse(v1->body);
        CHECK(ApprovalTierSurfaces::ids_of(vb["data"]) == own);
        REQUIRE(vb.contains("admission"));
        CHECK(vb["admission"] == "owner");
        auto v1_count = s.v1_sink.Get("/api/v1/approvals/pending/count", creds);
        REQUIRE(v1_count);
        REQUIRE(v1_count->status == 200);
        CHECK(nlohmann::json::parse(v1_count->body)["data"]["count"] == 2);
        auto detail = s.v1_sink.Get("/api/v1/approvals/" + mine, creds);
        REQUIRE(detail);
        REQUIRE(detail->status == 200);
        const auto db = nlohmann::json::parse(detail->body);
        CHECK(db["data"]["id"] == mine);
        CHECK(db["data"].contains("request")); // full, by the submitter rule
        REQUIRE(db.contains("admission"));
        CHECK(db["admission"] == "owner");

        auto mcp = s.mcp_call(bearer, "list_pending_approvals", R"({"status":"pending"})");
        REQUIRE(mcp.status == 200);
        const auto mb = nlohmann::json::parse(mcp.body);
        REQUIRE(mb.contains("result"));
        CHECK(ApprovalTierSurfaces::ids_of(mb["result"]["structuredContent"]["approvals"]) == own);

        // Another person's ticket stays refused with the standard gate denial.
        auto theirs = s.v1_sink.Get("/api/v1/approvals/" + s.other_id, creds);
        REQUIRE(theirs);
        CHECK(theirs->status == 403);
        CHECK(theirs->body.find("host-1") == std::string::npos);
        CHECK(denied_row_count() == 1); // only that one refusal; the owner reads left no row
    }
    SECTION("a readonly-tier MCP token reads the same own-only view") {
        const auto bearer = rig.bearer_request(*mcp_ro);
        REQUIRE(s.d.ar.probe_permission_for_read_tier(bearer, "Approval", "Read") ==
                AuthRoutes::TierProbe::kDenied);
        auto list = s.mcp_call(bearer, "list_pending_approvals", R"({"status":"pending"})");
        REQUIRE(list.status == 200);
        const auto lb = nlohmann::json::parse(list.body);
        REQUIRE(lb.contains("result"));
        CHECK(ApprovalTierSurfaces::ids_of(lb["result"]["structuredContent"]["approvals"]) == own);
        REQUIRE(lb.contains("result"));
        REQUIRE(lb["result"].contains("structuredContent"));
        REQUIRE(lb["result"]["structuredContent"].contains("admission"));
        CHECK(lb["result"]["structuredContent"]["admission"] == "owner");
        auto count = s.mcp_call(bearer, "get_pending_approval_count");
        REQUIRE(count.status == 200);
        const auto cb = nlohmann::json::parse(count.body);
        REQUIRE(cb.contains("result"));
        CHECK(cb["result"]["structuredContent"]["count"] == 2);
        REQUIRE(cb.contains("result"));
        REQUIRE(cb["result"].contains("structuredContent"));
        REQUIRE(cb["result"]["structuredContent"].contains("admission"));
        CHECK(cb["result"]["structuredContent"]["admission"] == "owner");
        CHECK(denied_row_count() == 0);
    }
}

TEST_CASE("owner admission: a grant removed after submitting drops the caller to owner mode; a "
          "caller who holds Approval:Read is served exactly as before",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "olga", "Operator"}).has_value());
    auto olga = rig.cookie_request("olga", auth::Role::user);
    {
        ApprovalTierSurfaces s(rig, nullptr, /*owner_admission=*/true);
        REQUIRE(s.d.ar.probe_permission_for_read_tier(olga, "Approval", "Read") ==
                AuthRoutes::TierProbe::kAllowed);
        const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "olga");
        auto res = s.sink.Get("/api/approvals", ApprovalTierSurfaces::creds(olga));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto rows = nlohmann::json::parse(res->body)["approvals"];
        CHECK(ApprovalTierSurfaces::ids_of(rows) == std::set<std::string>{s.own_id, s.other_id, mine});
        CHECK_FALSE(s.audited("admission=owner"));
        // An Approval:Read holder's answer never carries the owner marker, on any surface
        // (#4654 arch-1), so a client can tell the queue from its own tickets.
        const auto creds = ApprovalTierSurfaces::creds(olga);
        CHECK_FALSE(nlohmann::json::parse(res->body).contains("admission"));
        for (const std::string path : {"/api/approvals/pending/count"}) {
            auto r = s.sink.Get(path, creds);
            REQUIRE(r);
            REQUIRE(r->status == 200);
            CHECK_FALSE(nlohmann::json::parse(r->body).contains("admission"));
        }
        for (const std::string& path : std::vector<std::string>{
                 "/api/v1/approvals", "/api/v1/approvals/pending/count", "/api/v1/approvals/" + mine}) {
            auto r = s.v1_sink.Get(path, creds);
            REQUIRE(r);
            REQUIRE(r->status == 200);
            CHECK_FALSE(nlohmann::json::parse(r->body).contains("admission"));
        }
        for (const char* tool : {"list_pending_approvals", "get_pending_approval_count"}) {
            auto r = s.mcp_call(olga, tool);
            REQUIRE(r.status == 200);
            const auto b = nlohmann::json::parse(r.body);
            REQUIRE(b.contains("result")); // an errored call must not pass vacuously
            REQUIRE(b["result"].contains("structuredContent"));
            CHECK_FALSE(b["result"]["structuredContent"].contains("admission"));
        }
    }
    REQUIRE(rig.rbac.unassign_role("user", "olga", "Operator").has_value());
    {
        ApprovalTierSurfaces s(rig, nullptr, /*owner_admission=*/true);
        REQUIRE(s.d.ar.probe_permission_for_read_tier(olga, "Approval", "Read") ==
                AuthRoutes::TierProbe::kDenied);
        const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "olga");
        auto res = s.sink.Get("/api/approvals", ApprovalTierSurfaces::creds(olga));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(ApprovalTierSurfaces::ids_of(nlohmann::json::parse(res->body)["approvals"]) ==
              std::set<std::string>{mine});
        CHECK(nlohmann::json::parse(res->body)["admission"] == "owner");
        CHECK(s.audited("admission=owner"));
    }
}

TEST_CASE("owner admission: a service-scoped token or an engine principal is refused on every "
          "surface in both RBAC states, though the minting account submitted the ticket",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    const auto now = forensics_vis_now() + 3600;
    for (const bool rbac_on : {true, false}) {
        ForensicsVisRig rig;
        rig.rbac.set_rbac_enabled(rbac_on);
        INFO("RBAC " << (rbac_on ? "on" : "off"));
        // "minter" holds no Approval:Read under RBAC on, and is an ordinary non-admin user.
        (void)rig.cookie_request("minter", auth::Role::user);
        REQUIRE(rig.auth_mgr.upsert_user("owner-rt", "password1234", auth::Role::admin));
        REQUIRE(rig.engines->create("Owner Admission Engine", "owner-rt", "owner admission test",
                                    "internal", "admin", "engine:oa")
                    .has_value());
        auto svc = rig.api_tokens->create_token("svc", "minter", now, "billing");
        REQUIRE(svc.has_value());
        auto svc_mcp = rig.api_tokens->create_token("svc-mcp", "minter", now, "billing", "operator");
        REQUIRE(svc_mcp.has_value());
        auto eng = rig.api_tokens->create_token("eng", "engine:oa", now, "", "readonly", "engine");
        REQUIRE(eng.has_value());

        ApprovalTierSurfaces s(rig, nullptr, /*owner_admission=*/true);
        const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "minter");

        for (const auto& [label, bearer] :
             {std::pair<const char*, httplib::Request>{"service-scoped", rig.bearer_request(*svc)},
              {"engine", rig.bearer_request(*eng)}}) {
            INFO(label);
            const auto creds = ApprovalTierSurfaces::creds(bearer);
            for (const std::string path : {"/api/approvals", "/api/approvals/pending/count"}) {
                auto res = s.sink.Get(path, creds);
                REQUIRE(res);
                CHECK(res->status == 403);
                CHECK(res->body.find(mine) == std::string::npos);
            }
            for (const std::string& path : std::vector<std::string>{
                     "/api/v1/approvals", "/api/v1/approvals/pending/count",
                     "/api/v1/approvals/" + mine}) {
                auto res = s.v1_sink.Get(path, creds);
                REQUIRE(res);
                CHECK(res->status == 403);
                CHECK(res->body.find(mine) == std::string::npos);
            }
        }
        // MCP: the service-scoped token with an operator tier, on both tools.
        for (const char* tool : {"list_pending_approvals", "get_pending_approval_count"}) {
            auto res = s.mcp_call(rig.bearer_request(*svc_mcp), tool);
            INFO(tool << " -> " << res.status << " " << res.body);
            // Refused either by the tool's service-scope class (a JSON-RPC error) or by the gate (403).
            CHECK((res.status == 403 || nlohmann::json::parse(res.body).contains("error")));
            CHECK_FALSE(nlohmann::json::parse(res.body).contains("result"));
            CHECK(res.body.find(mine) == std::string::npos);
        }
        CHECK_FALSE(s.audited("admission=owner"));
        CHECK_FALSE(s.audited("approval.read|success"));
    }
}

// #4654 adb-1, adb-4, CH-1: the route authenticates the caller, then the probe looks the session up
// AGAIN. When that second lookup finds nothing (a session or token that ended in between, or a
// degraded SessionStore) the answer is "could not confirm": 503 on every surface, never an
// owner-mode 200 for a holder of Approval:Read, never reduced rows for an approver. The hook ends
// the caller's credential through the production path (`invalidate_session`) after the route's own
// lookup and before the real probe, so the real `probe_permission_for_read_tier` is what answers.
TEST_CASE("read tier and owner admission: a session the probe cannot confirm is a 503 on every "
          "surface, never an owner-mode or reduced answer",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission][read_tier]") {
    ForensicsVisRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.rbac.assign_role({"user", "olga", "Operator"}).has_value()); // Read + Approve
    // "nora" has no role at all: without the fix she would be served as the owner.
    for (const std::string who : {"olga", "nora"}) {
        INFO("caller " << who);
        // Declared BEFORE `s`: `s.before_probe` holds a reference to `ended`, so `ended` must
        // outlive `s` (#4654 cpps-4).
        int ended = 0;
        auto end_session = [&](const httplib::Request& req) {
            const std::string cookie = req.get_header_value("Cookie");
            const std::string prefix = "yuzu_session=";
            REQUIRE(cookie.rfind(prefix, 0) == 0);
            if (rig.auth_mgr.invalidate_session(cookie.substr(prefix.size())))
                ++ended;
        };
        ApprovalTierSurfaces s(rig, nullptr, /*owner_admission=*/true);
        const auto mine = ApprovalTierSurfaces::mint(*s.approvals, who);
        // A fresh, valid session per request: the hook kills the one it is handed.
        auto fresh = [&]() {
            return ApprovalTierSurfaces::creds(rig.cookie_request(who, auth::Role::user));
        };

        // Premise: with no fault the same caller is served.
        {
            auto ok = s.sink.Get("/api/approvals", fresh());
            REQUIRE(ok);
            REQUIRE(ok->status == 200);
        }
        s.all_audit.clear(); // the premise request audited its own success; only the faults follow
        s.before_probe = end_session;

        for (const std::string path : {"/api/approvals", "/api/approvals/pending/count"}) {
            INFO("legacy " << path);
            const int before = ended;
            auto res = s.sink.Get(path, fresh());
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(res->body.find(mine) == std::string::npos);
            CHECK(ended > before); // positive control: the fault fired
        }
        for (const std::string& path : std::vector<std::string>{
                 "/api/v1/approvals", "/api/v1/approvals/pending/count",
                 "/api/v1/approvals/" + mine}) {
            INFO("v1 " << path);
            const int before = ended;
            auto res = s.v1_sink.Get(path, fresh());
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(res->body.find(mine) == std::string::npos);
            CHECK(ended > before);
        }
        for (const char* tool : {"list_pending_approvals", "get_pending_approval_count"}) {
            INFO("mcp " << tool);
            const int before = ended;
            auto res = s.mcp_call(rig.cookie_request(who, auth::Role::user), tool);
            CHECK(res.body.find(mine) == std::string::npos);
            // The specific refusal (an internal error, message `approval read tier unavailable`;
            // mcp_server.cpp), not any error (#4654 g8-qe-1).
            const auto body = nlohmann::json::parse(res.body);
            REQUIRE(body.contains("error"));
            CHECK(body["error"]["code"] == -32603);
            CHECK(body["error"]["message"] == "approval read tier unavailable");
            CHECK(ended > before);
        }
        CHECK_FALSE(s.audited("admission=owner"));
        CHECK_FALSE(s.audited("approval.read|success"));
    }
}

TEST_CASE("owner admission: an RBAC store that cannot be read is a 503 with no rows and no owner "
          "admission; with RBAC off a non-admin already holds Read and is not in owner mode",
          "[pg][auth_routes][authz_topology_floor][approval][owner_admission]") {
    ForensicsVisRig rig;
    SECTION("RBAC unavailable") {
        rig.rbac.set_rbac_enabled(true);
        auto nora = rig.cookie_request("nora", auth::Role::user);
        yuzu::test::PostgresTestDb audit_db{authz_floor_audit_tpl};
        REQUIRE(audit_db.available());
        yuzu::server::pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
        AuditStore audit(audit_pool);
        REQUIRE(audit.is_open());
        ApprovalTierSurfaces s(rig, &audit, /*owner_admission=*/true);
        const auto mine = ApprovalTierSurfaces::mint(*s.approvals, "nora");
        RoleReadFault fault(rig.rbac_bundle.dsn());
        fault.arm();
        const auto creds = ApprovalTierSurfaces::creds(nora);
        for (const std::string path : {"/api/approvals", "/api/approvals/pending/count"}) {
            auto res = s.sink.Get(path, creds);
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(res->body.find(mine) == std::string::npos);
        }
        for (const std::string& path : std::vector<std::string>{
                 "/api/v1/approvals", "/api/v1/approvals/pending/count",
                 "/api/v1/approvals/" + mine}) {
            auto res = s.v1_sink.Get(path, creds);
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(res->body.find(mine) == std::string::npos);
        }
        for (const char* tool : {"list_pending_approvals", "get_pending_approval_count"}) {
            auto res = s.mcp_call(nora, tool);
            CHECK(res.body.find(mine) == std::string::npos);
            CHECK(nlohmann::json::parse(res.body).contains("error"));
        }
        CHECK_FALSE(s.audited("admission=owner"));
        CHECK_FALSE(s.audited("approval.read|success"));
        // Every REST refusal writes the failure row (#4654 adb-2): the five REST routes asked above.
        for (const char* surface : {"legacy_list", "legacy_count", "list", "count", "detail"})
            CHECK(s.audited(std::string("approval.read|failure|read tier unavailable; surface=") +
                            surface));
        auto rows = audit.query(AuditQuery{.action = "auth.permission_required", .limit = 50});
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
    }
    SECTION("RBAC off: a non-admin holds Approval:Read by the legacy rule") {
        rig.rbac.set_rbac_enabled(false);
        auto opr = rig.cookie_request("opr", auth::Role::user);
        ApprovalTierSurfaces s(rig, nullptr, /*owner_admission=*/true);
        REQUIRE(s.d.ar.probe_permission_for_read_tier(opr, "Approval", "Read") ==
                AuthRoutes::TierProbe::kAllowed);
        auto res = s.sink.Get("/api/approvals", ApprovalTierSurfaces::creds(opr));
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(ApprovalTierSurfaces::ids_of(nlohmann::json::parse(res->body)["approvals"]) ==
              std::set<std::string>{s.own_id, s.other_id}); // the whole queue
        CHECK_FALSE(s.audited("admission=owner"));
    }
}
