/**
 * test_auth_routes.cpp — Unit tests for AuthRoutes session resolution and audit
 * event construction.
 *
 * Regression coverage for the audit-trail bug where AuthRoutes::make_audit_event
 * resolved the principal from session cookies only, leaving `principal=""` on
 * every audit row written by an API-token-authenticated request (REST automation
 * and every MCP tool call). The fix extracted resolve_session(req), used by
 * require_auth, make_audit_event, and emit_event alike. These tests lock that
 * helper's three-branch contract (cookie / Bearer / X-Yuzu-Token) so future
 * refactors cannot silently re-introduce the gap.
 */

#include "auth_routes.hpp"
#include "mcp_server.hpp"
#include "mcp_stream.hpp"

#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "dashboard_api_routes.hpp"
#include "test_route_sink.hpp"
#include "request_credential_pin.hpp"
#include "test_analytics_pg_helper.hpp" // AnalyticsEventStorePg — ADR-0049 PG port
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg — PR 4.1 PG port
#include "test_tag_store_pg_helper.hpp" // TagStorePg — ADR-0050 PG port
#include "oidc_principal.hpp"
#include "saml_principal.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp" // PgConn/PgResult — the CH-4 saboteur's second connection
#include "rbac_store.hpp"
#include "service_scope_policy.hpp"
#include "tag_store.hpp"
#include "test_auth_db_rbac_pg_template.hpp" // AuthDbPg + rbac_store: the minter-authority rig
#include "../test_helpers.hpp" // YUZU_REQUIRE_PG_DB_TPL / PgTestTemplate / TempDbFile
#include "../test_log_capture.hpp" // yuzu::test::LogCapture / stray_control_bytes
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/scim_store.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <httplib.h>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using namespace yuzu::server;
namespace pg = yuzu::server::pg;

namespace {

/// The server hands the auth layer the catalogue lookup that names the MCP tools in a
/// supervised-tier refusal; a test that builds AuthRoutes itself does the same.
void wire_approval_tools(AuthRoutes& ar) {
    ar.set_approval_gated_tools_fn([](std::string_view securable, std::string_view op) {
        return mcp::approval_gated_tools_for_pair(securable, op);
    });
}

/// Holds every store + ref AuthRoutes needs so the test body stays compact.
/// Stores that the methods under test do not dereference (RbacStore,
/// ManagementGroupStore, TagStore, AuditStore) are passed as nullptr to keep
/// setup minimal — see auth_routes.cpp:289-344 for the read set.
struct AuthRoutesFixture {
    Config cfg{};
    yuzu::MetricsRegistry metrics; // wired so synthesize_token_session's counters fire (review #DG-5)
    auth::AuthManager auth_mgr{};
    fs::path tmp_dir;
    // ApiTokenStore ported to Postgres (PR 4.1) — clones an ephemeral database
    // via the shared ApiTokenStorePg helper. Constructing this fixture now
    // SKIPs the current TEST_CASE when YUZU_TEST_POSTGRES_DSN is unset, and
    // FAILs when it is set but broken (same posture as every other [pg] test).
    yuzu::test::ApiTokenStorePg api_tokens;
    yuzu::test::AnalyticsEventStorePg analytics;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;  // empty
    std::unique_ptr<AuthRoutes> ar;

    AuthRoutesFixture() {
        // Per-fixture unique tmp dir so concurrent Catch2 runs (`-j`) cannot
        // race on shared SQLite files. PID alone is not enough — every test
        // case in the same process shares it.
        static std::atomic<unsigned> seq{0};
        tmp_dir = fs::temp_directory_path() /
                  ("yuzu_auth_routes_test_" + std::to_string(::getpid()) + "_" +
                   std::to_string(seq.fetch_add(1)));
        fs::create_directories(tmp_dir);

        // Register a known user so synthesize_token_session resolves a real role.
        REQUIRE(auth_mgr.upsert_user("test_user", "test_password", auth::Role::admin));
        auth_mgr.set_metrics_registry(&metrics);

        ar = std::make_unique<AuthRoutes>(
            cfg, auth_mgr,
            /*rbac_store=*/nullptr,
            api_tokens.get(),
            /*audit_store=*/nullptr,
            /*mgmt_group_store=*/nullptr,
            /*tag_store=*/nullptr,
            analytics.get(),
            oidc_mu, oidc_provider);
        wire_approval_tools(*ar);
    }

    ~AuthRoutesFixture() {
        std::error_code ec;
        // Drop stores before removing the directory so file handles close cleanly.
        ar.reset();
        analytics.reset();
        api_tokens.reset();
        fs::remove_all(tmp_dir, ec);
    }

    std::string mint_token() {
        auto raw = api_tokens->create_token("unit-test", "test_user");
        REQUIRE(raw.has_value());
        return *raw;
    }

    // Read a metric counter value (matches HardenedHarness::counter,
    // test_auth_routes_hardened.cpp — same review-#1735-derived pattern).
    double counter(const std::string& name, const yuzu::Labels& labels = {}) {
        return labels.empty() ? metrics.counter(name).value()
                              : metrics.counter(name, labels).value();
    }
};

httplib::Request request_with_header(const std::string& name, const std::string& value) {
    httplib::Request req;
    req.headers.emplace(name, value);
    return req;
}

int64_t service_scope_flip_now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Distinct template name from every other file's "rbacstore*" registrations
// (test_authz_gates.cpp's "rbacstore_authzgates", test_list_read_confinement.cpp's
// "rbacstore", test_engine_principal_integration.cpp's "rbacstore_integ") —
// same registry, no shared-state risk.
yuzu::test::PgTestTemplate service_scope_flip_rbac_tpl{
    "rbacstore_svcscopeflip", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac (svc scope flip) template: store failed to migrate/seed");
    }};

/// Minimal real-RBAC rig for `AuthRoutes::require_permission`'s and
/// `require_scoped_permission`'s service-scoped branches (#2298 PR 3 — the
/// flip). `mgmt_group_store_` stays nullptr (neither function under test
/// consults it directly; `confine_agent_target` does, and `GatesRig` in
/// test_authz_gates.cpp is the fuller rig for that). Grants are set on real,
/// catalogued (securable, operation) pairs (role_permissions FK-references
/// securable_types/operations, so a synthetic name is rejected outright, not
/// merely untested) — always set EXPLICITLY within each test so the
/// precondition is that test's own, not incidental to ITServiceOwner's real
/// default seed.
struct ServiceScopeFlipRig {
    Config cfg{};
    yuzu::MetricsRegistry metrics; // wired so the default-deny counter fires
    auth::AuthManager auth_mgr{};
    pg::PgPool pool;
    RbacStore rbac;
    yuzu::test::ApiTokenStorePg api_tokens;
    // ADR-0050 (TagStore -> Postgres): declaration order load-bearing —
    // tag_bundle must construct before the `tags` reference binds to it.
    yuzu::test::TagStorePg tag_bundle;
    TagStore& tags = *tag_bundle;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;

    explicit ServiceScopeFlipRig(const std::string& dsn)
        : pool{{.conninfo = dsn, .size = 2}}, rbac{pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        rbac.set_rbac_enabled(true); // enforcement in effect, not legacy-open
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr,
                                          &tags, /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
        wire_approval_tools(*ar);
    }

    /// Mint a token as "minter" — empty `scope_service` ⇒ a non-service token.
    /// `mcp_tier` defaults empty; pass it non-empty to mint a token carrying
    /// BOTH attributes (UP-1: no mutual-exclusivity check exists at mint
    /// time, so this combination is a real mintable input, not a
    /// hypothetical).
    std::string mint(const std::string& scope_service = {}, const std::string& mcp_tier = {}) {
        auto raw = api_tokens->create_token("svc-flip-test", "minter",
                                            service_scope_flip_now_epoch() + 3600, scope_service,
                                            mcp_tier);
        REQUIRE(raw.has_value());
        return *raw;
    }

    double counter(const std::string& name, const yuzu::Labels& labels = {}) {
        return labels.empty() ? metrics.counter(name).value()
                              : metrics.counter(name, labels).value();
    }
};

}  // namespace

TEST_CASE("AuthRoutes::resolve_session — Bearer token populates principal",
          "[pg][auth_routes]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->username == "test_user");
    CHECK(session->mcp_tier.empty());
}

TEST_CASE("AuthRoutes::resolve_session — X-Yuzu-Token populates principal",
          "[pg][auth_routes]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto req = request_with_header("X-Yuzu-Token", raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->username == "test_user");
}

TEST_CASE("AuthRoutes::resolve_session — session cookie populates principal",
          "[pg][auth_routes]") {
    AuthRoutesFixture fix;
    auto cookie = fix.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());
    auto req = request_with_header("Cookie", "yuzu_session=" + *cookie);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->username == "test_user");
}

TEST_CASE("AuthRoutes::resolve_session — no auth returns nullopt",
          "[pg][auth_routes]") {
    AuthRoutesFixture fix;
    httplib::Request req;
    auto session = fix.ar->resolve_session(req);
    CHECK_FALSE(session.has_value());
}

TEST_CASE("AuthRoutes::make_audit_event — populates principal from Bearer token "
          "(regression: mcp.* audit rows had empty principal)",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + raw);

    auto event = fix.ar->make_audit_event(req, "mcp.list_agents", "success");
    CHECK(event.action == "mcp.list_agents");
    CHECK(event.result == "success");
    CHECK(event.principal == "test_user");
    CHECK(event.principal_role == "admin");
    CHECK(event.principal_class == "agent"); // bearer token (ADR-1005 Phase 3a)
    CHECK(event.session_id.empty());         // no cookie -> never the digest of ""

    // An unrelated or empty cookie beside the token is still no session cookie.
    auto unrelated = request_with_header("Authorization", "Bearer " + raw);
    unrelated.set_header("Cookie", "theme=dark");
    CHECK(fix.ar->make_audit_event(unrelated, "mcp.list_agents", "success").session_id.empty());
    auto blank = request_with_header("Authorization", "Bearer " + raw);
    blank.set_header("Cookie", "yuzu_session=");
    CHECK(fix.ar->make_audit_event(blank, "mcp.list_agents", "success").session_id.empty());
}

TEST_CASE("AuthRoutes::make_audit_event — populates principal from X-Yuzu-Token",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto req = request_with_header("X-Yuzu-Token", raw);

    auto event = fix.ar->make_audit_event(req, "rest.api.call", "success");
    CHECK(event.principal == "test_user");
    CHECK(event.principal_role == "admin");
    CHECK(event.principal_class == "agent"); // X-Yuzu-Token (ADR-1005 Phase 3a)
    CHECK(event.session_id.empty());
}

TEST_CASE("AuthRoutes::make_audit_event — populates principal from session cookie",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto cookie = fix.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());
    auto req = request_with_header("Cookie", "yuzu_session=" + *cookie);

    auto event = fix.ar->make_audit_event(req, "dashboard.action", "success");
    CHECK(event.principal == "test_user");
    CHECK(event.principal_role == "admin");
    CHECK(event.session_id == auth::AuthManager::sha256_hex(*cookie));
    CHECK(event.session_id != *cookie);
    CHECK(event.principal_class == "human"); // session cookie (ADR-1005 Phase 3a)

    // The cookie among unrelated ones: the extractor stops at the next ';'.
    auto crowded = request_with_header("Cookie", "a=b; yuzu_session=" + *cookie + "; c=d");
    CHECK(fix.ar->make_audit_event(crowded, "dashboard.action", "success").session_id ==
          auth::AuthManager::sha256_hex(*cookie));
}

TEST_CASE("AuthRoutes::make_audit_event — stale cookie beside a valid Bearer token "
          "records the cookie digest",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto req = request_with_header("Authorization", "Bearer " + fix.mint_token());
    req.set_header("Cookie", "yuzu_session=not-a-live-session");

    auto event = fix.ar->make_audit_event(req, "dashboard.action", "success");
    CHECK(event.principal == "test_user");
    CHECK(event.principal_class == "agent"); // the token authenticated (cookie fell through)
    CHECK(event.session_id == auth::AuthManager::sha256_hex("not-a-live-session"));
    CHECK(event.session_id != "not-a-live-session");
}

TEST_CASE("AuthRoutes::make_audit_event — a cookie that resolves no session records "
          "no session_id",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto req = request_with_header("Cookie", "yuzu_session=not-a-live-session");

    auto event = fix.ar->make_audit_event(req, "dashboard.action", "denied");
    CHECK(event.principal.empty());
    CHECK(event.session_id.empty());
}

TEST_CASE("AuthRoutes::make_audit_event_for_principal — session_id is the cookie "
          "digest and empty without a cookie",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    auto cookie = fix.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());

    auto with_cookie = request_with_header("Cookie", "yuzu_session=" + *cookie);
    auto ev = fix.ar->make_audit_event_for_principal(with_cookie, "login.success", "success",
                                                     "test_user", "admin");
    CHECK(ev.session_id == auth::AuthManager::sha256_hex(*cookie));
    CHECK(ev.session_id != *cookie);

    auto bearer = request_with_header("Authorization", "Bearer " + fix.mint_token());
    CHECK(fix.ar->make_audit_event_for_principal(bearer, "login.success", "success",
                                                 "test_user", "admin").session_id.empty());

    httplib::Request bare;
    CHECK(fix.ar->make_audit_event_for_principal(bare, "login.failure", "failure",
                                                 "test_user", "").session_id.empty());
}

TEST_CASE("AuthRoutes::make_audit_event — empty principal when no auth present",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    httplib::Request req;
    auto event = fix.ar->make_audit_event(req, "anonymous", "success");
    CHECK(event.principal.empty());
    CHECK(event.principal_role.empty());
    CHECK(event.principal_class == "none"); // no credential (ADR-1005 Phase 3a)
}

TEST_CASE("AuthRoutes::emit_event — analytics event records principal from "
          "Bearer token (regression: same shape as audit_event bug)",
          "[pg][auth_routes][analytics]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + raw);

    fix.ar->emit_event("test.event", req);

    // Drain the buffer (the store flushes on demand via query_recent).
    auto events = fix.analytics->query_recent(10);
    REQUIRE(events.has_value()); // degrade-distinguishable seam: not nullopt
    REQUIRE_FALSE(events->empty());
    bool found = false;
    for (const auto& e : *events) {
        if (e.event_type == "test.event") {
            CHECK(e.principal == "test_user");
            CHECK(e.principal_role == "admin");
            CHECK(e.session_id.empty());
            found = true;
            break;
        }
    }
    CHECK(found);
}

TEST_CASE("AuthRoutes::emit_event names the request's first actor once its credential stops "
          "resolving",
          "[pg][auth_routes][analytics][7815]") {
    AuthRoutesFixture fix;
    auto cookie = fix.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());
    auto req = request_with_header("Cookie", "yuzu_session=" + *cookie);

    const yuzu::server::request_pin::RequestScope scope;
    REQUIRE(fix.ar->resolve_session(req).has_value());
    REQUIRE(fix.auth_mgr.invalidate_session(*cookie));
    REQUIRE_FALSE(fix.ar->resolve_session(req).has_value());
    fix.ar->emit_event("test.gone.event", req);

    auto events = fix.analytics->query_recent(10);
    REQUIRE(events.has_value());
    bool found = false;
    for (const auto& e : *events)
        if (e.event_type == "test.gone.event") {
            CHECK(e.principal == "test_user");
            found = true;
        }
    CHECK(found);
}

TEST_CASE("AuthRoutes::emit_event — analytics session_id is the cookie digest",
          "[pg][auth_routes][analytics]") {
    AuthRoutesFixture fix;
    auto cookie = fix.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());
    auto req = request_with_header("Cookie", "yuzu_session=" + *cookie);

    fix.ar->emit_event("test.cookie.event", req);

    auto events = fix.analytics->query_recent(10);
    REQUIRE(events.has_value());
    bool found = false;
    for (const auto& e : *events) {
        if (e.event_type == "test.cookie.event") {
            CHECK(e.session_id == auth::AuthManager::sha256_hex(*cookie));
            CHECK(e.session_id != *cookie);
            found = true;
            break;
        }
    }
    CHECK(found);
}

// ---------------------------------------------------------------------------
// require_admin scope-enforcement tests (#520)
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_admin — service-scoped token from admin is rejected",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    // Mint a token scoped to "finance-svc"; creator is an admin.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("scoped", "test_user",
                                            now + 3600, "finance-svc", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_admin(req, res);
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("service-scoped tokens cannot perform admin operations") !=
          std::string::npos);
    // #1470: the require_admin denial now emits the unified A4 envelope with a
    // correlation_id echoed on the header. require_admin gates a whole route,
    // not a securable:operation, so there is deliberately NO `permission` field.
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(j["error"].contains("retry_after_ms")); // A4: always present (null here)
    CHECK_FALSE(j["error"].contains("permission"));
    CHECK(j["meta"]["api_version"].get<std::string>() == "v1");
    CHECK(res.get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

// ---------------------------------------------------------------------------
// synthesize_token_session role cap for service-scoped tokens
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::resolve_session — a service-scoped token from an admin "
          "resolves to the user floor, not the minter's live role",
          "[pg][auth_routes][scope]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "finance-svc", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->token_scope_service == "finance-svc");
    // The token's minter ("test_user") is admin — before the cap this would
    // have inherited role == admin. require_admin() already independently
    // denies any service-scoped token on token_scope_service alone (see the
    // test above), so this specifically proves the OTHER consumers — the
    // inline effective_role(*session) == admin checks that have no such
    // independent guard (e.g. workflow/instruction role-gated step approval,
    // MCP bundle-ownership checks) — no longer see admin authority either.
    CHECK(session->role == auth::Role::user);
    // DG-5: the debuggability counter fires exactly once for this capped session.
    CHECK(fix.counter("yuzu_auth_service_token_role_capped_total") == 1.0);
}

TEST_CASE("AuthRoutes::resolve_session — a non-scoped token from an admin still "
          "carries the minter's live admin role (regression)",
          "[pg][auth_routes][scope]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token(); // no scope_service — plain token minted by test_user (admin)
    auto req = request_with_header("Authorization", "Bearer " + raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->token_scope_service.empty());
    CHECK(session->role == auth::Role::admin);
    // Negative control: an uncapped session must never increment the counter.
    CHECK(fix.counter("yuzu_auth_service_token_role_capped_total") == 0.0);
}

TEST_CASE("AuthRoutes::resolve_session: a token session carries its own token id "
          "(the token issuance caller identity)",
          "[pg][auth_routes][token][issuance]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token();
    auto row = fix.api_tokens->validate_token(raw);
    REQUIRE(row.has_value());
    auto req = request_with_header("Authorization", "Bearer " + raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->auth_source == "api_token");
    CHECK(session->api_token_id == row->token_id);
    CHECK_FALSE(session->api_token_id.empty());
}

TEST_CASE("AuthRoutes::resolve_session — a service-scoped token from a plain "
          "user-role creator resolves to the user floor (no double-application)",
          "[pg][auth_routes][scope]") {
    AuthRoutesFixture fix;
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "password1234", auth::Role::user));
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    auto raw =
        fix.api_tokens->create_token("scoped", "plain_user", now + 3600, "finance-svc", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->token_scope_service == "finance-svc");
    CHECK(session->role == auth::Role::user);
}

TEST_CASE("AuthRoutes::resolve_session — a token carrying BOTH scope_service and "
          "mcp_tier still resolves to the user floor (the cap does not consult "
          "mcp_tier)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    auto raw = fix.api_tokens->create_token("scoped-and-tiered", "test_user", now + 3600,
                                            "finance-svc", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);

    auto session = fix.ar->resolve_session(req);
    REQUIRE(session.has_value());
    CHECK(session->token_scope_service == "finance-svc");
    CHECK(session->mcp_tier == "supervised");
    CHECK(session->role == auth::Role::user);
    // The counter fires regardless of mcp_tier, matching the cap's own condition.
    CHECK(fix.counter("yuzu_auth_service_token_role_capped_total") == 1.0);
}

TEST_CASE("AuthRoutes::require_admin — MCP token from admin is rejected",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-tok", "test_user",
                                            now + 3600, "", "readonly");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_admin(req, res);
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("MCP tokens cannot perform admin operations") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_admin — unscoped admin token is accepted (regression guard)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto raw = fix.api_tokens->create_token("plain", "test_user");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_admin(req, res);
    CHECK(ok);
    CHECK(res.status != 403);
}

// ---------------------------------------------------------------------------
// require_admin decision table (#5779): every Session state pinned to its
// (return, status, A4 message, audit row). The expected values are the
// pre-refactor behaviour (require_admin before it was rebuilt on
// authz::admin_gate_verdict), so this table must hold unchanged on both sides.
// ---------------------------------------------------------------------------

namespace {
yuzu::test::PgTestTemplate admin_gate_table_audit_tpl{"admingateaudit", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    AuditStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("admingateaudit template: store failed to migrate");
}};
} // namespace

TEST_CASE("AuthRoutes::require_admin — decision table over every session state",
          "[pg][auth_routes][admin_gate][scope][mcp]") {
    AuthRoutesFixture fix; // test_user = admin; api_tokens + analytics are PG clones
    yuzu::test::PostgresTestDb audit_db{admin_gate_table_audit_tpl};
    REQUIRE(audit_db.available());
    pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit_store{audit_pool};
    REQUIRE(audit_store.is_open());
    AuthRoutes ar{fix.cfg, fix.auth_mgr, /*rbac_store=*/nullptr, fix.api_tokens.get(),
                  &audit_store, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  fix.analytics.get(), fix.oidc_mu, fix.oidc_provider};
    wire_approval_tools(ar);
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "password1234", auth::Role::user));

    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    auto token = [&](const char* who, const char* scope, const char* tier) {
        auto raw = fix.api_tokens->create_token("t", who, now + 3600, scope, tier);
        REQUIRE(raw.has_value());
        return "Bearer " + *raw;
    };
    auto cookie = [&](const std::string& tok) { return "yuzu_session=" + tok; };

    // outcome: 0 admit, 401 unauthenticated, 403 denied.
    struct Row {
        const char* name;
        std::string header; // "" = send no credential
        std::string value;
        int status;
        const char* message;      // A4 error.message ("" when admitted)
        const char* audit_target; // target_type of the auth.admin_required row ("" = none/blank)
        const char* audit_detail; // detail of that row ("" for the admin-role denial)
        bool audit_row;
    };
    const std::string admin_cookie = fix.auth_mgr.create_local_session_for_test(
        "test_user", auth::Role::admin, true);
    const std::string user_cookie = fix.auth_mgr.create_local_session_for_test(
        "plain_user", auth::Role::user, true);
    const std::string elevated_cookie = fix.auth_mgr.create_local_session_for_test(
        "plain_user", auth::Role::user, true);
    REQUIRE(fix.auth_mgr.elevate_session(elevated_cookie, std::chrono::seconds(300)).has_value());

    const char* kSvc = "service-scoped tokens cannot perform admin operations";
    const char* kMcp = "MCP tokens cannot perform admin operations";
    const char* kRole = "admin role required";
    const Row rows[] = {
        {"no credential", "", "", 401, "unauthorized", "", "", false},
        {"cookie admin", "Cookie", cookie(admin_cookie), 0, "", "", "", false},
        {"cookie user", "Cookie", cookie(user_cookie), 403, kRole, "endpoint", "", true},
        {"cookie user, JIT-elevated", "Cookie", cookie(elevated_cookie), 0, "", "", "", false},
        {"token admin", "Authorization", token("test_user", "", ""), 0, "", "", "", false},
        {"token user", "Authorization", token("plain_user", "", ""), 403, kRole, "endpoint", "",
         true},
        {"token admin + mcp", "Authorization", token("test_user", "", "readonly"), 403, kMcp, "",
         "MCP token blocked from admin route", true},
        {"token user + mcp", "Authorization", token("plain_user", "", "supervised"), 403, kMcp, "",
         "MCP token blocked from admin route", true},
        {"token admin + service scope", "Authorization", token("test_user", "finance-svc", ""), 403,
         kSvc, "", "service-scoped token blocked from admin route", true},
        {"token user + service scope", "Authorization", token("plain_user", "finance-svc", ""), 403,
         kSvc, "", "service-scoped token blocked from admin route", true},
        {"token admin + scope AND mcp (scope wins)", "Authorization",
         token("test_user", "finance-svc", "readonly"), 403, kSvc, "",
         "service-scoped token blocked from admin route", true},
    };

    // The /api/me side of the parity pin: the SAME credential through the real
    // require_auth must report can_access_settings == what require_admin admits.
    yuzu::server::test::TestRouteSink sink;
    yuzu::server::dashboard_api::register_dashboard_api_routes(
        sink, yuzu::server::dashboard_api::Deps{
                  .auth_fn = [&ar](const httplib::Request& r, httplib::Response& s) {
                      return ar.require_auth(r, s);
                  },
                  .perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                                const std::string&) { return true; },
                  .visible_agents_json_fn = [](const std::string&) { return nlohmann::json::array(); },
              });

    for (const auto& row : rows) {
        INFO(row.name);
        {
            std::unordered_map<std::string, std::string> hdrs;
            if (!row.header.empty())
                hdrs.emplace(row.header, row.value);
            const auto audits_before = audit_store.query(AuditQuery{.action = "auth.admin_required"});
            REQUIRE(audits_before.has_value());
            auto me = sink.dispatch("GET", "/api/me", "", "application/json", hdrs);
            REQUIRE(me);
            if (row.status == 401) {
                CHECK(me->status == 401);
                CHECK_FALSE(nlohmann::json::parse(me->body).contains("can_access_settings"));
            } else {
                CHECK(me->status == 200);
                CHECK(nlohmann::json::parse(me->body)["can_access_settings"].get<bool>() ==
                      (row.status == 0));
                CHECK(me->get_header_value("Cache-Control") == "no-store, private");
            }
            // Reporting never consults the gate: no audit row from /api/me.
            const auto audits_after = audit_store.query(AuditQuery{.action = "auth.admin_required"});
            REQUIRE(audits_after.has_value());
            CHECK(audits_after->size() == audits_before->size());
        }
        httplib::Request req;
        req.path = "/settings";
        if (!row.header.empty())
            req.headers.emplace(row.header, row.value);
        httplib::Response res;
        auto before = audit_store.query(AuditQuery{.action = "auth.admin_required"});
        REQUIRE(before.has_value());

        const bool ok = ar.require_admin(req, res);
        CHECK(ok == (row.status == 0));
        if (row.status == 0) {
            CHECK(res.status != 403);
            CHECK(res.status != 401);
        } else {
            CHECK(res.status == row.status);
            auto j = nlohmann::json::parse(res.body);
            CHECK(j["error"]["code"].get<int>() == row.status);
            CHECK(j["error"]["message"].get<std::string>() == row.message);
            CHECK_FALSE(j["error"].contains("permission"));
        }
        auto after = audit_store.query(AuditQuery{.action = "auth.admin_required"});
        REQUIRE(after.has_value());
        const auto added = after->size() - before->size();
        CHECK(added == (row.audit_row ? 1u : 0u));
        if (row.audit_row && added == 1u) {
            // The row this call wrote: the one id past everything seen before.
            int64_t max_before = 0;
            for (const auto& b : *before)
                max_before = std::max(max_before, b.id);
            const AuditEvent* found = nullptr;
            for (const auto& a : *after)
                if (a.id > max_before)
                    found = &a;
            REQUIRE(found != nullptr);
            const auto& e = *found;
            CHECK(e.result == "denied");
            CHECK(e.target_type == row.audit_target);
            CHECK(e.target_id == (std::string(row.audit_target) == "endpoint" ? "/settings" : ""));
            CHECK(e.detail == row.audit_detail);
        }
    }
}

// ---------------------------------------------------------------------------
// require_permission MCP-tier enforcement tests (#520)
// The tier (readonly/operator/supervised) is the primary boundary; the creator's
// actual role is the secondary RBAC boundary. RBAC-disabled deployments still work.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — readonly MCP tier blocks Execute regardless of RBAC",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    // Fixture has rbac_store=nullptr (RBAC disabled). test_user is admin.
    // Tier enforcement must fire regardless of RBAC state.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-rp", "test_user",
                                            now + 3600, "", "readonly");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "Execution", "Execute");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("MCP token tier does not allow Execution:Execute") != std::string::npos);
    // #1470: require_permission's MCP-tier denial now emits the unified A4
    // envelope — a correlation_id (echoed on the header) and the structured
    // securable_type:operation permission field (kPermissionDenied §A4).
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(j["error"]["permission"].get<std::string>() == "Execution:Execute");
    CHECK(j["error"].contains("retry_after_ms"));
    CHECK(j["meta"]["api_version"].get<std::string>() == "v1");
    CHECK(res.get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("AuthRoutes::require_permission — readonly MCP tier allows Read without RBAC",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    // readonly tier permits Read; creator is admin; RBAC disabled → should pass.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-rp2", "test_user",
                                            now + 3600, "", "readonly");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "Infrastructure", "Read");
    CHECK(ok);
}

// ---------------------------------------------------------------------------
// P2 #11 security regression guard: operator-tier ApiToken:Write must stay
// blocked on `AuthRoutes::require_permission` — the exact chokepoint POST
// /api/v1/tokens (create_token) and its settings twin POST
// /api/settings/api-tokens both call with nothing else downstream, so one
// test here covers both routes. Full narrative (two abandoned fix attempts
// + why the shipped ApiToken:Rotate split is correct) lives ONCE, at
// mcp_policy.hpp's tier_allows() operator-tier comment. See "operator MCP
// tier IS allowed ApiToken:Rotate" below for the positive half.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — operator MCP tier is BLOCKED from ApiToken:Write "
          "(round-3 security regression guard — gates both POST /api/v1/tokens and its "
          "settings twin POST /api/settings/api-tokens)",
          "[pg][auth_routes][scope][mcp][security]") {
    AuthRoutesFixture fix;
    // Creator (test_user) is admin and RBAC is disabled on this fixture — if
    // tier_allows() did not stop this token first, the legacy RBAC-off
    // fallback would pass it straight through on the creator's admin role,
    // which is precisely the second half of the escalation this test guards
    // against (a caller-chosen mcp_tier does not narrow the token's
    // inherited authority once past the tier gate).
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-atw-op", "test_user",
                                            now + 3600, "", "operator");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Write");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("MCP token tier does not allow ApiToken:Write") != std::string::npos);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK(j["error"]["permission"].get<std::string>() == "ApiToken:Write");
}

// gov security-guardian fix round (#2146 B4): ApiToken:Write joined the
// supervised-tier requires_approval() list (mcp_policy.hpp) to close a real
// self-mint-a-fresh-untiered-token gap shared by REST and MCP. This test
// used to assert the OLD (pre-fix) behavior -- tier_allows passing supervised
// straight through with no approval check at all. tier_allows() itself is
// STILL untouched (supervised still passes it, unlike operator -- see the
// sibling test above); what changed is requires_approval() now also fires,
// so a plain REST-transport require_permission() call correctly denies
// pending a ticket, same shape as the Execution:Execute case below.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token blocked from approval-gated "
          "ApiToken:Write on a REST transport (control: tier_allows itself is untouched, only "
          "requires_approval changed)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-atw-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/v1/tokens"; // a REST (non-MCP) transport
    httplib::Response res;

    // tier_allows("supervised", ApiToken, Write) -> true (unchanged)
    // requires_approval("supervised", ApiToken, Write) -> true (this fix round)
    // -> on a REST transport the approval gate is enforced here so a
    //    supervised token cannot self-mint a fresh credential by calling
    //    POST /api/v1/tokens directly, bypassing the MCP ticket flow (#520
    //    class: a tier cannot be bypassed by switching endpoints).
    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Write");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
}

// No Guardian write is ticket-free: an audit-mode rule body is refused like any other.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token blocked from every Guardian "
          "write on a REST transport",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-gsw-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    for (const char* op : {"Write", "Push", "Delete"}) {
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.method = "POST";
        req.path = "/api/v1/guaranteed-state/rules";
        req.body = R"({"enforcement_mode":"audit"})";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "GuaranteedState", op));
        CHECK(res.status == 403);
    }
}

// Workflow:Execute joined the supervised-tier requires_approval() list (owner ruling 2026-10-30).
// The legacy POST /api/workflows/{id}/execute route gates on require_permission, which mirrors
// that rule on every non-MCP transport, so a supervised token is refused pending a ticket. The ticket
// path is the MCP execute_workflow tool, which the 403 remediation names; the gap this closes is a
// supervised token running a workflow with no human in the loop.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token blocked from approval-gated "
          "Workflow:Execute on the legacy REST route",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-wfx-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/workflows/wf-1/execute";
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "Workflow", "Execute");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK(j["error"]["permission"].get<std::string>() == "Workflow:Execute");
    // The remediation names the real entry point and what it needs; the generic text does not.
    const auto remediation = j["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("execute_workflow") != std::string::npos);
    CHECK(remediation.find("idempotency_key") != std::string::npos);
    CHECK(remediation.find("approval_id") != std::string::npos);
}

// InstructionDefinition:Write joined the supervised-tier requires_approval() list (#2146 batch C,
// owner ruling): an unticketed update can flip approval_mode to `auto` or repoint plugin/action,
// after which a schedule or an operator-tier run needs no human. require_permission mirrors the rule
// on every non-MCP transport, so a supervised token is refused on the legacy PUT (and the v1 twins);
// the ticket flow is the MCP update_definition tool. InstructionSet:Write is gated too, like every
// non-read pair at the supervised tier.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token blocked from approval-gated "
          "InstructionDefinition:Write on the legacy REST route; InstructionSet:Write gated too",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-instr-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/instructions/def-1";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_permission(req, res, "InstructionDefinition", "Write"));
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["permission"].get<std::string>() == "InstructionDefinition:Write");
    CHECK(res.body.find("approval") != std::string::npos);

    // Read stays open; a set's write is ticketed like every other non-read pair.
    httplib::Response read_res;
    CHECK(fix.ar->require_permission(req, read_res, "InstructionDefinition", "Read"));
    httplib::Response set_res;
    CHECK_FALSE(fix.ar->require_permission(req, set_res, "InstructionSet", "Write"));
    CHECK(set_res.status == 403);
    CHECK(set_res.body.find("approval") != std::string::npos);
}

// The supervised tier tickets every non-read pair, and the REST mirror inherits that: a supervised
// token is refused on a non-MCP transport for a pair that had no per-pair rule. Three classes of
// pair, each asserting the exact 403 body: a pair with served MCP tools (the remediation names
// them), a pair no served tool maps to (it must not point at a ticket flow), and the two exempt
// pairs (not refused for want of a ticket).
TEST_CASE("AuthRoutes::require_permission - supervised token on a non-read pair with MCP tools: "
          "403 naming the real tools",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-inv-sup", "test_user", now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/v1/settings/runtime"; // a REST (non-MCP) transport
    httplib::Response res;

    const auto tools = yuzu::server::mcp::approval_gated_tools_for_pair("Infrastructure", "Write");
    REQUIRE_FALSE(tools.empty());
    CHECK_FALSE(fix.ar->require_permission(req, res, "Infrastructure", "Write"));
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK(j["error"]["permission"].get<std::string>() == "Infrastructure:Write");
    const auto remediation = j["error"]["remediation"].get<std::string>();
    for (const auto& t : tools)
        CHECK(remediation.find(t) != std::string::npos);
    CHECK(remediation.find("approval_id") != std::string::npos);
    CHECK(remediation.find("this route has no ticket flow of its own") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_permission - supervised token on a non-read pair no served tool "
          "maps to: 403 that names no ticket flow",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-inv-rest", "test_user", now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/v1/schedules";
    httplib::Response res;

    REQUIRE(yuzu::server::mcp::approval_gated_tools_for_pair("Schedule", "Write").empty());
    CHECK_FALSE(fix.ar->require_permission(req, res, "Schedule", "Write"));
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["permission"].get<std::string>() == "Schedule:Write");
    const auto remediation = j["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("no MCP tool to take an approval ticket") != std::string::npos);
    CHECK(remediation.find("approval_id") == std::string::npos);
}

TEST_CASE("AuthRoutes::require_permission - the two exempt pairs are never refused for want of a "
          "ticket on a supervised token",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-inv-exempt", "test_user", now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    for (const auto& [sec, op] : {std::pair<const char*, const char*>{"AccessReview", "Attest"},
                                  {"Approval", "Approve"}}) {
        INFO(sec << ":" << op);
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/v1/access-reviews/1/attest";
        httplib::Response res;
        (void)fix.ar->require_permission(req, res, sec, op);
        // The ticket gate does not fire. (Whether the caller's RBAC grant admits it is a separate
        // question this test does not ask.)
        CHECK(res.body.find("requires approval for this MCP tier") == std::string::npos);
    }
    // A sibling operation on the same securable is still ticketed.
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/v1/access-reviews";
    httplib::Response res;
    CHECK_FALSE(fix.ar->require_permission(req, res, "AccessReview", "Write"));
    CHECK(res.body.find("requires approval for this MCP tier") != std::string::npos);
}

// ProductPack:Write (POST /api/product-packs) joined the supervised-tier requires_approval() list
// (owner ruling, batch C fix round): a pack install creates definitions with a pack-supplied
// approval_mode, so unticketed it bypassed the InstructionDefinition:Write gate. The route has NO
// MCP tool, so the 403 must not send the caller to a ticket flow that does not exist for it.
// Turns red if the ProductPack row leaves mcp_policy.hpp (the install then passes) or the
// remediation goes back to the generic ticket-then-recall text.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token blocked from ProductPack:Write on "
          "the install route; and the hint names no MCP tool",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-pack-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/product-packs";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_permission(req, res, "ProductPack", "Write"));
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK(j["error"]["permission"].get<std::string>() == "ProductPack:Write");
    CHECK(res.body.find("approval") != std::string::npos);
    const auto remediation = j["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("no MCP tool") != std::string::npos);
    CHECK(remediation.find("without an MCP tier") != std::string::npos);
    CHECK(remediation.find("ticket-then-recall") == std::string::npos);
    CHECK(remediation.find("_definition") == std::string::npos);

    // Uninstall is the same story (ProductPack:Delete was already gated; its hint was wrong).
    httplib::Response del_res;
    req.path = "/api/product-packs/pack-1";
    CHECK_FALSE(fix.ar->require_permission(req, del_res, "ProductPack", "Delete"));
    CHECK(nlohmann::json::parse(del_res.body)["error"]["remediation"].get<std::string>().find(
              "no MCP tool") != std::string::npos);

    // Read stays open.
    httplib::Response read_res;
    CHECK(fix.ar->require_permission(req, read_res, "ProductPack", "Read"));
}

// Gate 8 F10: who else meets the ProductPack:Write approval row, with the real AuthRoutes. The row
// is keyed on the MCP tier, so a session or token with NO tier (the cookie session, a plain API
// token) is not touched by it; an engine session is hard-locked to `readonly` and is refused by the
// tier ladder before the approval row is reached; a service-scoped token is decided by the
// service-scope branch (RBAC not enforced here: a hard 403), not by the approval row. Turns red if
// the row starts applying to an untiered caller (a cookie install would 403) or the engine /
// service-scoped decisions move.
TEST_CASE("AuthRoutes - ProductPack:Write approval row: untiered and cookie callers pass it; an "
          "engine session and a service-scoped token are decided by their own branches",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();

    // A plain (untiered) API token: not approval-gated, passes.
    {
        auto raw = fix.api_tokens->create_token("pack-plain", "test_user");
        REQUIRE(raw.has_value());
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/product-packs";
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "ProductPack", "Write"));
    }
    // A cookie session carries no MCP tier at all: the tier policy has nothing to apply.
    {
        auth::Session cookie;
        cookie.username = "test_user";
        httplib::Request req;
        req.path = "/api/product-packs";
        httplib::Response res;
        CHECK(fix.ar->require_tier_policy(req, res, cookie, "ProductPack", "Write",
                                          /*actionable_permission=*/true));
    }
    // An engine session (hard-locked to readonly): refused by the tier ladder, 403.
    {
        auth::Session engine;
        engine.username = "engine:svc-1";
        engine.principal_kind = "engine";
        engine.mcp_tier = "readonly";
        httplib::Request req;
        req.path = "/api/product-packs";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_tier_policy(req, res, engine, "ProductPack", "Write",
                                                /*actionable_permission=*/true));
        CHECK(res.status == 403);
    }
    // A service-scoped token: the service-scope branch decides (no RBAC in this fixture), a 403.
    {
        auto raw = fix.api_tokens->create_token("pack-svc", "test_user", now + 3600, "finance-svc", "");
        REQUIRE(raw.has_value());
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/product-packs";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "ProductPack", "Write"));
        CHECK(res.status == 403);
    }
}

// The remediation of an InstructionDefinition:Write 403 depends on the ROUTE: the definition
// routes have MCP twins and the hint names them; the response-templates routes share the pair and
// have none, so the hint must not. Turns red if approval_gated_remediation stops reading the path.
TEST_CASE("AuthRoutes::require_permission - InstructionDefinition 403 hint names the MCP tools only "
          "where a tool exists",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-instr-hint", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    const auto hint = [&](const char* path, const char* securable, const char* op) {
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = path;
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, securable, op));
        CHECK(res.status == 403);
        return nlohmann::json::parse(res.body)["error"]["remediation"].get<std::string>();
    };

    const auto def_write = hint("/api/v1/instructions", "InstructionDefinition", "Write");
    CHECK(def_write.find("create_definition") != std::string::npos);
    CHECK(def_write.find("update_definition") != std::string::npos);
    CHECK(def_write.find("import_definition") != std::string::npos);
    CHECK(def_write.find("save_definition_yaml") != std::string::npos);
    CHECK(def_write.find("approval_id") != std::string::npos);
    CHECK(def_write.find("expected_updated_at") != std::string::npos);

    const auto def_delete = hint("/api/instructions/def-1", "InstructionDefinition", "Delete");
    CHECK(def_delete.find("delete_definition") != std::string::npos);

    for (const char* path : {"/api/v1/definitions/def-1/response-templates",
                             "/api/v1/definitions/def-1/response-templates/t1"}) {
        INFO(path);
        const auto rt = hint(path, "InstructionDefinition", "Write");
        CHECK(rt.find("no MCP tool") != std::string::npos);
        CHECK(rt.find("without an MCP tier") != std::string::npos);
        CHECK(rt.find("_definition") == std::string::npos);
    }
}

// The "unaffected" side of the rule above: the approval gate is the supervised branch only. An
// untiered token passes the tier belt for Workflow:Execute (require_tier_policy returns early on an
// empty tier, so this section guards that early return, not the position of the policy rule; the
// policy case in test_mcp_server.cpp guards that), and an operator-tier token is refused by the
// TIER check, not the approval gate (its body names the tier, never an approval).
TEST_CASE("AuthRoutes::require_permission - Workflow:Execute: untiered token passes the tier belt, "
          "operator tier is refused by tier_allows not the approval gate",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();

    SECTION("untiered API token") {
        auto raw = fix.api_tokens->create_token("wfx-untiered", "test_user", now + 3600, "", "");
        REQUIRE(raw.has_value());
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/workflows/wf-1/execute";
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "Workflow", "Execute"));
        CHECK(res.status != 403);
    }
    SECTION("operator-tier token") {
        auto raw = fix.api_tokens->create_token("wfx-operator", "test_user", now + 3600, "",
                                                "operator");
        REQUIRE(raw.has_value());
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/workflows/wf-1/execute";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "Workflow", "Execute"));
        CHECK(res.status == 403);
        CHECK(res.body.find("does not allow") != std::string::npos);
        CHECK(res.body.find("requires approval") == std::string::npos);
    }
}

// ADR-0070 R1 (slice 2b-1a): RevocationSource:Write joined the supervised-tier requires_approval()
// list. Registration, replace, removal and the anti-rollback reset are ALL a `Write` (never a
// `Delete`), so without the entry a supervised MCP token held by an administrator would register an
// egress target, remove a source or reopen the CRL replay window with no ticket on MCP. On a REST
// transport require_permission applies the same predicate to an MCP token and answers 403 for the
// four mutation routes (an MCP-tier token can never complete a REST call here: there is no ticket
// flow on REST, and the administrator predicate with kRest refuses it too), which this test pins.
// The Read pair is untouched.
TEST_CASE("AuthRoutes::require_permission - supervised MCP token gets approval_required for every "
          "RevocationSource mutation on a REST transport, and reads pass",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-rs-sup", "test_user", now + 3600, "", "supervised");
    REQUIRE(raw.has_value());

    const std::vector<std::pair<std::string, std::string>> mutations = {
        {"POST", "/api/v1/crypto/revocation-sources"},
        {"PUT", "/api/v1/crypto/revocation-sources/1"},
        {"DELETE", "/api/v1/crypto/revocation-sources/1"},
        {"POST", "/api/v1/crypto/revocation-sources/1/reset-high-water"},
    };
    for (const auto& [method, path] : mutations) {
        INFO(method << " " << path);
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.method = method;
        req.path = path; // a REST (non-MCP) transport
        httplib::Response res;
        // Every one of the four routes gates on the same (securable, operation) pair.
        CHECK_FALSE(fix.ar->require_permission(req, res, "RevocationSource", "Write"));
        CHECK(res.status == 403);
        CHECK(res.body.find("approval") != std::string::npos);
    }
    {
        // The reads are not approval-gated by the policy table.
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.path = "/api/v1/crypto/revocation-sources";
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "RevocationSource", "Read"));
        CHECK(res.body.find("approval") == std::string::npos);
    }
}

// PR 1.8: OutboundRequest:Execute joined the supervised-tier requires_approval() list. A submit
// queues a call to an external service, so a supervised MCP token held by an administrator must
// not use POST /api/v1/outbound/requests to skip the ticket the MCP tool asks for. On a REST
// transport require_permission applies the same predicate and answers 403, and the answer names
// the MCP tool, the caller key and the approver. The operator and readonly tiers are refused by the
// tier policy itself (Execute is not Read). The reads are untouched. PR 1.9 added OutboundRequest:Write (cancel and resolve) to the same list.
TEST_CASE("AuthRoutes::require_permission - a supervised MCP token cannot submit an outbound "
          "request over REST, and is pointed at the MCP tool",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    auto sup =
        fix.api_tokens->create_token("mcp-ob-sup", "test_user", now + 3600, "", "supervised");
    auto op = fix.api_tokens->create_token("mcp-ob-op", "test_user", now + 3600, "", "operator");
    auto ro = fix.api_tokens->create_token("mcp-ob-ro", "test_user", now + 3600, "", "readonly");
    REQUIRE(sup.has_value());
    REQUIRE(op.has_value());
    REQUIRE(ro.has_value());

    {
        auto req = request_with_header("Authorization", "Bearer " + *sup);
        req.method = "POST";
        req.path = "/api/v1/outbound/requests"; // a REST (non-MCP) transport
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Execute"));
        CHECK(res.status == 403);
        CHECK(res.body.find("approval") != std::string::npos);
        CHECK(res.body.find("submit_outbound_request") != std::string::npos);
        CHECK(res.body.find("caller_key") != std::string::npos);
        // The answer names the batch tool too, for up to 25 requests in one call.
        CHECK(res.body.find("submit_outbound_request_batch for up to 25 requests in one call") !=
              std::string::npos);
        // "submit_outbound_request" is a prefix of the batch tool's name, so it is counted only
        // where it stands by itself: the single tool is named on its own as well.
        std::size_t single_alone = 0;
        constexpr std::string_view kSingle = "submit_outbound_request";
        for (auto at = res.body.find(kSingle); at != std::string::npos;
             at = res.body.find(kSingle, at + 1)) {
            const auto next = at + kSingle.size();
            if (next >= res.body.size() || res.body[next] != '_')
                ++single_alone;
        }
        CHECK(single_alone >= 1);
    }
    {
        // The batch route is gated by the same pair and gives the same answer.
        auto req = request_with_header("Authorization", "Bearer " + *sup);
        req.method = "POST";
        req.path = "/api/v1/outbound/requests/batch";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Execute"));
        CHECK(res.status == 403);
        CHECK(res.body.find("approval") != std::string::npos);
        CHECK(res.body.find("submit_outbound_request_batch for up to 25 requests in one call") !=
              std::string::npos);
        CHECK(res.body.find("caller_key") != std::string::npos);
    }
    for (const auto* raw : {&*op, &*ro}) {
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        req.method = "POST";
        req.path = "/api/v1/outbound/requests";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Execute"));
        CHECK(res.status == 403);
    }
    {
        // The reads are not approval-gated by the policy table.
        auto req = request_with_header("Authorization", "Bearer " + *sup);
        req.path = "/api/v1/outbound/requests";
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "OutboundRequest", "Read"));
        CHECK(res.body.find("approval") == std::string::npos);
    }
}

// PR 1.9: OutboundRequest:Write (cancel, resolve, replay and preview) is on the same list. A
// supervised MCP-tier token held by an administrator must not end or resolve a request over REST
// with no ticket; an operator or readonly MCP-tier token never reaches Write; a service-scoped
// token is refused by the service-scope default-deny. The submit permission (Execute) and the reads
// keep their rules.
TEST_CASE("AuthRoutes::require_permission - MCP-tier and service-scoped tokens cannot cancel or "
          "resolve an outbound request over REST",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto sup = fix.api_tokens->create_token("mcp-obw-sup", "test_user", now + 3600, "", "supervised");
    auto op = fix.api_tokens->create_token("mcp-obw-op", "test_user", now + 3600, "", "operator");
    auto ro = fix.api_tokens->create_token("mcp-obw-ro", "test_user", now + 3600, "", "readonly");
    auto svc = fix.api_tokens->create_token("obw-svc", "test_user", now + 3600, "svc-outbound", "");
    REQUIRE(sup.has_value());
    REQUIRE(op.has_value());
    REQUIRE(ro.has_value());
    REQUIRE(svc.has_value());

    for (const auto* path : {"/api/v1/outbound/requests/0b9b1f0e-6f0a/cancel",
                             "/api/v1/outbound/requests/0b9b1f0e-6f0a/resolve",
                             "/api/v1/outbound/requests/0b9b1f0e-6f0a/replay"}) {
        INFO(path);
        {
            auto req = request_with_header("Authorization", "Bearer " + *sup);
            req.method = "POST";
            req.path = path; // a REST (non-MCP) transport
            httplib::Response res;
            CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Write"));
            CHECK(res.status == 403);
            CHECK(res.body.find("approval") != std::string::npos);
            // The three action routes do not point at the preview tool.
            CHECK(res.body.find("preview_outbound_request") == std::string::npos);
        }
        for (const auto* raw : {&*op, &*ro, &*svc}) {
            auto req = request_with_header("Authorization", "Bearer " + *raw);
            req.method = "POST";
            req.path = path;
            httplib::Response res;
            CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Write"));
            CHECK(res.status == 403);
        }
    }
    // The preview route (a GET) has its own tool: its 403 names that tool, and not the three
    // operator-action tools.
    {
        auto req = request_with_header("Authorization", "Bearer " + *sup);
        req.method = "GET";
        req.path = "/api/v1/outbound/requests/0b9b1f0e-6f0a/preview";
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "OutboundRequest", "Write"));
        CHECK(res.status == 403);
        CHECK(res.body.find("approval") != std::string::npos);
        CHECK(res.body.find("preview_outbound_request") != std::string::npos);
        CHECK(res.body.find("cancel_outbound_request") == std::string::npos);
    }
}

// Complement of the above: on the MCP JSON-RPC transport the C8 gate in
// mcp_server.cpp is the authoritative approval gate for create_api_token
// (ticket-then-recall, #289), so require_permission must NOT re-deny it here.
TEST_CASE("AuthRoutes::require_permission - ApiToken:Write approval gate is skipped on the "
          "MCP transport (create_api_token's own C8 gate is authoritative)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-atw-mcp", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/mcp/v1/"; // the MCP transport -- C8 governs approval
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Write");
    CHECK(ok);
    CHECK(res.body.find("approval") == std::string::npos); // the approval gate did not fire
}

// ---------------------------------------------------------------------------
// #4031/#520 security regression guard: a MINTED, REAL MCP token must be
// blocked from Enrollment/OidcConfig through the actual production
// chokepoint (require_permission -> tier_allows), not just at the
// tier_allows() unit level (see mcp_policy.hpp's TEST_CASEs in
// test_mcp_server.cpp for that). This is the same class of gap the
// ApiToken:Write regression guards above exist to close: with RBAC
// disabled (this fixture's default) and an admin creator, the legacy
// RBAC-off fallback would pass the request straight through on the
// creator's role if tier_allows() did not stop it first. supervised tier
// is the sharpest case — it is the one tier that otherwise allows
// everything, so it is the tier where an unguarded Enrollment/OidcConfig
// read would have been most reachable.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — supervised MCP tier is BLOCKED from "
          "Enrollment:Read and OidcConfig:Read (#4031/#520 server-administration deny, "
          "verified through the real minted-token chokepoint, not just tier_allows() in "
          "isolation)",
          "[pg][auth_routes][scope][mcp][security]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-enr-sup", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());

    {
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        httplib::Response res;
        bool ok = fix.ar->require_permission(req, res, "Enrollment", "Read");
        CHECK_FALSE(ok);
        CHECK(res.status == 403);
        CHECK(res.body.find("MCP token tier does not allow Enrollment:Read") !=
              std::string::npos);
    }
    {
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        httplib::Response res;
        bool ok = fix.ar->require_permission(req, res, "OidcConfig", "Read");
        CHECK_FALSE(ok);
        CHECK(res.status == 403);
        CHECK(res.body.find("MCP token tier does not allow OidcConfig:Read") !=
              std::string::npos);
    }
}

TEST_CASE("AuthRoutes::require_permission — operator MCP tier IS allowed ApiToken:Rotate "
          "(the actual fix: a DISTINCT operation from ApiToken:Write, giving REST rotate/"
          "confirm true parity with the MCP tools without touching ApiToken:Write at all)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-atr-op", "test_user",
                                            now + 3600, "", "operator");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Rotate");
    CHECK(ok);
}

// ---------------------------------------------------------------------------
// #2963 legacy (RBAC-off) self-service allowlist: ApiToken:Rotate must be
// reachable by a plain non-admin, non-MCP-tier caller (a cookie session or an
// untiered PAT) — composed with the legacy "non-Read needs admin" rule this
// was previously admin-only for everyone else in the shipped default (RBAC
// disabled) configuration, defeating the reason the feature exists. Safe
// because ApiTokenStore::rotate_token/confirm_token_rotation independently
// refuse any requesting_user other than the resolved row's own
// principal_id — this gate only decides "may attempt".
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — a plain non-admin, untiered caller IS allowed "
          "ApiToken:Rotate under RBAC-off (legacy self-service allowlist, #2963)",
          "[pg][auth_routes][legacy][self_service]") {
    AuthRoutesFixture fix;
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "password1234", auth::Role::user));
    auto raw = fix.api_tokens->create_token("plain-user-pat", "plain_user");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Rotate");
    CHECK(ok);
}

TEST_CASE("AuthRoutes::require_permission — the #2963 self-service allowlist does NOT widen "
          "to a sibling non-Read operation — a plain non-admin caller is still denied "
          "ApiToken:Write under RBAC-off",
          "[pg][auth_routes][legacy][self_service]") {
    AuthRoutesFixture fix;
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "password1234", auth::Role::user));
    auto raw = fix.api_tokens->create_token("plain-user-pat-2", "plain_user");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Write");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
}

TEST_CASE("AuthRoutes::require_scoped_permission — the #2963 self-service allowlist applies "
          "identically to the scoped variant (kept in sync, per its own comment)",
          "[pg][auth_routes][legacy][self_service]") {
    AuthRoutesFixture fix;
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "password1234", auth::Role::user));
    auto raw = fix.api_tokens->create_token("plain-user-pat-3", "plain_user");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_scoped_permission(req, res, "ApiToken", "Rotate", "agent-1");
    CHECK(ok);
}

TEST_CASE("AuthRoutes::require_permission — an operator-tier MCP token minted by a "
          "NON-ADMIN creator now passes ApiToken:Rotate under RBAC-off (#2963's legacy "
          "allowlist has live effect on MCP too, not just REST — the mcp_tier branch "
          "falls through to legacy on a passing tier check, it does not return true)",
          "[pg][auth_routes][legacy][self_service][mcp]") {
    AuthRoutesFixture fix;
    // Deliberately NON-admin creator — the pre-existing sibling test at
    // "operator MCP tier IS allowed ApiToken:Rotate" above uses `test_user`,
    // which the fixture registers as admin, so it cannot distinguish "the
    // mcp_tier branch alone admits this" from "it fell through and the
    // legacy branch's OWN admin-role check admitted it separately" — both
    // would pass that test. This one pins the actual claim: before #2963,
    // this exact token (operator tier, non-admin creator, RBAC-off) was
    // DENIED at the legacy branch after tier_allows() let it fall through;
    // #2963's legacy self-service allowlist is what makes it pass now.
    REQUIRE(fix.auth_mgr.upsert_user("plain_operator_user", "password1234", auth::Role::user));
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-atr-op-nonadmin", "plain_operator_user",
                                            now + 3600, "", "operator");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "ApiToken", "Rotate");
    CHECK(ok);
}

// ---------------------------------------------------------------------------
// #4028/#520 security regression guard: an admin-owned MCP token (any tier)
// must still be blocked from the new settings read-twins' securables, even
// though those routes gate via require_permission (not require_admin) and
// even though topology-floor's legacy-role fallback would otherwise admit
// an admin-owned MCP session (see auth_routes.cpp's "an admin's MCP token
// passes the floor here ... that is intended" note, and the AccessReview/
// UserManagement/EnginePrincipal routes that deliberately rely on it). The
// fix lives at the tier_allows() chokepoint (mcp_policy.hpp), not here —
// this test exercises the real end-to-end require_permission() path so a
// future change to either layer can't silently reopen it. Companion
// tier_allows()-only tests: test_mcp_server.cpp "no tier admits the #4028
// server-administration securables".
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — no MCP tier (incl. readonly, admin-owned) "
          "reaches the #4028 settings-administration securables",
          "[pg][auth_routes][scope][mcp][security]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    for (const std::string_view securable :
         {"TlsConfig", "PluginSigning", "ServerConfig", "AnalyticsConfig"}) {
        CAPTURE(securable);
        // test_user is admin and RBAC is disabled on this fixture — the exact
        // combination that lets an admin-owned MCP token fall through the
        // legacy topology-floor branch for securables that don't carry this
        // tier-level deny.
        auto raw = fix.api_tokens->create_token(
            "mcp-settings-ro-" + std::string(securable), "test_user", now + 3600, "", "readonly");
        REQUIRE(raw.has_value());
        auto req = request_with_header("Authorization", "Bearer " + *raw);
        httplib::Response res;

        bool ok = fix.ar->require_permission(req, res, std::string(securable), "Read");
        CHECK_FALSE(ok);
        CHECK(res.status == 403);
        CHECK(res.body.find("MCP token tier does not allow") != std::string::npos);
    }
}

// #5771: AuditLog:Read is in the topology floor. The audit surfaces are reached by
// ordinary API tokens as well as cookie sessions; a token session carries its creator's
// live legacy role, so with RBAC off a non-admin creator's token is refused and an
// admin creator's is admitted. Real bearer -> require_permission path (no mocks).
TEST_CASE("AuthRoutes::require_permission — AuditLog:Read floor: RBAC-off ordinary API token "
          "of a non-admin is refused, an admin-owned token is admitted (#5771)",
          "[pg][auth_routes][security][floor]") {
    AuthRoutesFixture fix;
    REQUIRE(fix.auth_mgr.upsert_user("plain_user", "plain_password1", auth::Role::user));
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();

    auto user_raw = fix.api_tokens->create_token("audit-user", "plain_user", now + 3600);
    REQUIRE(user_raw.has_value());
    auto admin_raw = fix.api_tokens->create_token("audit-admin", "test_user", now + 3600);
    REQUIRE(admin_raw.has_value());

    {
        auto req = request_with_header("Authorization", "Bearer " + *user_raw);
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        CHECK(res.status == 403);
        CHECK(fix.counter("yuzu_auth_topology_floor_denied_total",
                          {{"permission", "AuditLog:Read"}}) == 1.0);
    }
    {
        auto req = request_with_header("Authorization", "Bearer " + *admin_raw);
        httplib::Response res;
        CHECK(fix.ar->require_permission(req, res, "AuditLog", "Read"));
        CHECK(fix.counter("yuzu_auth_topology_floor_denied_total",
                          {{"permission", "AuditLog:Read"}}) == 1.0);
    }
}

// ---------------------------------------------------------------------------
// require_scoped_permission MCP-tier enforcement tests (#520)
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_scoped_permission — operator MCP tier allows Execute without RBAC",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    // operator tier permits Execution:Execute; creator is admin; RBAC disabled → pass.
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-rsp", "test_user",
                                            now + 3600, "", "operator");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_scoped_permission(req, res, "Execution", "Execute", "agent-1");
    CHECK(ok);
}

TEST_CASE("AuthRoutes::require_scoped_permission — readonly MCP tier blocks Execute",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-rsp2", "test_user",
                                            now + 3600, "", "readonly");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_scoped_permission(req, res, "Execution", "Execute", "agent-1");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("MCP token tier does not allow Execution:Execute") != std::string::npos);
    // #1549 review MEDIUM: the scoped-gate denial now carries the A4 envelope —
    // a correlation_id and a structured securable_type:operation permission field.
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(j["error"]["permission"].get<std::string>() == "Execution:Execute");
    CHECK(j["meta"]["api_version"].get<std::string>() == "v1");
    // The body's correlation_id is echoed on the X-Correlation-Id header so a caller
    // can correlate without parsing the body.
    CHECK(res.get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

// ---------------------------------------------------------------------------
// supervised-tier approval enforcement on REST transport (sec-H1 / CH-1)
// The MCP server DENIES supervised+destructive ops (kTierDenied) because Phase 2
// re-dispatch is not built — it deliberately does NOT return kApprovalRequired,
// which the A4 contract reserves for a pollable approval (approval_id +
// status_url) it cannot honestly produce. The REST transport must mirror that
// denial — a supervised MCP token must not bypass the approval gate by switching
// endpoints.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — supervised MCP token blocked from approval-gated Execute",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-rp", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/api/v1/executions"; // a REST (non-MCP) transport
    httplib::Response res;

    // tier_allows("supervised", Execution, Execute) → true
    // requires_approval("supervised", Execution, Execute) → true
    // → on a REST transport the approval gate is enforced here so an MCP token
    //   cannot bypass the ticket flow by switching endpoints (#520).
    bool ok = fix.ar->require_permission(req, res, "Execution", "Execute");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
    // The remediation names the MCP tools mapped to this pair, derived from the catalogue, and
    // not the tool of another pair.
    const auto tools = yuzu::server::mcp::approval_gated_tools_for_pair("Execution", "Execute");
    REQUIRE_FALSE(tools.empty());
    const auto remediation = nlohmann::json::parse(res.body)["error"]["remediation"].get<std::string>();
    for (const auto& t : tools)
        CHECK(remediation.find(t) != std::string::npos);
    CHECK(remediation.find("ticket-then-recall") != std::string::npos);
    CHECK(res.body.find("execute_workflow") == std::string::npos);
}

// Complement of the above: on the MCP JSON-RPC transport (`/mcp/v1/`) the C8 gate
// in mcp_server.cpp is the authoritative approval gate (ticket-then-recall, #289),
// so require_permission must NOT re-deny an approval-gated op here — otherwise the
// recall consumes the ticket then dies at the auth layer. This is the exact
// integration bug the UAT smoke caught (the MCP unit harness mocks perm_fn).
TEST_CASE("AuthRoutes::require_permission — approval gate is skipped on the MCP transport",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-mcp", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.path = "/mcp/v1/"; // the MCP transport — C8 governs approval
    httplib::Response res;

    // Same (supervised, Execution:Execute) that the REST case above denies — here
    // the approval denial must NOT fire. RBAC is permissive in this fixture (the
    // "allows Read" case returns true), so this passes through to true.
    bool ok = fix.ar->require_permission(req, res, "Execution", "Execute");
    CHECK(ok);
    CHECK(res.body.find("approval") == std::string::npos); // the approval gate did not fire
}

// PR #1796 review C2: quarantine is Security:Execute on BOTH transports. The
// kToolSecurity mapping and requires_approval("supervised","Security","Execute")
// move together (see the invariant note above kToolSecurity in mcp_server.cpp),
// so the REST POST/DELETE /api/v1/quarantine routes — which gate on
// perm_fn("Security","Execute") — are mirror-denied here for a supervised token.
// Before the fix the mapping said Security:Write while the routes checked
// Execute, so requires_approval() was false for the REST pair and a supervised
// MCP token could quarantine (and release) via REST with NO approval (#520).
TEST_CASE("AuthRoutes::require_permission — supervised token mirror-denied on REST quarantine POST",
          "[pg][auth_routes][scope][mcp][quarantine]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-quar-post", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.method = "POST";
    req.path = "/api/v1/quarantine"; // the exact route the REST quarantine gate runs on
    httplib::Response res;

    // tier_allows("supervised", Security, Execute) → true
    // requires_approval("supervised", Security, Execute) → true (the C2 rule)
    // → non-MCP transport ⇒ the approval mirror-denial fires (#520).
    bool ok = fix.ar->require_permission(req, res, "Security", "Execute");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_permission — supervised token mirror-denied on REST quarantine DELETE",
          "[pg][auth_routes][scope][mcp][quarantine]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-quar-del", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    req.method = "DELETE";
    req.path = "/api/v1/quarantine/agent-1"; // release route — same Security:Execute gate
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "Security", "Execute");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_scoped_permission — supervised MCP token blocked from approval-gated Delete",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-rsp", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_scoped_permission(req, res, "Tag", "Delete", "agent-1");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_permission — supervised MCP token allows Read (not approval-gated)",
          "[pg][auth_routes][scope][mcp]") {
    AuthRoutesFixture fix;
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch()).count();
    auto raw = fix.api_tokens->create_token("mcp-sup-read", "test_user",
                                            now + 3600, "", "supervised");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool ok = fix.ar->require_permission(req, res, "Infrastructure", "Read");
    CHECK(ok);
}

// ---------------------------------------------------------------------------
// require_permission — service-scoped token default-deny flip (#2298 PR 3,
// "the flip"). ITServiceOwner remains the authority CEILING (checked first,
// unchanged) but is no longer sufficient on its own — a pair also has to
// clear the seeded-EMPTY `kServiceScopeGlobalSafe` allow-list. Swept every
// service-scoped-token test in the suite before writing these: every
// existing one either drives a FAKE perm_fn/scoped_perm_fn (route-level and
// MCP harnesses — test_rest_guaranteed_state.cpp, test_guardian_routes.cpp,
// test_mcp_server.cpp, test_schedule_routes.cpp, etc. — none call the real
// AuthRoutes gate) or already expects deny via an interim
// deny_service_scoped_*/deny_fleet_wide_service_scoped helper that fires
// BEFORE perm_fn is ever reached. None pinned the OLD "ITServiceOwner holds
// it ⇒ admit" shape this flip removes, so none needed updating.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — service-scoped token: ITServiceOwner "
          "ceiling holds but the default-deny allow-list still denies (the flip)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    // "Response"/"Read" is a real, catalogued (securable_type, operation)
    // pair — role_permissions FK-references securable_types/operations, so a
    // synthetic name is rejected by the store, not just untested. Granted
    // EXPLICITLY here so the precondition is this test's own, not incidental
    // to whatever ITServiceOwner's real seed happens to already grant.
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "allow"}).has_value());
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_permission(req, res, "Response", "Read");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("global-safe allow-list") != std::string::npos);
    auto j = nlohmann::json::parse(res.body);
    // No `.permission` field: the allow-list is compile-time-empty, so no
    // RBAC grant would admit this caller — naming one would be a false
    // self-remediation claim (routed-concern MUST, enterprise-readiness
    // Finding A).
    CHECK_FALSE(j["error"].contains("permission"));

    // The metric drives Phase 2 prioritization — path_class="default" since
    // this request never sets req.path (resolve_body_cap's catch-all row).
    CHECK(r.counter("yuzu_auth_service_scope_default_denied_total",
                     {{"permission", "Response:Read"}, {"path_class", "default"}}) == 1);
}

TEST_CASE("AuthRoutes::require_permission — service-scoped token lacking the "
          "ITServiceOwner ceiling denies with the ceiling message, never reaching "
          "the default-deny check (ceiling still enforced FIRST)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    // Explicit DENY, not merely "not granted" — makes the precondition this
    // test's own regardless of ITServiceOwner's real default seed.
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "deny"}).has_value());
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_permission(req, res, "Response", "Read");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("requires ITServiceOwner AND an explicit service-scope "
                        "allow-list entry") != std::string::npos);
    auto j = nlohmann::json::parse(res.body);
    // No `.permission` field: post-flip, ITServiceOwner alone is necessary
    // but no longer sufficient (the allow-list check still applies below).
    CHECK_FALSE(j["error"].contains("permission"));
    // Never reached the default-deny check for this pair.
    CHECK(r.counter("yuzu_auth_service_scope_default_denied_total",
                     {{"permission", "Response:Read"}, {"path_class", "default"}}) == 0);
}

TEST_CASE("AuthRoutes::require_permission — service-scoped token hard-403s when "
          "RBAC enforcement is not in effect (decision: preserve hard-403, do NOT "
          "let require_fleet_read's narrowed-not-denied posture leak in here)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "allow"}).has_value());
    r.rbac.set_rbac_enabled(false); // genuinely, freshly disabled
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_permission(req, res, "Response", "Read");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("require RBAC to be enabled") != std::string::npos);
    // No `.permission` field: granting `perm` does not fix "RBAC disabled".
    auto j = nlohmann::json::parse(res.body);
    CHECK_FALSE(j["error"].contains("permission"));
}

TEST_CASE("AuthRoutes::require_permission — the seeded-empty allow-list's admit "
          "path via the testonly override seam (kServiceScopeGlobalSafe is "
          "constexpr-empty in production, so this wiring has no real-table path "
          "to exercise otherwise)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "allow"}).has_value());
    REQUIRE(r.rbac.assign_role({"user", "minter", "Administrator"}).has_value()); // minter holds it
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    r.ar->set_service_scope_global_safe_override_for_test(
        std::vector<authz::PermPair>{{"Response", "Read"}});
    bool ok = r.ar->require_permission(req, res, "Response", "Read");
    CHECK(ok);
    CHECK(r.counter("yuzu_auth_service_scope_default_denied_total",
                     {{"permission", "Response:Read"}, {"path_class", "default"}}) == 0);

    // Clearing the override reverts to the real, empty, production table.
    r.ar->set_service_scope_global_safe_override_for_test(std::nullopt);
    httplib::Response res2;
    bool ok2 = r.ar->require_permission(req, res2, "Response", "Read");
    CHECK_FALSE(ok2);
    CHECK(res2.status == 403);
}

// ---------------------------------------------------------------------------
// require_scoped_permission — empty-agent_id hole (#2298 PR 3 §3b). An empty
// agent_id used to skip the ONLY comparison that could deny the service
// branch and fall through to an unconditional `return true` — an "allow
// everything" degenerate for any service-scoped caller who omits the target.
// Latent, not live, at every one of AuthRoutes's own callers — but real for
// at least one *_routes.cpp `scoped_perm_fn_` consumer that derives its id
// from an optional query param with no upstream empty-check
// (device_routes.cpp's /fragments/device/page: `req.has_param("id") ? ... :
// ""`) — swept and confirmed those route-level tests all inject a FAKE
// scoped_perm_fn (test_device_routes.cpp:852 passes `{}`), so none exercise
// this real function and none need updating for this fix.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_scoped_permission — service-scoped token with "
          "empty agent_id now 400s instead of falling through to an "
          "unconditional admit",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Write", "allow"}).has_value());
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Write", /*agent_id=*/"");
    CHECK_FALSE(ok);
    CHECK(res.status == 400);
    CHECK(res.body.find("agent_id is required") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_scoped_permission — service-scoped token with a "
          "matching non-empty agent_id still admits (regression: only the "
          "empty-id degenerate path changed)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Write", "allow"}).has_value());
    REQUIRE(r.rbac.assign_role({"user", "minter", "Administrator"}).has_value()); // minter holds it
    r.tags.set_tag("agent-1", "service", "printers");
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Write", "agent-1");
    CHECK(ok);
}

TEST_CASE("AuthRoutes::require_scoped_permission — service-scoped token with a "
          "non-matching agent_id still 403s (regression)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Write", "allow"}).has_value());
    r.tags.set_tag("agent-2", "service", "other-service");
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Write", "agent-2");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("not in service") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_scoped_permission — service-scoped token hard-403s "
          "when RBAC enforcement is not in effect (same standardized predicate "
          "as require_permission, #2298 PR 3)",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Write", "allow"}).has_value());
    r.rbac.set_rbac_enabled(false);
    r.tags.set_tag("agent-1", "service", "printers");
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Write", "agent-1");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("require RBAC to be enabled") != std::string::npos);
    // No `.permission` field: granting `perm` does not fix "RBAC disabled".
    auto j = nlohmann::json::parse(res.body);
    CHECK_FALSE(j["error"].contains("permission"));
}

TEST_CASE("AuthRoutes::require_scoped_permission — service-scoped token lacking "
          "the ITServiceOwner ceiling denies with the ceiling message, never "
          "reaching the per-agent service-tag check",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Write", "deny"}).has_value());
    r.tags.set_tag("agent-1", "service", "printers");
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Write", "agent-1");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("requires ITServiceOwner AND the target agent's service tag "
                        "to match the token's scope") != std::string::npos);
    // No `.permission` field: post-flip, ITServiceOwner alone is necessary
    // but no longer sufficient (the agent's service tag must still match).
    auto j = nlohmann::json::parse(res.body);
    CHECK_FALSE(j["error"].contains("permission"));
}

// ---------------------------------------------------------------------------
// Dual-attribute tokens (UP-1, Gate 4/5 governance): a token can carry BOTH
// `scope_service` and `mcp_tier` — `validate_human_mint` (api_token_store.cpp)
// has no mutual-exclusivity check, so this is a real mintable input, not a
// hypothetical. Every mcp_tier block in this file checks-and-continues on an
// allowed tier, then unconditionally FALLS THROUGH into the service-scoped
// branch below it — it never returns `true` itself. These tests pin that
// fall-through property directly: a dual-attribute token, on a tier-allowed
// operation, must still be default-denied by the service branch exactly like
// a scope_service-only token. A single added `return true;` inside any
// mcp_tier block would flip these green->red.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_permission — a dual-attribute token (scope_service "
          "+ mcp_tier=readonly, tier-allowed op) still hits the service-scoped "
          "default-deny, not an mcp_tier fall-through admit",
          "[pg][auth_routes][service_scope][mcp]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Response", "Read", "allow"}).has_value());
    auto token = r.mint("printers", "readonly"); // readonly tier allows Read
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_permission(req, res, "Response", "Read");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    CHECK(res.body.find("global-safe allow-list") != std::string::npos);
    // Reached the default-deny check (and its metric) — proof the mcp_tier
    // block fell through rather than returning true on its own.
    CHECK(r.counter("yuzu_auth_service_scope_default_denied_total",
                     {{"permission", "Response:Read"}, {"path_class", "default"}}) == 1);
}

TEST_CASE("AuthRoutes::require_scoped_permission — a dual-attribute token "
          "(scope_service + mcp_tier=readonly, tier-allowed op, matching agent) "
          "still resolves via the service-scoped agent-tag check, not an "
          "mcp_tier fall-through admit",
          "[pg][auth_routes][service_scope][mcp]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    REQUIRE(r.rbac.set_permission({"ITServiceOwner", "Tag", "Read", "allow"}).has_value());
    r.tags.set_tag("agent-2", "service", "other-service"); // deliberately non-matching
    auto token = r.mint("printers", "readonly");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    bool ok = r.ar->require_scoped_permission(req, res, "Tag", "Read", "agent-2");
    CHECK_FALSE(ok);
    CHECK(res.status == 403);
    // Reached the per-agent service-tag comparison (not an mcp_tier
    // fall-through admit that would have skipped it).
    CHECK(res.body.find("not in service") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_list_read — a dual-attribute token "
          "(scope_service + mcp_tier=readonly) is still refused outright: this "
          "gate has no fall-through-to-admit path for service-scoped tokens to "
          "begin with (unlike require_permission/require_scoped_permission), "
          "so mcp_tier cannot open one",
          "[pg][auth_routes][service_scope][mcp]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    auto token = r.mint("printers", "readonly");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    auto gate = r.ar->require_list_read(req, res, "Response", "Read");
    CHECK_FALSE(gate.admitted);
    CHECK(res.status == 403);
    CHECK(res.body.find("cannot read the fleet-wide status rollup") != std::string::npos);
}

// Clause 5 of the service-scoped confinement row: a blanket deny must not name a `.permission`
// that would not admit the caller. This gate refuses the whole credential class, so granting
// Response:Read to anyone would not admit a service-scoped token.
TEST_CASE("AuthRoutes::require_list_read: the service-scoped-token 403 names no `permission` "
          "field and keeps its message",
          "[pg][auth_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db_, service_scope_flip_rbac_tpl);
    ServiceScopeFlipRig r{rbac_db_.dsn()};
    auto token = r.mint("printers");
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;

    auto gate = r.ar->require_list_read(req, res, "Response", "Read");
    CHECK_FALSE(gate.admitted);
    CHECK(res.status == 403);
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j["error"]["message"] ==
          "service-scoped tokens cannot read the fleet-wide status rollup");
    CHECK_FALSE(j["error"].contains("permission"));
    CHECK(res.body.find("\"permission\"") == std::string::npos);
}

// ---------------------------------------------------------------------------
// authz::is_service_tag_key / authz::service_scope_may_mutate_tag_key (#3289)
// — pure predicates in service_scope_policy.hpp. No fixture, no store.
// ---------------------------------------------------------------------------

TEST_CASE("authz::is_service_tag_key — matches the canonical key and common case "
          "variants, rejects everything else",
          "[auth_routes][service_scope][tag_write]") {
    using yuzu::server::authz::is_service_tag_key;
    CHECK(is_service_tag_key("service"));
    CHECK(is_service_tag_key("Service"));
    CHECK(is_service_tag_key("SERVICE"));
    CHECK(is_service_tag_key("SeRviCe"));
    CHECK_FALSE(is_service_tag_key("environment"));
    CHECK_FALSE(is_service_tag_key("service2"));
    CHECK_FALSE(is_service_tag_key("servic"));
    CHECK_FALSE(is_service_tag_key(""));
}

TEST_CASE("authz::service_scope_may_mutate_tag_key — denies a service-scoped "
          "session mutating the service key, value-blind; admits every other "
          "combination (#3289)",
          "[auth_routes][service_scope][tag_write]") {
    using yuzu::server::authz::service_scope_may_mutate_tag_key;
    // Service-scoped session, service key: DENY. Value-blind — the function
    // does not take a value parameter at all, so a would-be no-op rewrite of
    // the token's own current value is denied identically to any other.
    CHECK_FALSE(service_scope_may_mutate_tag_key("printers", "service"));
    CHECK_FALSE(service_scope_may_mutate_tag_key("printers", "Service"));
    // Service-scoped session, non-service key: ADMIT.
    CHECK(service_scope_may_mutate_tag_key("printers", "environment"));
    CHECK(service_scope_may_mutate_tag_key("printers", "owner"));
    // Non-scoped session (empty token_scope_service): ADMIT regardless of key —
    // this predicate only confines service-scoped sessions.
    CHECK(service_scope_may_mutate_tag_key("", "service"));
    CHECK(service_scope_may_mutate_tag_key("", "environment"));
}

// ---------------------------------------------------------------------------
// AuthRoutes::deny_service_scoped_session (#2298 PR 3 §3e) — the shared gate
// server.cpp's require_auth-only fragment/stream routes call directly, since
// they never reach require_permission/require_scoped_permission at all (so
// §3a/§3b's flip never runs for them). Needs no RBAC store — the fixture
// leaves it nullptr, matching the function's own dependency (require_auth +
// audit_log only).
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::deny_service_scoped_session — a service-scoped token is denied",
          "[pg][auth_routes][service_scope]") {
    AuthRoutesFixture fix;
    auto now = service_scope_flip_now_epoch();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "printers", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_session(
        req, res, "health.fragment.access_denied",
        "service-scoped tokens may not read the fleet-wide health summary", "Health", "svc-1",
        "Inventory:Read");
    CHECK(must_return);
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["code"].get<int>() == 403);
    CHECK(j["error"]["message"].get<std::string>().find("service-scoped tokens may not read") !=
          std::string::npos);
    CHECK(j["error"]["permission"].get<std::string>() == "Inventory:Read");
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res.get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("AuthRoutes::deny_service_scoped_session — default call (no explicit "
          "permission) omits the A4 permission field",
          "[pg][auth_routes][service_scope]") {
    // Matches production's actual call shape — every server.cpp site calls
    // this with 4 args, relying on the default. `permission` defaults empty
    // (not a securable pair): every route this gate covers is a blanket
    // deny with no grant that would admit a service-scoped token, so naming
    // one would be a false self-remediation claim in the A4 body.
    AuthRoutesFixture fix;
    auto now = service_scope_flip_now_epoch();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "printers", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_session(
        req, res, "health.fragment.access_denied",
        "service-scoped tokens may not read the fleet-wide health summary");
    CHECK(must_return);
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK_FALSE(j["error"].contains("permission"));
}

TEST_CASE("AuthRoutes::deny_service_scoped_session — an ordinary (non-scoped) "
          "session is unaffected (regression)",
          "[pg][auth_routes][service_scope]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token(); // no scope_service
    auto req = request_with_header("Authorization", "Bearer " + raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_session(
        req, res, "health.fragment.access_denied",
        "service-scoped tokens may not read the fleet-wide health summary");
    CHECK_FALSE(must_return);
    // res is untouched — httplib::Response defaults status to -1.
    CHECK(res.status == -1);
    CHECK(res.body.empty());
}

TEST_CASE("AuthRoutes::deny_service_scoped_session — no session at all defers to "
          "require_auth's own 401 (defence-in-depth, unreachable behind the "
          "pre-routing chokepoint today)",
          "[pg][auth_routes][service_scope]") {
    AuthRoutesFixture fix;
    httplib::Request req; // no credential of any kind
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_session(
        req, res, "health.fragment.access_denied",
        "service-scoped tokens may not read the fleet-wide health summary");
    CHECK(must_return);
    CHECK(res.status == 401);
}

// ---------------------------------------------------------------------------
// AuthRoutes::deny_service_scoped_service_tag_mutation (#3289) — the legacy
// dashboard's tag-mutation guard, tested directly against the helper the
// same way deny_service_scoped_session is above (no httplib route harness
// exists for server.cpp's /api/tags/set|delete, matching every sibling
// server.cpp handler; the shared predicate + this direct call together
// cover the decision logic the route wiring only forwards to).
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::deny_service_scoped_service_tag_mutation — a "
          "service-scoped session mutating the service key is denied (#3289)",
          "[pg][auth_routes][service_scope][tag_write]") {
    AuthRoutesFixture fix;
    auto now = service_scope_flip_now_epoch();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "printers", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_service_tag_mutation(
        req, res, "tag.set", "agent-1", "service");
    CHECK(must_return);
    CHECK(res.status == 403);
    auto j = nlohmann::json::parse(res.body);
    CHECK(j["error"]["message"].get<std::string>().find("service-scoped token may not modify") !=
          std::string::npos);
    CHECK_FALSE(j["error"].contains("permission"));
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res.get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
}

TEST_CASE("AuthRoutes::deny_service_scoped_service_tag_mutation — case-insensitive "
          "('Service') (#3289)",
          "[pg][auth_routes][service_scope][tag_write]") {
    AuthRoutesFixture fix;
    auto now = service_scope_flip_now_epoch();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "printers", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_service_tag_mutation(
        req, res, "tag.delete", "agent-1", "Service");
    CHECK(must_return);
    CHECK(res.status == 403);
}

TEST_CASE("AuthRoutes::deny_service_scoped_service_tag_mutation — a "
          "service-scoped session mutating a NON-service key is admitted "
          "(#3289 regression)",
          "[pg][auth_routes][service_scope][tag_write]") {
    AuthRoutesFixture fix;
    auto now = service_scope_flip_now_epoch();
    auto raw = fix.api_tokens->create_token("scoped", "test_user", now + 3600, "printers", "");
    REQUIRE(raw.has_value());
    auto req = request_with_header("Authorization", "Bearer " + *raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_service_tag_mutation(
        req, res, "tag.set", "agent-1", "environment");
    CHECK_FALSE(must_return);
    CHECK(res.status == -1); // untouched
}

TEST_CASE("AuthRoutes::deny_service_scoped_service_tag_mutation — an "
          "ordinary (non-scoped) session is unaffected (#3289 regression)",
          "[pg][auth_routes][service_scope][tag_write]") {
    AuthRoutesFixture fix;
    auto raw = fix.mint_token(); // no scope_service
    auto req = request_with_header("Authorization", "Bearer " + raw);
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_service_tag_mutation(
        req, res, "tag.set", "agent-1", "service");
    CHECK_FALSE(must_return);
    CHECK(res.status == -1);
}

TEST_CASE("AuthRoutes::deny_service_scoped_service_tag_mutation — no session "
          "at all defers to require_auth's own 401 (#3289)",
          "[pg][auth_routes][service_scope][tag_write]") {
    AuthRoutesFixture fix;
    httplib::Request req; // no credential of any kind
    httplib::Response res;

    bool must_return = fix.ar->deny_service_scoped_service_tag_mutation(
        req, res, "tag.set", "agent-1", "service");
    CHECK(must_return);
    CHECK(res.status == 401);
}

// ---------------------------------------------------------------------------
// Bearer token length guard tests (#630 — Claude review F4/F6)
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_auth — oversized Bearer token is rejected (DoS protection #630)",
          "[pg][auth_routes][dos]") {
    AuthRoutesFixture fix;
    std::string big_token(1000, 'a');
    auto req = request_with_header("Authorization", "Bearer " + big_token);
    httplib::Response res;

    auto session = fix.ar->require_auth(req, res);
    CHECK_FALSE(session.has_value());
    CHECK(res.status == 401); // Rejected before reaching ApiTokenStore
}

TEST_CASE("AuthRoutes::require_auth — oversized X-Yuzu-Token is rejected (DoS protection #630)",
          "[pg][auth_routes][dos]") {
    AuthRoutesFixture fix;
    std::string big_token(1000, 'b');
    auto req = request_with_header("X-Yuzu-Token", big_token);
    httplib::Response res;

    auto session = fix.ar->require_auth(req, res);
    CHECK_FALSE(session.has_value());
    CHECK(res.status == 401);
}

// ---------------------------------------------------------------------------
// AuthRoutes::url_decode — malformed percent-sequence safety (H-A)
//
// Prior to this fix, AuthRoutes::url_decode called std::stoul on any two
// characters that followed a '%', throwing std::invalid_argument for non-hex
// sequences such as "%GH" or a bare "%" and causing a 500 on form-encoded
// POST handlers (login, MFA, SAML ACS).
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::url_decode — valid percent-encoded sequences decode correctly",
          "[auth_routes][url_decode]") {
    CHECK(AuthRoutes::url_decode("hello%20world") == "hello world");
    CHECK(AuthRoutes::url_decode("%26")            == "&");
    CHECK(AuthRoutes::url_decode("%3D")            == "=");
    CHECK(AuthRoutes::url_decode("%41")            == "A"); // 0x41 = 'A'
    CHECK(AuthRoutes::url_decode("key%3Dvalue")    == "key=value");
}

TEST_CASE("AuthRoutes::url_decode — plus sign decoded to space", "[auth_routes][url_decode]") {
    CHECK(AuthRoutes::url_decode("hello+world") == "hello world");
}

TEST_CASE("AuthRoutes::url_decode — bare percent passed through literally (H-A)",
          "[auth_routes][url_decode]") {
    // A bare '%' at end of string — no two chars follow → emit literally.
    CHECK(AuthRoutes::url_decode("%")        == "%");
    CHECK(AuthRoutes::url_decode("test%")    == "test%");
}

TEST_CASE("AuthRoutes::url_decode — single hex digit after percent passed through (H-A)",
          "[auth_routes][url_decode]") {
    // '%' followed by exactly one char (truncated) → emit literally.
    CHECK(AuthRoutes::url_decode("%2")       == "%2");
    CHECK(AuthRoutes::url_decode("abc%2")    == "abc%2");
}

TEST_CASE("AuthRoutes::url_decode — non-hex chars after percent passed through (H-A)",
          "[auth_routes][url_decode]") {
    // '%GH' — 'G' is not a hex digit in the first nibble → emit '%' literally.
    CHECK(AuthRoutes::url_decode("%GH")      == "%GH");
    // '%1G' — second nibble non-hex.
    CHECK(AuthRoutes::url_decode("%1G")      == "%1G");
    // Mid-string malformed, rest is plain text.
    CHECK(AuthRoutes::url_decode("a%GHb")    == "a%GHb");
}

TEST_CASE("AuthRoutes::url_decode — mixed valid and malformed sequences (H-A)",
          "[auth_routes][url_decode]") {
    // The malformed '%GH' is passed through; the valid '%41' decodes to 'A'.
    CHECK(AuthRoutes::url_decode("%GH%41")   == "%GHA");
    CHECK(AuthRoutes::url_decode("ok%41")    == "okA");
}

// ── revalidate_stream: the tri-state a HELD-OPEN stream needs ────────────────
//
// This is the production implementation of ADR-1005 Decision 15(c)/(i) — the code
// that decides, every heartbeat tick, whether a live MCP SSE stream keeps running.
// The distinction it draws is the whole point: a REVOKED credential must cut the
// stream on the spot, while an auth store that merely cannot be REACHED must not cut
// every stream on the fleet at the same instant (chaos CH-4).

TEST_CASE("revalidate_stream: a live token for the stream's principal is valid",
          "[pg][auth][stream][ch4]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + token);
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kValid);
}

TEST_CASE("revalidate_stream: a revoked token DEFINITIVELY ends the stream",
          "[pg][auth][stream][ch4]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto live = f.api_tokens->validate_token(token);
    REQUIRE(live.has_value());
    REQUIRE(f.api_tokens->revoke_token(live->token_id));

    auto req = request_with_header("Authorization", "Bearer " + token);
    // kRevoked, NOT kIndeterminate: an indeterminate answer would buy the revoked
    // credential a full grace window of extra life on a live stream.
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_stream: a valid token for ANOTHER principal is not authority",
          "[pg][auth][stream][ch4]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token(); // belongs to test_user
    auto req = request_with_header("Authorization", "Bearer " + token);
    // The stream carries test_user's messages. A credential that authenticates as
    // somebody else does not entitle the holder to keep reading them.
    CHECK(f.ar->revalidate_stream(req, "someone_else", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_stream: no credential at all is a definitive no", "[pg][auth][stream][ch4]") {
    AuthRoutesFixture f;
    httplib::Request bare;
    CHECK(f.ar->revalidate_stream(bare, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_stream: a dead cookie FALLS THROUGH to a live token",
          "[pg][auth][stream][ch4]") {
    // The invariant: a stream lives iff a fresh request with these headers would still
    // authenticate as this principal — so this must mirror resolve_session's
    // fall-through exactly. An earlier version returned kRevoked as soon as the cookie
    // failed, which killed a perfectly good token-authenticated stream every 3 s (in a
    // reconnect loop) whenever the client also carried a stale cookie from a browser
    // jar or a cookie-injecting proxy.
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    httplib::Request req;
    req.set_header("Cookie", "yuzu_session=dead-and-gone");
    req.set_header("Authorization", "Bearer " + token);
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kValid);
}

TEST_CASE("revalidate_attached: a stream's recheck answers for the credential it was opened with",
          "[pg][auth][stream]") {
    namespace mcp = yuzu::server::mcp;
    AuthRoutesFixture f;
    const auto tier = GENERATE(std::string{}, std::string{"readonly"});
    const auto scope = GENERATE(std::string{}, std::string{"web"});
    INFO("tier=" << tier << " scope=" << scope);
    const auto expiry = service_scope_flip_now_epoch() + 3600;
    auto token = f.api_tokens->create_token("unit-test", "test_user", expiry, scope, tier);
    REQUIRE(token.has_value());
    auto cookie = f.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(cookie.has_value());
    const mcp::StreamRevalidateFn recheck = [&f](const httplib::Request& r,
                                                 const std::string& principal) {
        return f.ar->revalidate_stream(r, principal, auth::CredentialReadMode::kCached);
    };
    httplib::Request req;
    req.set_header("Cookie", "yuzu_session=" + *cookie);
    req.set_header("Authorization", "Bearer " + *token);
    request_pin::end_request(); // a content provider runs outside any request scope

    const auto by_cookie = f.ar->resolve_session(req);
    REQUIRE(by_cookie.has_value());
    REQUIRE(by_cookie->api_token_id.empty());
    const auto by_token =
        f.ar->resolve_session(request_with_header("Authorization", "Bearer " + *token));
    REQUIRE(by_token.has_value());
    REQUIRE_FALSE(by_token->api_token_id.empty());

    CHECK(mcp::revalidate_attached(recheck, *by_cookie, req, "test_user") ==
          auth::CredentialCheck::kValid);
    CHECK(mcp::revalidate_attached(recheck, *by_token, req, "test_user") ==
          auth::CredentialCheck::kValid);
    REQUIRE(f.auth_mgr.invalidate_session(*cookie));
    CHECK(mcp::revalidate_attached(recheck, *by_cookie, req, "test_user") ==
          auth::CredentialCheck::kRevoked);
    // A token-opened stream is unaffected by a dead cookie on its attach request.
    CHECK(mcp::revalidate_attached(recheck, *by_token, req, "test_user") ==
          auth::CredentialCheck::kValid);
    CHECK(request_pin::first_actor() == nullptr); // the recheck leaves no pin behind

    // Revoking the attach token ends the stream even with a live cookie on the request.
    const auto fresh = f.auth_mgr.authenticate("test_user", "test_password");
    REQUIRE(fresh.has_value());
    httplib::Request with_live_cookie;
    with_live_cookie.set_header("Cookie", "yuzu_session=" + *fresh);
    with_live_cookie.set_header("Authorization", "Bearer " + *token);
    REQUIRE(f.api_tokens->revoke_token(by_token->api_token_id));
    CHECK(mcp::revalidate_attached(recheck, *by_token, with_live_cookie, "test_user") ==
          auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_attached: a recheck looks up only the attach token", "[pg][auth][stream]") {
    namespace mcp = yuzu::server::mcp;
    AuthRoutesFixture f;
    const auto attach = f.mint_token();
    const auto other = f.mint_token();
    const mcp::StreamRevalidateFn recheck = [&f](const httplib::Request& r,
                                                 const std::string& principal) {
        return f.ar->revalidate_stream(r, principal, auth::CredentialReadMode::kAuthoritative);
    };
    httplib::Request req;
    req.set_header("Authorization", "Bearer " + attach);
    req.set_header("X-Yuzu-Token", other);
    request_pin::end_request();
    const auto admitted = f.ar->resolve_session(req);
    REQUIRE(admitted.has_value());
    {
        yuzu::server::pg::PgConn saboteur{PQconnectdb(f.api_tokens.dsn().c_str())};
        REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{
            PQexec(saboteur.get(), "DROP TABLE api_token_store.api_tokens")};
        REQUIRE(r.ok());
    }
    // The attach token cannot be read: unknown. With it absent from the request, the other
    // token is not read at all, so an unreadable store does not soften the refusal.
    CHECK(mcp::revalidate_attached(recheck, *admitted, req, "test_user") ==
          auth::CredentialCheck::kIndeterminate);
    CHECK(mcp::revalidate_attached(recheck, *admitted, request_with_header("X-Yuzu-Token", other),
                                   "test_user") == auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_attached: a recheck that throws leaves no request scope open",
          "[auth][stream]") {
    namespace mcp = yuzu::server::mcp;
    const mcp::StreamRevalidateFn throwing = [](const httplib::Request&,
                                                const std::string&) -> mcp::StreamRevalidate {
        throw std::runtime_error("recheck");
    };
    request_pin::end_request();
    CHECK_THROWS_AS(mcp::revalidate_attached(throwing, auth::Session{}, httplib::Request{}, "u"),
                    std::runtime_error);
    CHECK_FALSE(request_pin::current().open);
}

TEST_CASE("revalidate_attached: the recheck follows the attach token",
          "[pg][auth][stream]") {
    namespace mcp = yuzu::server::mcp;
    AuthRoutesFixture f;
    const auto tier = GENERATE(std::string{}, std::string{"readonly"});
    const auto scope = GENERATE(std::string{}, std::string{"web"});
    const auto mode =
        GENERATE(auth::CredentialReadMode::kCached, auth::CredentialReadMode::kAuthoritative);
    INFO("tier=" << tier << " scope=" << scope << " mode=" << static_cast<int>(mode));
    const auto expiry = service_scope_flip_now_epoch() + 3600;
    // Only an MCP-tier token can open an MCP stream (mcp_admission.hpp).
    auto first = f.api_tokens->create_token("unit-test", "test_user", expiry, {}, "readonly");
    REQUIRE(first.has_value());
    auto second = f.api_tokens->create_token("unit-test", "test_user", expiry, scope, tier);
    REQUIRE(second.has_value());
    const mcp::StreamRevalidateFn recheck = [&f, mode](const httplib::Request& r,
                                                       const std::string& principal) {
        return f.ar->revalidate_stream(r, principal, mode);
    };
    httplib::Request req;
    req.set_header("Authorization", "Bearer " + *first);
    req.set_header("X-Yuzu-Token", *second);
    request_pin::end_request();
    const auto admitted = f.ar->resolve_session(req);
    REQUIRE(admitted.has_value());
    CHECK(mcp::revalidate_attached(recheck, *admitted, req, "test_user") ==
          auth::CredentialCheck::kValid);
    REQUIRE(f.api_tokens->revoke_token(admitted->api_token_id));
    CHECK(mcp::revalidate_attached(recheck, *admitted, req, "test_user") ==
          auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_stream: X-Yuzu-Token is honoured alongside a dead Bearer",
          "[pg][auth][stream][ch4]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    httplib::Request req;
    req.set_header("Authorization", "Bearer yuzu_not_a_real_token_000000000000");
    req.set_header("X-Yuzu-Token", token);
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kValid);
}

TEST_CASE("revalidate_stream: an unreachable token store is INDETERMINATE, not revoked",
          "[pg][auth][stream][ch4]") {
    // CH-4's second half. If the store cannot answer, we do not KNOW the credential is
    // gone — and treating "cannot tell" as "revoked" would cut every stream on the
    // fleet the moment the auth store hiccupped. The pump rides out a bounded grace
    // window on kIndeterminate instead.
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + token);
    // NOTE: deliberately do NOT validate the token first — a successful validation
    // would populate the 60 s token cache, and the cached answer would sail straight
    // past the broken store, testing nothing.

    // Break the store underneath the token, from a SECOND connection — no test-only
    // hook on the production store, and this is what a real corruption/ops accident
    // looks like from the reader's side: the query it needs will not run.
    {
        yuzu::server::pg::PgConn saboteur{PQconnectdb(f.api_tokens.dsn().c_str())};
        REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{
            PQexec(saboteur.get(), "DROP TABLE api_token_store.api_tokens")};
        REQUIRE(r.ok());
    }

    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) == auth::CredentialCheck::kIndeterminate);
}

// ── revalidate_stream, kAuthoritative: the workflow run's per-step question ───
//
// The per-step credential re-check of a workflow run must see a revoke committed by ANOTHER
// replica, whose in-process cache invalidation never ran here. These tests revoke by a direct
// write from a second connection (the shape another replica's `revoke_token` has from this
// process's point of view): `revoke_token` itself would bump the local generation and erase the
// entry, which is exactly what a remote revoke does not do.

namespace {
void revoke_behind_the_cache(const std::string& dsn, const std::string& token_id) {
    yuzu::server::pg::PgConn saboteur{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
    const char* params[1] = {token_id.c_str()};
    yuzu::server::pg::PgResult r{PQexecParams(
        saboteur.get(),
        "UPDATE api_token_store.api_tokens SET revoked = true WHERE token_id = $1", 1, nullptr,
        params, nullptr, nullptr, 0)};
    REQUIRE(r.status() == PGRES_COMMAND_OK);
    REQUIRE(std::string(PQcmdTuples(r.get())) == "1");
}
} // namespace

TEST_CASE("revalidate_stream: a revoke made behind the token cache is seen by the authoritative "
          "read and not by the cached one",
          "[pg][auth][stream][ch4][authoritative]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + token);
    const auto live = f.api_tokens->validate_token(token); // warms the 60 s cache
    REQUIRE(live.has_value());

    revoke_behind_the_cache(f.api_tokens.dsn(), live->token_id);

    // The cache lies, and that is the baseline this feature exists to step around.
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) ==
          auth::CredentialCheck::kValid);
    // The authoritative read goes to the row.
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kAuthoritative) ==
          auth::CredentialCheck::kRevoked);
    // ...and it touched the cache neither way: the cached read still answers as before.
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) ==
          auth::CredentialCheck::kValid);
}

TEST_CASE("revalidate_stream: the authoritative read answers kValid for a live token and does "
          "not stamp it",
          "[pg][auth][stream][ch4][authoritative]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + token);
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kAuthoritative) ==
          auth::CredentialCheck::kValid);
    CHECK(f.api_tokens->cache_size() == 0); // read through, inserted nothing
    // Another principal's token is not authority, in this mode either.
    CHECK(f.ar->revalidate_stream(req, "someone_else", auth::CredentialReadMode::kAuthoritative) ==
          auth::CredentialCheck::kRevoked);
}

TEST_CASE("revalidate_stream: an unreachable token store is INDETERMINATE for the authoritative "
          "read even when the cache is warm",
          "[pg][auth][stream][ch4][authoritative]") {
    AuthRoutesFixture f;
    const auto token = f.mint_token();
    auto req = request_with_header("Authorization", "Bearer " + token);
    REQUIRE(f.api_tokens->validate_token(token).has_value()); // WARM: the cached read will not ask

    {
        yuzu::server::pg::PgConn saboteur{PQconnectdb(f.api_tokens.dsn().c_str())};
        REQUIRE(PQstatus(saboteur.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{
            PQexec(saboteur.get(), "DROP TABLE api_token_store.api_tokens")};
        REQUIRE(r.ok());
    }

    // The cache still vouches for the token; the authoritative read could not ask, and "could not
    // ask" is neither valid nor revoked.
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kCached) ==
          auth::CredentialCheck::kValid);
    CHECK(f.ar->revalidate_stream(req, "test_user", auth::CredentialReadMode::kAuthoritative) ==
          auth::CredentialCheck::kIndeterminate);
}

// ---------------------------------------------------------------------------
// #5047: AuthRoutes::require_tier_policy — the MCP tier/approval belt
// extracted VERBATIM out of require_permission's mcp_tier branch so a route
// with no RBAC gate at all (the result-set write routes, ownership-only by
// design) can still apply it. Unlike require_permission, this takes an
// already-resolved `auth::Session` directly rather than re-authenticating a
// request — so these tests construct a `Session` by hand (no minted token
// needed) and call it straight, the same shape the result-set REST/fragment
// routes use in production (server.cpp wires this exact method as
// `tier_policy_fn`). The pre-existing require_permission TEST_CASEs above
// this block are the regression net proving the extraction changed no
// observable behaviour of require_permission itself.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_tier_policy — an empty mcp_tier is a no-op "
          "(pass-through, nothing this belt enforces — #4309 is the separate "
          "open question of whether it should)",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
    CHECK(res.status == -1); // httplib::Response's unset default — nothing written
}

TEST_CASE("AuthRoutes::require_tier_policy — readonly tier is denied "
          "Infrastructure:Write",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "readonly";
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
    CHECK(res.status == 403);
}

TEST_CASE("AuthRoutes::require_tier_policy — operator tier is denied "
          "Infrastructure:Write and Infrastructure:Delete (not on "
          "tier_allows' operator allow-list)",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "operator";
    httplib::Request req;
    req.path = "/api/v1/result-sets";

    {
        httplib::Response res;
        CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
        CHECK(res.status == 403);
    }
    {
        httplib::Response res;
        req.path = "/api/v1/result-sets/rs_deadbeef0123";
        CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Delete",
                                            /*actionable_permission=*/true));
        CHECK(res.status == 403);
    }
}

TEST_CASE("AuthRoutes::require_tier_policy — supervised tier's Infrastructure:Write "
          "(create/pin/unpin) is approval-gated on a REST transport like every non-read pair",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "supervised";
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
    CHECK(res.body.find("create_result_set") != std::string::npos); // a tool mapped to the pair
}

TEST_CASE("AuthRoutes::require_tier_policy — supervised tier's "
          "Infrastructure:Delete is approval-gated on a REST transport (403 "
          "with a remediation pointing at the MCP ticket-then-recall flow), "
          "mirroring the existing require_permission ApiToken:Write shape",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "supervised";
    httplib::Request req;
    req.path = "/api/v1/result-sets/rs_deadbeef0123"; // a REST (non-MCP) transport
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Delete",
                                            /*actionable_permission=*/true));
    CHECK(res.status == 403);
    CHECK(res.body.find("approval") != std::string::npos);
    CHECK(res.body.find("ticket-then-recall") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_tier_policy — the supervised-tier "
          "Infrastructure:Delete approval gate is skipped on the MCP "
          "transport itself (mcp_server.cpp's own C8 ticket-then-recall gate "
          "is authoritative there, #289)",
          "[pg][auth_routes][mcp][tier_policy]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "supervised";
    httplib::Request req;
    req.path = "/mcp/v1/";
    httplib::Response res;

    CHECK(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Delete",
                                            /*actionable_permission=*/true));
}

TEST_CASE("AuthRoutes::require_tier_policy — an engine-principal session "
          "(hard-locked to mcp_tier=readonly, #5047 DoD) is denied "
          "Infrastructure:Write — a REAL behavior change on the result-set "
          "REST write routes, which have no perm_fn/engine-branch gate at "
          "all and previously admitted an engine session on ownership alone",
          "[pg][auth_routes][mcp][tier_policy][engine]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "engine:svc-1";
    session.principal_kind = "engine";
    session.mcp_tier = "readonly"; // the ONLY tier api_token_store.cpp's
                                    // validate_engine_mint ever admits (§8)
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
    CHECK(res.status == 403);
}

// ---------------------------------------------------------------------------
// #5047 governance fix round (adversarial review, both Kimi and Codex,
// independently): the two denial arms above unconditionally named
// `Infrastructure:Write`/`:Delete` as the A4 `.permission` field, which
// falsely implies holding that grant would admit the caller — true on
// require_permission's own RBAC-gated context (unchanged: default
// `actionable_permission = true`), but NOT on a gate-less route like the
// result-set write family, which has no RBAC check at all (clause 5,
// docs/auth-architecture.md "Service-scoped token fleet-wide confinement",
// CATASTROPHIC MUST — a denial must not name a `.permission` that would not,
// by itself, admit the caller). These tests pin BOTH the preserved default
// behaviour (true) and the new opt-out (false) on both denial arms.
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::require_tier_policy — actionable_permission=true "
          "matches require_permission's own envelope (the tier_allows "
          "denial names .permission) — actionable_permission has no "
          "default (#5047 fix round); this pins the explicit-true side",
          "[pg][auth_routes][mcp][tier_policy][clause5]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "readonly";
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/true));
    CHECK(res.status == 403);
    CHECK(res.body.find("\"permission\":\"Infrastructure:Write\"") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_tier_policy — actionable_permission=false "
          "omits .permission on a gate-less caller's tier_allows denial "
          "(#5047 fix round)",
          "[pg][auth_routes][mcp][tier_policy][clause5]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "readonly";
    httplib::Request req;
    req.path = "/api/v1/result-sets";
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Write",
                                            /*actionable_permission=*/false));
    CHECK(res.status == 403);
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    // The message still steers correctly — only the structured self-
    // remediation field is withheld.
    CHECK(res.body.find("does not allow") != std::string::npos);
    // A remediation string fills the gap instead (enterprise-readiness Gate
    // 6 finding, #5047 governance fix round) — a caller hitting this cold
    // gets a next step, not just a bare "not X" with an unexplained label.
    CHECK(res.body.find("higher MCP token tier") != std::string::npos);
}

TEST_CASE("AuthRoutes::require_tier_policy — actionable_permission=false "
          "omits .permission on a gate-less caller's requires_approval "
          "denial too, keeping .remediation (#5047 fix round)",
          "[pg][auth_routes][mcp][tier_policy][clause5]") {
    AuthRoutesFixture fix;
    auth::Session session;
    session.username = "test_user";
    session.mcp_tier = "supervised";
    httplib::Request req;
    req.path = "/api/v1/result-sets/rs_deadbeef0123"; // non-MCP transport
    httplib::Response res;

    CHECK_FALSE(fix.ar->require_tier_policy(req, res, session, "Infrastructure", "Delete",
                                            /*actionable_permission=*/false));
    CHECK(res.status == 403);
    CHECK(res.body.find("\"permission\"") == std::string::npos);
    CHECK(res.body.find("ticket-then-recall") != std::string::npos);
}

// ---------------------------------------------------------------------------
// #5047 governance fix round (Gate 3 quality-engineer + Gate 4 unhappy-path,
// converged independently): every test above calls `require_tier_policy`
// directly with an explicit literal `actionable_permission` — none of them
// exercise what `server.cpp` actually WIRES into production. A regression
// reverting either `server.cpp` call site back to naming `.permission` would
// have passed every test above. `AuthRoutes::gateless_tier_policy_fn()` is
// the SOLE production factory both `server.cpp` sites call TODAY (no more
// locally-duplicated lambdas) — this test obtains the REAL callable via that
// factory, the exact same object `server.cpp` wires into `RestApiV1`/
// `result_set::Deps`, and drives it directly. This proves the factory itself
// is correct and gives both current call sites one shared, single-source
// implementation to inherit from (a regression IN the factory, e.g. someone
// changes its `false` to `true`, fails this test at both call sites at
// once). It does NOT prove `server.cpp` keeps calling this factory — this
// test only drives the factory's output and cannot observe whether a call
// site actually invokes it; a future reversion of a `server.cpp` site to its
// own hand-rolled lambda, or a new third gate-less call site written
// in-line, would not be caught here (Gate 8 architect/quality-engineer
// finding, independently converged).
// ---------------------------------------------------------------------------

TEST_CASE("AuthRoutes::gateless_tier_policy_fn — the REAL production "
          "TierPolicyFn both server.cpp sites wire omits .permission on "
          "both denial arms (#5047 fix round, closes the wiring-coverage "
          "gap Gate 3/4 found)",
          "[pg][auth_routes][mcp][tier_policy][clause5]") {
    AuthRoutesFixture fix;
    yuzu::server::TierPolicyFn real_production_fn = fix.ar->gateless_tier_policy_fn();
    REQUIRE(real_production_fn);

    SECTION("tier_allows denial") {
        auth::Session session;
        session.username = "test_user";
        session.mcp_tier = "readonly";
        httplib::Request req;
        req.path = "/api/v1/result-sets";
        httplib::Response res;

        CHECK_FALSE(real_production_fn(req, res, session, "Infrastructure", "Write"));
        CHECK(res.status == 403);
        CHECK(res.body.find("\"permission\"") == std::string::npos);
        CHECK(res.body.find("higher MCP token tier") != std::string::npos);
    }

    SECTION("requires_approval denial") {
        auth::Session session;
        session.username = "test_user";
        session.mcp_tier = "supervised";
        httplib::Request req;
        req.path = "/api/v1/result-sets/rs_deadbeef0123";
        httplib::Response res;

        CHECK_FALSE(real_production_fn(req, res, session, "Infrastructure", "Delete"));
        CHECK(res.status == 403);
        CHECK(res.body.find("\"permission\"") == std::string::npos);
        CHECK(res.body.find("ticket-then-recall") != std::string::npos);
    }

    SECTION("untiered pass-through, still the real fn") {
        auth::Session session;
        session.username = "test_user";
        httplib::Request req;
        req.path = "/api/v1/result-sets";
        httplib::Response res;

        CHECK(real_production_fn(req, res, session, "Infrastructure", "Write"));
        CHECK(res.status == -1); // nothing written — a genuine pass-through
    }
}

// ---------------------------------------------------------------------------
// #6065 PR-Q (rest-audit-principal-reresolution): AuthRoutes::audit_log_for_session is the ONE
// writer POST and DELETE /api/v1/quarantine stamp their rows through (server.cpp binds it as
// RestApiV1::AuditAsSessionFn). Every route test substitutes its own writer, so this is the
// only place the real fields are pinned: the principal, the role the caller captured, the
// engine class, and the neutralised failure log (CWE-117).
// ---------------------------------------------------------------------------
TEST_CASE("AuthRoutes::audit_as_session_fn stamps the session it is handed, the captured role "
          "and the engine class; a failed write logs neutralised fields",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    yuzu::test::PostgresTestDb audit_db{admin_gate_table_audit_tpl};
    REQUIRE(audit_db.available());
    pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit_store{audit_pool};
    REQUIRE(audit_store.is_open());
    AuthRoutes ar{fix.cfg, fix.auth_mgr, /*rbac_store=*/nullptr, fix.api_tokens.get(),
                  &audit_store, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  fix.analytics.get(), fix.oidc_mu, fix.oidc_provider};
    wire_approval_tools(ar);
    // THE production writer: server.cpp hands exactly this closure to RestApiV1, so a
    // transposed argument anywhere on the path shows up in the row asserted below.
    const auto write = ar.audit_as_session_fn();
    httplib::Request req;
    req.remote_addr = "10.1.2.3";
    req.set_header("User-Agent", "audit-session-test/1");

    auto one_row = [&](const std::string& action) {
        AuditQuery q;
        q.action = action;
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        return rows->front();
    };

    SECTION("a human session: the principal, the role passed in rather than the base role, and "
            "each target field in its own column") {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::user; // the base role; the caller passes the effective one
        REQUIRE(write(req, s, "admin", "quarantine.enable", "attempt", "Security", "agent-1",
                      "why"));
        const auto e = one_row("quarantine.enable");
        CHECK(e.principal == "alice");
        CHECK(e.principal_role == "admin");
        CHECK(e.result == "attempt");
        CHECK(e.target_type == "Security");
        CHECK(e.target_id == "agent-1");
        CHECK(e.detail == "why");
        CHECK(e.source_ip == "10.1.2.3");
        CHECK(e.user_agent == "audit-session-test/1");
        CHECK(e.principal_class != "engine");
    }

    SECTION("an engine session audits as the engine class, not the class its bearer implies") {
        auth::Session s;
        s.username = "engine:ci";
        s.role = auth::Role::user;
        s.principal_kind = "engine";
        REQUIRE(write(req, s, "user", "quarantine.disable", "success", "Security", "agent-1", ""));
        const auto e = one_row("quarantine.disable");
        CHECK(e.principal == "engine:ci");
        CHECK(e.principal_class == "engine");
    }

    SECTION("a session the engine token authenticated audits as the engine class even when its "
            "stored kind says human (#2343: the classification the server applies, not the field)") {
        auth::Session s;
        s.username = "engine:ci";
        s.role = auth::Role::user;
        s.auth_source = "engine_token";
        s.principal_kind = "human";
        REQUIRE(write(req, s, "user", "quarantine.disable", "success", "Security", "agent-1", ""));
        const auto e = one_row("quarantine.disable");
        CHECK(e.principal_class == "engine");
    }

    SECTION("a failed write logs the principal and target id neutralised, one record, no "
            "forged line (the persisted row keeps the raw value; here the store is broken)") {
        {
            pg::PgConn conn{PQconnectdb(audit_db.dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            pg::PgResult r{PQexec(conn.get(),
                                  "ALTER TABLE audit_store.audit_events RENAME TO audit_events_gone")};
            REQUIRE(r.ok());
        }
        yuzu::test::LogCapture capture{spdlog::level::warn};

        auth::Session s;
        s.username = "ali\nFORGED-PRINCIPAL";
        const bool ok = write(req, s, "user", "quarantine.enable", "failure", "Security",
                              "agent\nFORGED-TARGET", "");
        capture.stop(); // restore and quiesce before reading the text

        CHECK_FALSE(ok);
        const std::string text = capture.text();
        REQUIRE(text.find("AuditStore::log failed") != std::string::npos);
        // The record for this write stays ONE line: both hostile fields appear on it
        // (neutralised in place), and no line of the captured output starts with a hostile
        // marker, which a raw newline in either field would have produced. (The store logs
        // its own multi-line error text first, so the whole output is not one line.)
        std::istringstream lines(text);
        std::string line;
        std::string record;
        while (std::getline(lines, line)) {
            CHECK(line.rfind("FORGED", 0) == std::string::npos);
            if (line.find("audit_log_for_principal: AuditStore::log failed") != std::string::npos)
                record = line;
        }
        REQUIRE_FALSE(record.empty());
        CHECK(record.find("FORGED-PRINCIPAL") != std::string::npos);
        CHECK(record.find("FORGED-TARGET") != std::string::npos);
        CHECK(yuzu::test::stray_control_bytes(text) == 0);
    }
}

// #6079 PR 2c: AuthRoutes::audit_event_for_session_fn builds the identity half of a session-bound
// audit row WITHOUT writing it, for the owner that persists the row inside its own transaction.
// The same fields audit_as_session_fn stamps: pinned here, since every route test substitutes its own.
TEST_CASE("AuthRoutes::audit_event_for_session_fn builds the session-bound row without writing it",
          "[pg][auth_routes][audit]") {
    AuthRoutesFixture fix;
    yuzu::test::PostgresTestDb audit_db{admin_gate_table_audit_tpl};
    REQUIRE(audit_db.available());
    pg::PgPool audit_pool{{.conninfo = audit_db.dsn(), .size = 2}};
    AuditStore audit_store{audit_pool};
    REQUIRE(audit_store.is_open());
    AuthRoutes ar{fix.cfg, fix.auth_mgr, /*rbac_store=*/nullptr, fix.api_tokens.get(),
                  &audit_store, /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                  fix.analytics.get(), fix.oidc_mu, fix.oidc_provider};
    wire_approval_tools(ar);
    const auto build = ar.audit_event_for_session_fn();
    httplib::Request req;
    req.remote_addr = "10.1.2.3";
    req.set_header("User-Agent", "audit-template-test/1");

    SECTION("a human session: principal, the role passed in, target fields, request fields; the "
            "detail is left for the caller") {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::user;
        const auto e = build(req, s, "admin", "mfa.disabled", "ok", "User", "alice");
        CHECK(e.principal == "alice");
        CHECK(e.principal_role == "admin");
        CHECK(e.action == "mfa.disabled");
        CHECK(e.result == "ok");
        CHECK(e.target_type == "User");
        CHECK(e.target_id == "alice");
        CHECK(e.detail.empty());
        CHECK(e.source_ip == "10.1.2.3");
        CHECK(e.user_agent == "audit-template-test/1");
        CHECK(e.principal_class != "engine");
    }
    SECTION("an engine session carries the engine class") {
        auth::Session s;
        s.username = "engine:ci";
        s.role = auth::Role::user;
        s.principal_kind = "engine";
        CHECK(build(req, s, "user", "x.y", "ok", "User", "u").principal_class == "engine");
    }
    SECTION("a session the engine token authenticated carries the engine class even when its "
            "stored kind says human (the classification the server applies, not the field)") {
        auth::Session s;
        s.username = "engine:ci";
        s.role = auth::Role::user;
        s.auth_source = "engine_token";
        s.principal_kind = "human";
        CHECK(build(req, s, "user", "x.y", "ok", "User", "u").principal_class == "engine");
    }
    SECTION("a request carrying a session cookie records the digest of that cookie, not the "
            "cookie, as the session id") {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::user;
        const auto with_cookie = request_with_header("Cookie", "yuzu_session=audit-template-cookie");
        const auto e = build(with_cookie, s, "admin", "mfa.disabled", "ok", "User", "alice");
        // The same correlator `make_audit_event` stamps (the value the session store keys on).
        CHECK_FALSE(e.session_id.empty());
        CHECK(e.session_id == auth::AuthManager::sha256_hex("audit-template-cookie"));
        CHECK(e.session_id != "audit-template-cookie");
    }
    SECTION("a request with no session cookie records no session id (never the digest of \"\")") {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::user;
        CHECK(build(req, s, "admin", "mfa.disabled", "ok", "User", "alice").session_id.empty());
    }
    SECTION("nothing is written: building a template does not touch the store") {
        auth::Session s;
        s.username = "alice";
        (void)build(req, s, "admin", "mfa.disabled", "ok", "User", "alice");
        AuditQuery q;
        q.action = "mfa.disabled";
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
    }
}

// The shared capture helper nests: stopping an inner capture restores the OUTER one as the default
// logger (not null), and neither leaves its registry entry behind (a registered capture logger's
// sink references a stream that dies with the capture).
TEST_CASE("LogCapture nested captures restore the outer logger and leave no registry entry",
          "[log_capture]") {
    auto before = spdlog::default_logger();
    {
        yuzu::test::LogCapture outer{spdlog::level::warn};
        spdlog::warn("outer-before");
        {
            yuzu::test::LogCapture inner{spdlog::level::warn};
            spdlog::warn("inner-line");
            inner.stop();
            REQUIRE(spdlog::default_logger() != nullptr);
            CHECK(inner.text().find("inner-line") != std::string::npos);
            CHECK(inner.text().find("outer-before") == std::string::npos);
        }
        REQUIRE(spdlog::default_logger() != nullptr);
        spdlog::warn("outer-after");
        outer.stop();
        CHECK(outer.text().find("outer-before") != std::string::npos);
        CHECK(outer.text().find("outer-after") != std::string::npos);
        CHECK(outer.text().find("inner-line") == std::string::npos);
    }
    CHECK(spdlog::default_logger() == before);
    CHECK(spdlog::get("test_log_capture") == nullptr);
}

// ---------------------------------------------------------------------------
// A service-scoped token is bound by what its minting account can do NOW: on the
// per-device gate (and the allow-list branch of require_permission) the account
// must be active AND hold the pair for the device, after the ITServiceOwner
// ceiling and the service tag. A failed read is a retryable 503, never an admit.
// ---------------------------------------------------------------------------

namespace {

constexpr const char* kMinterPassword = "correct-horse-battery-staple";
constexpr const char* kMinterIss = "https://idp.example.com/";
constexpr const char* kGrantMessage =
    "service-scoped token does not grant GuaranteedState:Read on this device: the account that "
    "created the token does not hold it for this device";
constexpr const char* kInactiveMessage =
    "service-scoped token refused: the account that created it is deactivated, "
    "no longer exists, or is a single-sign-on account with no account row yet "
    "(its row is written when the person signs in). Revoke this token and create "
    "a new one from an active account";
constexpr const char* kDegradedMessage =
    "authorization store degraded, cannot verify the token minter's authority";

yuzu::test::PgTestTemplate minter_gate_tpl{
    "authroutesmintergate", [](const std::string& dsn) {
        yuzu::test::detail::setup_auth_db_rbac_pg_template(dsn);
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        ManagementGroupStore mgmt{pool};
        TagStore tags{pool};
        AuditStore audit{pool};
        ScimStore scim{pool};
        if (!mgmt.is_open() || !tags.is_open() || !audit.is_open() || !scim.is_open())
            throw std::runtime_error("minter gate template: a store failed to migrate");
    }};

/// Real AuthDB, RbacStore, ManagementGroupStore, TagStore, AuditStore and ScimStore behind a
/// real AuthRoutes. Devices agent-a (group A) and agent-b (group B) both carry service=printers.
/// "minter" is an active local account that holds NOTHING until a test grants it.
struct MinterGateRig {
    Config cfg{};
    yuzu::MetricsRegistry metrics; // declared before the stores that keep a pointer to it
    yuzu::test::AuthDbPg db{0, false, &minter_gate_tpl};
    RbacStore rbac{db.pool()};
    ManagementGroupStore mgmt{db.pool()};
    TagStore tags{db.pool()};
    AuditStore audit{db.pool()};
    ScimStore scim{db.pool()};
    yuzu::test::ApiTokenStorePg api_tokens;
    auth::AuthManager auth_mgr{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;
    std::string gA, gB;

    MinterGateRig() {
        REQUIRE(rbac.is_open());
        REQUIRE(mgmt.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(audit.is_open());
        REQUIRE(scim.is_open());
        rbac.set_metrics(&metrics);
        auth_mgr.set_metrics_registry(&metrics);
        auth_mgr.set_auth_db(db.get());
        auth_mgr.set_rbac_store(&rbac); // the production deactivation path needs the guard
        rbac.set_rbac_enabled(true);
        REQUIRE(auth_mgr.upsert_user("minter", kMinterPassword, auth::Role::user));

        REQUIRE(rbac.set_permission({"ITServiceOwner", "GuaranteedState", "Read", "allow"})
                    .has_value());
        REQUIRE(rbac.create_role({"SmReader", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"SmReader", "GuaranteedState", "Read", "allow"}).has_value());
        REQUIRE(rbac.create_role({"SmDenier", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"SmDenier", "GuaranteedState", "Read", "deny"}).has_value());

        gA = make_group("A");
        gB = make_group("B");
        REQUIRE(mgmt.add_member(gA, "agent-a").has_value());
        REQUIRE(mgmt.add_member(gB, "agent-b").has_value());
        REQUIRE(tags.set_tag("agent-a", "service", "printers").has_value());
        REQUIRE(tags.set_tag("agent-b", "service", "printers").has_value());
        use_mgmt(&mgmt);
    }

    void use_mgmt(ManagementGroupStore* store) {
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(), &audit, store,
                                          &tags, /*analytics_store=*/nullptr, oidc_mu,
                                          oidc_provider);
    }

    std::string make_group(const std::string& name) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        auto id = mgmt.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    }

    std::string mint(const std::string& principal = "minter") {
        auto raw = api_tokens->create_token("minter-gate", principal,
                                            service_scope_flip_now_epoch() + 3600, "printers");
        REQUIRE(raw.has_value());
        return *raw;
    }

    void grant(const std::string& user = "minter") {
        REQUIRE(rbac.assign_role({"user", user, "SmReader"}).has_value());
    }

    void sql(const std::string& statement) {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), statement.c_str())};
        REQUIRE(r.ok());
    }

    /// The per-device gate on GuaranteedState:Read.
    ScopedGateOutcome scoped(const std::string& token, const std::string& agent_id,
                             httplib::Response& res) {
        auto req = request_with_header("Authorization", "Bearer " + token);
        return ar->require_scoped_permission_outcome(req, res, "GuaranteedState", "Read", agent_id);
    }
    ScopedGateOutcome scoped(const std::string& token, const std::string& agent_id) {
        httplib::Response res;
        return scoped(token, agent_id, res);
    }

    /// Audit rows with this action, result, target and detail. A minter refusal's detail ends
    /// with "; token=<id>; permission=<pair>" (see `subject_of`), so that tail is allowed.
    int rows(const std::string& action, const std::string& result, const std::string& target_type,
             const std::string& target_id, const std::string& detail) {
        auto all = audit.query({});
        REQUIRE(all.has_value());
        int n = 0;
        for (const auto& row : *all) {
            if (row.action == action && row.result == result && row.target_type == target_type &&
                row.target_id == target_id &&
                (row.detail == detail || row.detail.starts_with(detail + "; token=")))
                ++n;
        }
        return n;
    }

    /// The audit detail of the one row with this action and result.
    std::string detail_of(const std::string& action, const std::string& result) {
        auto all = audit.query({});
        REQUIRE(all.has_value());
        std::string found;
        int n = 0;
        for (const auto& row : *all)
            if (row.action == action && row.result == result) {
                found = row.detail;
                ++n;
            }
        REQUIRE(n == 1);
        return found;
    }

    double refused(const std::string& reason) {
        return metrics.counter("yuzu_auth_service_token_minter_refused_total", {{"reason", reason}})
            .value();
    }
    double rbac_degrade(const std::string& reason) {
        return metrics.counter("yuzu_server_rbac_read_degrade_total", {{"reason", reason}}).value();
    }
};

nlohmann::json error_of(const httplib::Response& res) {
    const auto j = nlohmann::json::parse(res.body, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.contains("error"));
    return j.at("error");
}

/// 403 naming the cause, with no `.permission` (no grant cures it) and no retry hint.
void check_minter_inactive_403(const httplib::Response& res) {
    CHECK(res.status == 403);
    const auto e = error_of(res);
    CHECK(e.value("message", "") == kInactiveMessage);
    CHECK(e.value("reason", "") == "minter_account_inactive");
    CHECK_FALSE(e.contains("permission"));
    CHECK(e.value("retry_after_ms", nlohmann::json{}).is_null());
}

/// Retryable 503 with no `.permission` (an outage is not cured by a grant).
void check_minter_degraded_503(const httplib::Response& res) {
    CHECK(res.status == 503);
    const auto e = error_of(res);
    CHECK(e.value("message", "") == kDegradedMessage);
    CHECK(e.value("retry_after_ms", nlohmann::json{}) == 5000);
    CHECK_FALSE(e.contains("permission"));
    CHECK_FALSE(e.contains("reason"));
}

std::string degraded_detail(const std::string& source) {
    return "service-scoped token blocked: read degraded resolving the minting account's "
           "authority (source=" +
           source + ")";
}

} // namespace

TEST_CASE("per-device gate: a minter holding nothing is refused and told which permission",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();

    httplib::Response res;
    CHECK(r.scoped(token, "agent-a", res) == ScopedGateOutcome::Denied);
    CHECK(res.status == 403);
    const auto e = error_of(res);
    CHECK(e.value("message", "") == kGrantMessage);
    CHECK(e.value("reason", "") == "minter_grant_missing");
    CHECK(e.value("permission", "") == "GuaranteedState:Read");
    CHECK(r.rows("auth.scoped_permission_required", "denied", "Agent", "agent-a",
                 "service-scoped token blocked: minting account lacks GuaranteedState:Read for "
                 "this agent") == 1);
    CHECK(r.refused("grant_missing") == 1.0);
    // The row names the refused token and the pair.
    CHECK(r.detail_of("auth.scoped_permission_required", "denied") ==
          "service-scoped token blocked: minting account lacks GuaranteedState:Read for this "
          "agent; token=" +
              r.api_tokens->token_id_of(token) + "; permission=GuaranteedState:Read");

    // The same request is admitted once the minter holds the pair, and refused again as soon
    // as the grant is removed.
    r.grant();
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
    REQUIRE(r.rbac.unassign_role("user", "minter", "SmReader").has_value());
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Denied);
    CHECK(r.refused("grant_missing") == 2.0);
}

TEST_CASE("per-device gate: the minter's management-group reach bounds the token",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();
    REQUIRE(r.mgmt.assign_role({r.gA, "user", "minter", "SmReader"}).has_value());

    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
    // In the token's service, outside the minter's groups.
    CHECK(r.scoped(token, "agent-b") == ScopedGateOutcome::Denied);

    // A deny group reachable from the device wins over the allow group.
    REQUIRE(r.mgmt.add_member(r.gB, "agent-a").has_value());
    REQUIRE(r.mgmt.assign_role({r.gB, "user", "minter", "SmDenier"}).has_value());
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Denied);
}

TEST_CASE("per-device gate: a role the minter holds through an RBAC group counts until the "
          "membership is removed",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();
    REQUIRE(r.rbac.create_group({"sm-team", "", "local", "", 0}).has_value());
    REQUIRE(r.rbac.assign_role({"group", "sm-team", "SmReader"}).has_value());
    REQUIRE(r.rbac.add_group_member("sm-team", "minter").has_value());

    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
    REQUIRE(r.rbac.remove_group_member("sm-team", "minter").has_value());
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Denied);
}

TEST_CASE("per-device gate: a deactivated minting account is refused whatever grants survive",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    r.grant();
    const auto token = r.mint();
    REQUIRE(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);

    REQUIRE(r.auth_mgr.remove_user_checked("minter") == auth::RemoveUserOutcome::Removed);
    httplib::Response res;
    CHECK(r.scoped(token, "agent-a", res) == ScopedGateOutcome::Denied);
    check_minter_inactive_403(res);
    CHECK(r.rows("auth.scoped_permission_required", "denied", "Agent", "agent-a",
                 "service-scoped token blocked: minting account is not active") == 1);
    // An inactive-account row still says which pair was refused.
    CHECK(r.rows("auth.scoped_permission_required", "denied", "Agent", "agent-a",
                 "service-scoped token blocked: minting account is not active; token=" +
                     r.api_tokens->token_id_of(token) +
                     "; permission=GuaranteedState:Read") == 1);
    CHECK(r.refused("account_inactive") == 1.0);
    CHECK(r.refused("grant_missing") == 0.0);

    REQUIRE(r.auth_mgr.reactivate_user("minter"));
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
}

TEST_CASE("per-device gate: an SSO minter whose SCIM record is deactivated is refused",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    r.ar->set_scim_store(&r.scim);
    const std::string sso = oidc::oidc_principal_id(kMinterIss, "sub-1");
    // The row a real SSO sign-in writes: an SSO minter needs an active account row as well.
    REQUIRE(r.db.get()->upsert_sso_identity(sso, kMinterIss, "sub-1", "Display", "oidc")
                .has_value());
    r.grant(sso);
    const auto token = r.mint(sso);
    REQUIRE(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted); // no SCIM record

    auto resource = r.scim.create_resource("sso-user", "ext-1");
    REQUIRE(resource);
    REQUIRE(r.scim.upsert_link(kMinterIss, "sub-1", resource->scim_id));
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
    REQUIRE(r.scim.set_active(resource->scim_id, false));
    httplib::Response res;
    CHECK(r.scoped(token, "agent-a", res) == ScopedGateOutcome::Denied);
    check_minter_inactive_403(res);
}

TEST_CASE("per-device gate: a SAML minter whose SCIM record is deactivated is refused",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    r.ar->set_scim_store(&r.scim);
    constexpr const char* kEntity = "https://saml.example.com/idp";
    const std::string sso = saml::saml_principal_id(kEntity, "name-1");
    REQUIRE(r.db.get()->upsert_sso_identity(sso, kEntity, "name-1", "Display", "saml")
                .has_value());
    r.grant(sso);
    const auto token = r.mint(sso);
    REQUIRE(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted); // no SCIM record

    auto resource = r.scim.create_resource("saml-user", "ext-1");
    REQUIRE(resource);
    REQUIRE(r.scim.upsert_saml_link(kEntity, "name-1", resource->scim_id));
    CHECK(r.scoped(token, "agent-a") == ScopedGateOutcome::Admitted);
    REQUIRE(r.scim.set_active(resource->scim_id, false));
    httplib::Response res;
    CHECK(r.scoped(token, "agent-a", res) == ScopedGateOutcome::Denied);
    check_minter_inactive_403(res);
}

TEST_CASE("per-device gate: the service ceiling's refusal keeps its answer for a removed minter",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();
    REQUIRE(r.auth_mgr.remove_user_checked("minter") == auth::RemoveUserOutcome::Removed);

    // The seeded ITServiceOwner role holds no Security pair, so the ceiling refuses first.
    auto req = request_with_header("Authorization", "Bearer " + token);
    httplib::Response res;
    CHECK(r.ar->require_scoped_permission_outcome(req, res, "Security", "Execute", "agent-a") ==
          ScopedGateOutcome::Denied);
    CHECK(res.status == 403);
    CHECK(res.body.find("ITServiceOwner") != std::string::npos);
    CHECK_FALSE(error_of(res).contains("reason"));
    CHECK(r.refused("account_inactive") == 0.0);
}

TEST_CASE("per-device gate: a request refused before the minter check keeps its answer",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint(); // the minter holds nothing
    REQUIRE(r.tags.set_tag("agent-c", "service", "other-service").has_value());

    httplib::Response res;
    CHECK(r.scoped(token, "agent-c", res) == ScopedGateOutcome::Denied);
    CHECK(res.body.find("not in service") != std::string::npos);
    CHECK(r.refused("grant_missing") == 0.0);
    CHECK(r.refused("account_inactive") == 0.0);
    CHECK(r.refused("read_degraded") == 0.0);
}

TEST_CASE("per-device gate: a failed read of the minter's authority is a retryable 503 naming "
          "its source",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();
    const auto check_503 = [&](const std::string& source) {
        httplib::Response res;
        CHECK(r.scoped(token, "agent-a", res) == ScopedGateOutcome::Unavailable);
        check_minter_degraded_503(res);
        CHECK(r.rows("auth.scoped_permission_required", "denied", "Agent", "agent-a",
                     degraded_detail(source) + "; token=" + r.api_tokens->token_id_of(token) +
                         "; permission=GuaranteedState:Read") == 1);
        CHECK(r.refused("read_degraded") == 1.0);
    };

    SECTION("account store") {
        r.grant();
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        check_503("account");
        CHECK(r.rbac_degrade("query_error") == 0.0);
    }
    SECTION("RBAC query: counted once, by the store") {
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        check_503("rbac_store");
        CHECK(r.rbac_degrade("query_error") == 1.0);
    }
    SECTION("management-group read") {
        r.sql("ALTER TABLE management_group_store.management_group_roles "
              "RENAME TO management_group_roles_gone");
        check_503("mgmt_group_store");
        CHECK(r.rbac_degrade("query_error") == 0.0);
    }
    SECTION("no management-group store and no fleet-wide grant") {
        r.use_mgmt(nullptr);
        check_503("mgmt_group_store");
    }
}

TEST_CASE("require_permission allow-list branch: the minting account bounds it too",
          "[pg][auth_routes][service_scope][minter]") {
    MinterGateRig r;
    const auto token = r.mint();
    // The allow-list is empty in production; the test override is the only way past it.
    r.ar->set_service_scope_global_safe_override_for_test(
        std::vector<authz::PermPair>{{"GuaranteedState", "Read"}});
    const auto call = [&](httplib::Response& res) {
        auto req = request_with_header("Authorization", "Bearer " + token);
        return r.ar->require_permission(req, res, "GuaranteedState", "Read");
    };
    const auto check_403 = [&](const std::string& detail) {
        httplib::Response res;
        CHECK_FALSE(call(res));
        CHECK(res.status == 403);
        const auto e = error_of(res);
        CHECK(e.value("message", "") ==
              "service-scoped token does not grant GuaranteedState:Read (requires ITServiceOwner "
              "AND an explicit service-scope allow-list entry, and an active minting account "
              "must hold it)");
        CHECK_FALSE(e.contains("permission"));
        CHECK(r.rows("auth.permission_required", "denied", "", "", detail) == 1);
    };

    // No grant, then a management-group grant only: this form is fleet-wide.
    check_403("service-scoped token blocked: minting account lacks GuaranteedState:Read");
    CHECK(r.refused("grant_missing") == 1.0);
    REQUIRE(r.mgmt.assign_role({r.gA, "user", "minter", "SmReader"}).has_value());
    {
        httplib::Response res;
        CHECK_FALSE(call(res));
        CHECK(r.refused("grant_missing") == 2.0);
    }

    r.grant();
    {
        httplib::Response res;
        CHECK(call(res));
    }

    REQUIRE(r.auth_mgr.remove_user_checked("minter") == auth::RemoveUserOutcome::Removed);
    check_403("service-scoped token blocked: minting account is not active");
    CHECK(r.refused("account_inactive") == 1.0);

    r.sql("ALTER TABLE auth.users RENAME TO users_gone");
    httplib::Response res;
    CHECK_FALSE(call(res));
    check_minter_degraded_503(res);
    CHECK(r.rows("auth.permission_required", "denied", "", "", degraded_detail("account")) == 1);
    CHECK(r.refused("read_degraded") == 1.0);
}
