/**
 * test_outbound_request_visibility.cpp -- which outbound requests a caller reads
 * (outbound_request_visibility.hpp). `resolve_request_read_scope` is run over a real AuthRoutes,
 * a real Postgres RbacStore and real API-token and engine-principal sessions: a caller holding
 * `OutboundRequestAll:Read` reads every submitter's requests, any other caller reads the requests
 * they submitted, and an authorization read that cannot be completed is `Unavailable`, never a
 * scope. A function that records its calls would prove nothing about which gate decides.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset and fail when it is set but broken. The
 * case without that tag needs no database.
 */
#include "outbound_request_visibility.hpp"

#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "engine_principal_store.hpp"
#include "forensics_visibility.hpp"
#include "management_group_store.hpp"
#include "oidc_provider.hpp"
#include "outbound_request_read_scope.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_store.hpp"
#include "test_api_token_pg_helper.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_principal_lock_gate.hpp" // SqlFault: a REAL table moved aside in the database
#include "test_rbac_store_pg_helper.hpp"

#include "../test_helpers.hpp"

#include "pg/pg_pool.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <httplib.h>
#include <libpq-fe.h>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp>

#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server;
using yuzu::server::outbound::RequestError;
using yuzu::server::outbound::RequestReadScope;
using yuzu::server::outbound::resolve_request_read_scope;

namespace {

using Scope = std::expected<RequestReadScope, RequestError>;

// The conninfo of a store that is not open: its connect fails at once (a Unix-domain socket in a
// directory that does not exist), so its first lease is empty.
constexpr const char* kUnopenableConninfo =
    "host=/nonexistent/yuzu_test_no_such_dir port=1 connect_timeout=1";

yuzu::test::PgTestTemplate outbound_vis_engine_tpl{
    "epoutboundvis", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        EnginePrincipalStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("outboundvis template: engine principal store failed to open");
        AuditStore audit{pool};
        if (!audit.is_open())
            throw std::runtime_error("outboundvis template: audit store failed to open");
    }};

std::int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

bool is_all(const Scope& s) {
    return s.has_value() && !s->submitter().has_value();
}
bool is_own(const Scope& s, const std::string& name) {
    return s.has_value() && s->submitter().has_value() && *s->submitter() == name;
}
bool is_unavailable(const Scope& s) {
    return !s.has_value() && s.error() == RequestError::Unavailable;
}

struct VisibilityRig {
    yuzu::test::RbacStorePg rbac_bundle;
    RbacStore& rbac = *rbac_bundle;
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    yuzu::test::PostgresTestDb engine_db{outbound_vis_engine_tpl};
    std::optional<yuzu::server::pg::PgPool> engine_pool;
    std::unique_ptr<EnginePrincipalStore> engines;
    std::unique_ptr<AuditStore> audit; // the real audit log behind the AuthRoutes under test
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;

    VisibilityRig() {
        REQUIRE(rbac.is_open());
        INFO("[VisibilityRig] engine db status (blank == ok): " << engine_db.error());
        REQUIRE(engine_db.available());
        engine_pool.emplace(
            yuzu::server::pg::PgPool::Options{.conninfo = engine_db.dsn(), .size = 2});
        engines = std::make_unique<EnginePrincipalStore>(*engine_pool);
        REQUIRE(engines->is_open());
        audit = std::make_unique<AuditStore>(*engine_pool);
        REQUIRE(audit->is_open());
        auth_mgr.set_metrics_registry(&metrics);
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(), audit.get(),
                                          &mgmt, /*tag_store=*/nullptr,
                                          /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
        ar->set_engine_principal_store(engines.get());
        api_tokens->set_engine_referent_check(
            [this](const std::string& id) { return engines->get_for_auth(id).status; });

        // A role that may read outbound requests and nothing wider, and one that may read every
        // submitter's.
        REQUIRE(rbac.create_role({"OutboundOwnReader", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"OutboundOwnReader", "OutboundRequest", "Read", "allow"})
                    .has_value());
        REQUIRE(rbac.create_role({"OutboundAllReader", "", false, 0}).has_value());
        REQUIRE(rbac.set_permission({"OutboundAllReader", "OutboundRequest", "Read", "allow"})
                    .has_value());
        REQUIRE(rbac.set_permission({"OutboundAllReader", "OutboundRequestAll", "Read", "allow"})
                    .has_value());
    }

    Scope resolve(const httplib::Request& req, const std::string& username) {
        return resolve_request_read_scope(ar.get(), req, username);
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

    // The cookie value of a request made by `cookie_request`.
    static std::string session_token(const httplib::Request& req) {
        constexpr std::string_view prefix = "yuzu_session=";
        const std::string cookie = req.get_header_value("Cookie");
        REQUIRE(cookie.starts_with(prefix));
        return cookie.substr(prefix.size());
    }

    // How many `auth.permission_required` rows record a refusal of OutboundRequestAll:Read. Each
    // must read "`who` denied OutboundRequestAll:Read".
    std::size_t scope_denial_rows(const std::string& who = "RBAC") {
        AuditQuery q;
        q.action = "auth.permission_required";
        q.limit = 1000;
        const auto rows = audit->query(q);
        REQUIRE(rows.has_value());
        std::size_t n = 0;
        for (const auto& row : *rows) {
            if (row.detail.find("OutboundRequestAll:Read") != std::string::npos) {
                CHECK(row.result == "denied");
                CHECK(row.detail == who + " denied OutboundRequestAll:Read");
                ++n;
            }
        }
        return n;
    }

    // The username of the session a request resolves to, as the route's auth_fn gives it.
    std::string session_user(const httplib::Request& req) {
        const auto session = ar->resolve_session(req);
        REQUIRE(session.has_value());
        return session->username;
    }
};

} // namespace

TEST_CASE("request read scope: an unwired resolver is Unavailable, never a scope",
          "[outbound_request_visibility]") {
    httplib::Request anonymous;
    CHECK(is_unavailable(resolve_request_read_scope(nullptr, anonymous, "alice")));
    CHECK(is_unavailable(resolve_request_read_scope(nullptr, anonymous, "")));
}

TEST_CASE(
    "request read scope: RBAC on - Administrator reads all, a reader of OutboundRequest reads "
    "own",
    "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);

    auto admin = rig.cookie_request("admin1", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "admin1", "Administrator"}).has_value());
    CHECK(is_all(rig.resolve(admin, "admin1")));

    // The default seed holds OutboundRequestAll for Administrator only.
    CHECK(rig.rbac.check_permission("admin1", "OutboundRequestAll", "Read"));
    auto viewer = rig.cookie_request("viewer1", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "viewer1", "Viewer"}).has_value());
    CHECK_FALSE(rig.rbac.check_permission("viewer1", "OutboundRequestAll", "Read"));
    CHECK(is_own(rig.resolve(viewer, "viewer1"), "viewer1"));

    auto reader = rig.cookie_request("reader1", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "reader1", "OutboundOwnReader"}).has_value());
    CHECK(rig.rbac.check_permission("reader1", "OutboundRequest", "Read"));
    CHECK_FALSE(rig.rbac.check_permission("reader1", "OutboundRequestAll", "Read"));
    CHECK(is_own(rig.resolve(reader, "reader1"), "reader1"));

    auto wide = rig.cookie_request("wide1", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "wide1", "OutboundAllReader"}).has_value());
    CHECK(is_all(rig.resolve(wide, "wide1")));

    // The grant is revocable: the next read is own again.
    REQUIRE(rig.rbac.unassign_role("user", "wide1", "OutboundAllReader").has_value());
    CHECK(is_own(rig.resolve(wide, "wide1"), "wide1"));
}

TEST_CASE("request read scope: the own scope carries the username it was given, exactly",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto viewer = rig.cookie_request("Mixed.Case", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "Mixed.Case", "Viewer"}).has_value());
    CHECK(is_own(rig.resolve(viewer, "Mixed.Case"), "Mixed.Case"));
    CHECK_FALSE(is_own(rig.resolve(viewer, "Mixed.Case"), "mixed.case"));
    // An empty name stays empty: it is not widened to all.
    const auto empty = rig.resolve(viewer, "");
    REQUIRE(empty.has_value());
    REQUIRE(empty->submitter().has_value());
    CHECK(empty->submitter()->empty());
}

TEST_CASE("request read scope: a caller with no session is Unavailable, never own",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    httplib::Request anonymous;
    CHECK(is_unavailable(rig.resolve(anonymous, "nobody")));
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_unavailable(rig.resolve(anonymous, "nobody")));
}

TEST_CASE("request read scope: a session that ends between the route's lookup and the scope's is "
          "Unavailable",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);

    SECTION("a cookie session that was invalidated") {
        auto holder = rig.cookie_request("holder6", auth::Role::user);
        REQUIRE(rig.rbac.assign_role({"user", "holder6", "OutboundAllReader"}).has_value());
        auto plain = rig.cookie_request("plain6", auth::Role::user);
        REQUIRE(rig.rbac.assign_role({"user", "plain6", "OutboundOwnReader"}).has_value());
        // Sanity: while the sessions stand, the grant decides.
        REQUIRE(is_all(rig.resolve(holder, "holder6")));
        REQUIRE(is_own(rig.resolve(plain, "plain6"), "plain6"));

        REQUIRE(rig.auth_mgr.invalidate_session(rig.session_token(holder)));
        REQUIRE(rig.auth_mgr.invalidate_session(rig.session_token(plain)));
        CHECK(is_unavailable(rig.resolve(holder, "holder6")));
        CHECK(is_unavailable(rig.resolve(plain, "plain6")));
    }

    SECTION("an API token that was revoked, and a token nobody issued") {
        REQUIRE(rig.auth_mgr.upsert_user("holder7", "password1234", auth::Role::user));
        REQUIRE(rig.rbac.assign_role({"user", "holder7", "OutboundAllReader"}).has_value());
        REQUIRE(rig.auth_mgr.upsert_user("plain7", "password1234", auth::Role::user));
        REQUIRE(rig.rbac.assign_role({"user", "plain7", "OutboundOwnReader"}).has_value());
        auto holder_raw = rig.api_tokens->create_token("holder", "holder7", now_seconds() + 3600);
        REQUIRE(holder_raw.has_value());
        auto plain_raw = rig.api_tokens->create_token("plain", "plain7", now_seconds() + 3600);
        REQUIRE(plain_raw.has_value());
        auto holder_req = rig.bearer_request(*holder_raw);
        auto plain_req = rig.bearer_request(*plain_raw);
        REQUIRE(is_all(rig.resolve(holder_req, "holder7")));
        REQUIRE(is_own(rig.resolve(plain_req, "plain7"), "plain7"));

        const auto holder_token = rig.api_tokens->validate_token(*holder_raw);
        const auto plain_token = rig.api_tokens->validate_token(*plain_raw);
        REQUIRE(holder_token.has_value());
        REQUIRE(plain_token.has_value());
        REQUIRE(rig.api_tokens->revoke_token(holder_token->token_id));
        REQUIRE(rig.api_tokens->revoke_token(plain_token->token_id));
        CHECK(is_unavailable(rig.resolve(holder_req, "holder7")));
        CHECK(is_unavailable(rig.resolve(plain_req, "plain7")));

        auto unknown = rig.bearer_request("not-a-token-this-server-issued");
        CHECK(is_unavailable(rig.resolve(unknown, "holder7")));
        CHECK(is_unavailable(rig.resolve(unknown, "plain7")));
    }
}

TEST_CASE("request read scope: the check writes one denied audit row per own read of a token "
          "caller, and none for a cookie session or a caller who holds the grant",
          "[pg][outbound_request_visibility][audit]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.scope_denial_rows() == 0);

    SECTION("an API token without the grant: one row per resolve, and the read is still own") {
        REQUIRE(rig.auth_mgr.upsert_user("plain8", "password1234", auth::Role::user));
        REQUIRE(rig.rbac.assign_role({"user", "plain8", "OutboundOwnReader"}).has_value());
        auto raw = rig.api_tokens->create_token("plain", "plain8", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto req = rig.bearer_request(*raw);
        CHECK(is_own(rig.resolve(req, "plain8"), "plain8"));
        CHECK(rig.scope_denial_rows() == 1);
        CHECK(is_own(rig.resolve(req, "plain8"), "plain8"));
        CHECK(rig.scope_denial_rows() == 2);
    }

    SECTION("an MCP-tier token without the grant: one row per resolve") {
        REQUIRE(rig.auth_mgr.upsert_user("plain9", "password1234", auth::Role::user));
        REQUIRE(rig.rbac.assign_role({"user", "plain9", "OutboundOwnReader"}).has_value());
        auto raw =
            rig.api_tokens->create_token("mcp", "plain9", now_seconds() + 3600, "", "readonly");
        REQUIRE(raw.has_value());
        auto req = rig.bearer_request(*raw);
        CHECK(is_own(rig.resolve(req, "plain9"), "plain9"));
        CHECK(rig.scope_denial_rows() == 1);
    }

    SECTION("an engine principal without the grant: one row per resolve") {
        REQUIRE(rig.auth_mgr.upsert_user("owner10", "password1234", auth::Role::admin));
        REQUIRE(rig.engines
                    ->create("Outbound Vis 3", "owner10", "request read scope test", "internal",
                             "admin", "engine:outboundvis3")
                    .has_value());
        auto raw = rig.api_tokens->create_token("engine-token3", "engine:outboundvis3",
                                                now_seconds() + 3600, "", "readonly", "engine");
        REQUIRE(raw.has_value());
        auto req = rig.bearer_request(*raw);
        const auto session = rig.ar->resolve_session(req);
        REQUIRE(session.has_value());
        REQUIRE(session->is_engine());
        CHECK(is_own(rig.resolve(req, session->username), session->username));
        CHECK(rig.scope_denial_rows("engine principal") == 1);
    }

    SECTION("a cookie session without the grant writes no row") {
        auto req = rig.cookie_request("plain11", auth::Role::user);
        REQUIRE(rig.rbac.assign_role({"user", "plain11", "OutboundOwnReader"}).has_value());
        CHECK(is_own(rig.resolve(req, "plain11"), "plain11"));
        CHECK(rig.scope_denial_rows() == 0);
    }

    SECTION("a caller who holds the grant writes no row, by cookie or by token") {
        auto cookie = rig.cookie_request("wide12", auth::Role::user);
        REQUIRE(rig.rbac.assign_role({"user", "wide12", "OutboundAllReader"}).has_value());
        CHECK(is_all(rig.resolve(cookie, "wide12")));
        auto raw = rig.api_tokens->create_token("wide", "wide12", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto token = rig.bearer_request(*raw);
        CHECK(is_all(rig.resolve(token, "wide12")));
        CHECK(rig.scope_denial_rows() == 0);
    }
}

TEST_CASE("request read scope: RBAC off - an administrator reads all, any other account reads own",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(false);

    auto admin = rig.cookie_request("admin2", auth::Role::admin);
    CHECK(is_all(rig.resolve(admin, "admin2")));
    auto user = rig.cookie_request("user2", auth::Role::user);
    CHECK(is_own(rig.resolve(user, "user2"), "user2"));

    // A stored grant does nothing while enforcement is off, and works again when it is on.
    REQUIRE(rig.rbac.assign_role({"user", "user2", "OutboundAllReader"}).has_value());
    CHECK(is_own(rig.resolve(user, "user2"), "user2"));
    rig.rbac.set_rbac_enabled(true);
    CHECK(is_all(rig.resolve(user, "user2")));
}

TEST_CASE("request read scope: JIT elevation is a full administrator window",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("elev1", "password1234", auth::Role::user));
    auto token = rig.auth_mgr.create_local_session_for_test("elev1", auth::Role::user, true);
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + token);
    CHECK(is_own(rig.resolve(req, "elev1"), "elev1"));
    REQUIRE(rig.auth_mgr.elevate_session(token, std::chrono::seconds(300)).has_value());
    CHECK(is_all(rig.resolve(req, "elev1")));
}

TEST_CASE("request read scope: a service-scoped token never reads all; a plain token is its owner",
          "[pg][outbound_request_visibility][service_scope]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("minter", "password1234", auth::Role::admin));
    REQUIRE(rig.rbac.assign_role({"user", "minter", "Administrator"}).has_value());
    auto minter_cookie = rig.cookie_request("minter", auth::Role::admin);
    REQUIRE(is_all(rig.resolve(minter_cookie, "minter"))); // sanity: the minter reads all

    // A token the minter makes for one service carries none of the minter's grants.
    auto scoped = rig.api_tokens->create_token("svc", "minter", now_seconds() + 3600, "billing");
    REQUIRE(scoped.has_value());
    auto scoped_req = rig.bearer_request(*scoped);
    CHECK(is_own(rig.resolve(scoped_req, rig.session_user(scoped_req)),
                 rig.session_user(scoped_req)));

    // A plain token reads as the account that owns it.
    auto plain = rig.api_tokens->create_token("plain", "minter", now_seconds() + 3600);
    REQUIRE(plain.has_value());
    auto plain_req = rig.bearer_request(*plain);
    CHECK(rig.session_user(plain_req) == "minter");
    CHECK(is_all(rig.resolve(plain_req, "minter")));

    // A plain token of an ordinary account reads that account's requests.
    REQUIRE(rig.auth_mgr.upsert_user("owner3", "password1234", auth::Role::user));
    auto owned = rig.api_tokens->create_token("owned", "owner3", now_seconds() + 3600);
    REQUIRE(owned.has_value());
    auto owned_req = rig.bearer_request(*owned);
    CHECK(rig.session_user(owned_req) == "owner3");
    CHECK(is_own(rig.resolve(owned_req, "owner3"), "owner3"));
}

TEST_CASE("request read scope: an engine principal without the grant reads own",
          "[pg][outbound_request_visibility][engine_principal]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    REQUIRE(rig.auth_mgr.upsert_user("owner4", "password1234", auth::Role::admin));
    REQUIRE(rig.engines
                ->create("Outbound Vis", "owner4", "request read scope test", "internal", "admin",
                         "engine:outboundvis")
                .has_value());
    auto raw = rig.api_tokens->create_token("engine-token", "engine:outboundvis",
                                            now_seconds() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto req = rig.bearer_request(*raw);
    // This really is an engine session, so the answers below are not a "no session" pass.
    const auto session = rig.ar->resolve_session(req);
    REQUIRE(session.has_value());
    REQUIRE(session->is_engine());
    CHECK(is_own(rig.resolve(req, session->username), session->username));

    // RBAC off: an engine principal has no legacy authority either.
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_own(rig.resolve(req, session->username), session->username));
}

TEST_CASE("request read scope: an authorization store that cannot answer is Unavailable",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto admin = rig.cookie_request("admin5", auth::Role::admin);
    REQUIRE(rig.rbac.assign_role({"user", "admin5", "Administrator"}).has_value());
    auto user = rig.cookie_request("user5", auth::Role::user);
    REQUIRE(is_all(rig.resolve(admin, "admin5"))); // sanity: healthy first

    yuzu::server::pg::PgPool bad_pool{{.conninfo = kUnopenableConninfo, .size = 1}};
    RbacStore bad_rbac(bad_pool);
    REQUIRE_FALSE(bad_rbac.is_open());
    AuthRoutes bad_ar(rig.cfg, rig.auth_mgr, &bad_rbac, rig.api_tokens.get(),
                      /*audit_store=*/nullptr, &rig.mgmt, /*tag_store=*/nullptr,
                      /*analytics_store=*/nullptr, rig.oidc_mu, rig.oidc_provider);
    bad_ar.set_engine_principal_store(rig.engines.get());
    // An ordinary session is neither narrowed to own nor widened to all.
    CHECK(is_unavailable(resolve_request_read_scope(&bad_ar, user, "user5")));
    CHECK(is_unavailable(resolve_request_read_scope(&bad_ar, admin, "admin5")));

    // An engine principal answers the same.
    REQUIRE(rig.auth_mgr.upsert_user("owner5", "password1234", auth::Role::admin));
    REQUIRE(rig.engines
                ->create("Outbound Vis 2", "owner5", "request read scope test", "internal", "admin",
                         "engine:outboundvis2")
                .has_value());
    auto raw = rig.api_tokens->create_token("engine-token2", "engine:outboundvis2",
                                            now_seconds() + 3600, "", "readonly", "engine");
    REQUIRE(raw.has_value());
    auto engine_req = rig.bearer_request(*raw);
    CHECK(is_unavailable(resolve_request_read_scope(&bad_ar, engine_req, "engine:outboundvis2")));
}

// ---- a missing stored RBAC setting, an unread account role -------------------------------------
//
// These cases make the answer of the gate that `resolve_request_read_scope` asks differ from the
// healthy one while every other store keeps working. Each REQUIRE on the label pins the state the
// case claims to be in, so a case cannot pass in a state it was not meant to test.

namespace {

// Deletes the stored enforcement flag, so a refresh can never confirm it, and ages the store's
// refresh state past the stale-serve bound. The grants and roles still read.
void make_enforcement_view_unconfirmed(RbacStore& rbac, const std::string& dsn) {
    {
        yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult dr{
            PQexec(c.get(), "DELETE FROM rbac_store.rbac_meta WHERE key = 'rbac_enabled'")};
        REQUIRE(dr.ok());
    }
    rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
}

// Stores the enforcement flag `enabled` under a higher generation (the row may have been deleted),
// the way another server's toggle would: the store under test is not told.
void change_flag_elsewhere(const std::string& dsn, bool enabled) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    const std::string put = std::string{"INSERT INTO rbac_store.rbac_meta (key, value) VALUES "
                                        "('rbac_enabled', '"} +
                            (enabled ? "true" : "false") +
                            "') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value";
    yuzu::server::pg::PgResult flag{PQexec(c.get(), put.c_str())};
    REQUIRE(flag.ok());
    yuzu::server::pg::PgResult gen{
        PQexec(c.get(), "UPDATE rbac_store.rbac_meta SET value = (value::bigint + 5)::text "
                        "WHERE key = 'write_generation'")};
    REQUIRE(gen.ok());
}

// Changes the flag elsewhere, makes a refresh due and lets it complete: the view is fresh
// afterwards and has adopted the flag. Run from a test seam of the confirmed check, it is a
// refresh that lands between the gate's branch choice and its permission check.
void heal_enforcement_view(RbacStore& rbac, const std::string& dsn, bool enabled) {
    change_flag_elsewhere(dsn, enabled);
    rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
    REQUIRE(rbac.is_rbac_enabled() == enabled); // this read is the refresh
    REQUIRE_FALSE(rbac.rbac_enabled_view_degraded());
}

// The details of every `auth.permission_required` row that names OutboundRequestAll:Read.
std::vector<std::string> permission_row_details(AuditStore& audit) {
    AuditQuery q;
    q.action = "auth.permission_required";
    q.limit = 1000;
    const auto rows = audit.query(q);
    REQUIRE(rows.has_value());
    std::vector<std::string> out;
    for (const auto& row : *rows) {
        if (row.detail.find("OutboundRequestAll:Read") != std::string::npos)
            out.push_back(row.detail);
    }
    return out;
}

constexpr const char* kUnconfirmedRow =
    "RBAC enforcement unconfirmed denied: RBAC unavailable resolving OutboundRequestAll:Read";
constexpr const char* kRoleUnreadRow =
    "account role unread denied: RBAC unavailable resolving OutboundRequestAll:Read";
constexpr const char* kPlainRbacRow = "RBAC denied OutboundRequestAll:Read";
constexpr const char* kPlainFloorRow =
    "topology floor: non-admin role denied OutboundRequestAll:Read";

constexpr const char* kRoleReads = "yuzu_auth_get_user_role_store_error_total";

// A real AuthDB, RbacStore and AuditStore on one database, wired into the AuthManager the way the
// server wires them, so `get_user_role` reads the stored account. Tokens come from a store of
// their own.
struct AuthDbRig {
    yuzu::test::AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    RbacStore rbac{db.pool()};
    AuditStore audit{db.pool()};
    yuzu::test::ManagementGroupStorePg mgmt_bundle;
    ManagementGroupStore& mgmt = *mgmt_bundle;
    yuzu::test::ApiTokenStorePg api_tokens;
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;

    AuthDbRig() {
        REQUIRE(rbac.is_open());
        REQUIRE(audit.is_open());
        rbac.use_no_session_store_for_test();
        auth_mgr.set_auth_db(db.get());
        auth_mgr.set_metrics_registry(&metrics);
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(), &audit, &mgmt,
                                          /*tag_store=*/nullptr, /*analytics_store=*/nullptr,
                                          oidc_mu, oidc_provider);
    }
    ~AuthDbRig() {
        ar.reset();
        auth_mgr.set_metrics_registry(nullptr);
        auth_mgr.set_auth_db(nullptr);
    }
    AuthDbRig(const AuthDbRig&) = delete;
    AuthDbRig& operator=(const AuthDbRig&) = delete;

    void seed_account(const std::string& name, auth::Role role) {
        REQUIRE(db->upsert_user(name, "hash", "salt", role).has_value());
    }

    // A bearer request of a plain token, or of an MCP-tier (readonly) token, of `owner`.
    httplib::Request token_request(const std::string& owner, bool mcp_tier) {
        auto raw =
            mcp_tier ? api_tokens->create_token("mcp", owner, now_seconds() + 3600, "", "readonly")
                     : api_tokens->create_token("plain", owner, now_seconds() + 3600);
        REQUIRE(raw.has_value());
        httplib::Request req;
        req.headers.emplace("Authorization", "Bearer " + *raw);
        return req;
    }

    Scope resolve(const httplib::Request& req, const std::string& username) {
        return resolve_request_read_scope(ar.get(), req, username);
    }

    double role_read_errors() { return metrics.counter(kRoleReads).value(); }
};

} // namespace

TEST_CASE("request read scope: with the stored RBAC setting missing a caller is Unavailable, "
          "whatever it would read once the setting is there",
          "[pg][outbound_request_visibility][unconfirmed_view]") {
    VisibilityRig rig;

    SECTION("RBAC off: a legacy administrator with no grant row reads all while the setting is "
            "stored, and is Unavailable once it is missing") {
        REQUIRE_FALSE(rig.rbac.is_rbac_enabled());
        auto cookie = rig.cookie_request("admin_v1", auth::Role::admin);
        REQUIRE(rig.auth_mgr.upsert_user("admin_v1_tok", "password1234", auth::Role::admin));
        auto raw = rig.api_tokens->create_token("plain", "admin_v1_tok", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto token = rig.bearer_request(*raw);
        CHECK_FALSE(rig.rbac.check_permission("admin_v1", "OutboundRequestAll", "Read"));
        CHECK_FALSE(rig.rbac.check_permission("admin_v1_tok", "OutboundRequestAll", "Read"));

        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDisabled);
        CHECK(is_all(rig.resolve(cookie, "admin_v1")));
        CHECK(is_all(rig.resolve(token, "admin_v1_tok")));
        CHECK(permission_row_details(*rig.audit).empty());

        make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
        // The token's refusal is one row that says the enforcement state was not confirmed.
        CHECK(is_unavailable(rig.resolve(token, "admin_v1_tok")));
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kUnconfirmedRow});
        CHECK(is_unavailable(rig.resolve(cookie, "admin_v1")));
    }

    SECTION("RBAC off: an account that reads own while the setting is stored is Unavailable, not "
            "own, once it is missing") {
        auto plain = rig.cookie_request("plain_v1", auth::Role::user);
        REQUIRE(is_own(rig.resolve(plain, "plain_v1"), "plain_v1"));
        make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
        CHECK(is_unavailable(rig.resolve(plain, "plain_v1")));
    }

    SECTION("control: RBAC on and the view fresh, an account without the grant reads own") {
        rig.rbac.set_rbac_enabled(true);
        auto plain = rig.cookie_request("plain_v1c", auth::Role::user);
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
        REQUIRE_FALSE(rig.rbac.rbac_enabled_view_degraded());
        CHECK(is_own(rig.resolve(plain, "plain_v1c"), "plain_v1c"));
    }

    SECTION("control: a stored OutboundRequestAll:Read grant still reads all while the setting is "
            "missing") {
        auto wide = rig.cookie_request("wide_v1", auth::Role::user);
        REQUIRE(rig.rbac.assign_role({"user", "wide_v1", "OutboundAllReader"}).has_value());
        make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
        CHECK(is_all(rig.resolve(wide, "wide_v1")));
    }
}

TEST_CASE("request read scope: RBAC on in the cached flag with the stored setting missing is "
          "Unavailable for an account without the grant",
          "[pg][outbound_request_visibility][unconfirmed_view]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto plain = rig.cookie_request("plain_v2", auth::Role::user);
    auto wide = rig.cookie_request("wide_v2", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "wide_v2", "OutboundAllReader"}).has_value());
    REQUIRE(is_own(rig.resolve(plain, "plain_v2"), "plain_v2")); // sanity: healthy first

    make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
    // The label reads the cached flag, so it still says enabled; the stored setting is missing.
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
    REQUIRE(rig.rbac.rbac_enabled_view_degraded());
    CHECK(is_unavailable(rig.resolve(plain, "plain_v2")));
    // A grant that is found still admits.
    CHECK(is_all(rig.resolve(wide, "wide_v2")));
}

TEST_CASE("request read scope: a refresh that lands between the label and the statement decides "
          "the answer from the stored setting",
          "[pg][outbound_request_visibility][unconfirmed_view][race]") {
    // The cached flag says RBAC is on and its view could not be refreshed, so the label chooses the
    // RBAC branch. The confirmed check's test hook runs between that choice and its one statement,
    // and lets a refresh land there. Whether the missing grant is a refusal depends on the stored
    // setting the statement reads, not on the cached view.
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    const std::string dsn = rig.rbac_bundle.dsn();

    SECTION("RBAC was turned off: a legacy administrator with no grant is Unavailable, never own") {
        REQUIRE(rig.auth_mgr.upsert_user("admin_t1", "password1234", auth::Role::admin));
        auto raw = rig.api_tokens->create_token("plain", "admin_t1", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto token = rig.bearer_request(*raw);
        REQUIRE(is_own(rig.resolve(token, "admin_t1"), "admin_t1")); // sanity: RBAC on, no grant
        const auto before = permission_row_details(*rig.audit).size();

        make_enforcement_view_unconfirmed(rig.rbac, dsn);
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
        REQUIRE(rig.rbac.rbac_enabled_view_degraded());
        int seam_runs = 0;
        rig.rbac.set_confirmed_check_hook_for_test([&] {
            ++seam_runs;
            heal_enforcement_view(rig.rbac, dsn, /*enabled=*/false);
        });
        CHECK(is_unavailable(rig.resolve(token, "admin_t1")));
        CHECK(seam_runs == 1);
        const auto rows = permission_row_details(*rig.audit);
        REQUIRE(rows.size() == before + 1);
        CHECK(rows[0] == kUnconfirmedRow);

        // The view is fresh and RBAC is off now: the same administrator reads all.
        rig.rbac.set_confirmed_check_hook_for_test(nullptr);
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDisabled);
        CHECK(is_all(rig.resolve(token, "admin_t1")));
    }

    SECTION("RBAC is still on: an account with no grant reads own, with no false Unavailable") {
        REQUIRE(rig.auth_mgr.upsert_user("plain_t2", "password1234", auth::Role::user));
        auto raw = rig.api_tokens->create_token("plain", "plain_t2", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto token = rig.bearer_request(*raw);
        make_enforcement_view_unconfirmed(rig.rbac, dsn);
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
        REQUIRE(rig.rbac.rbac_enabled_view_degraded());
        rig.rbac.set_confirmed_check_hook_for_test(
            [&] { heal_enforcement_view(rig.rbac, dsn, /*enabled=*/true); });
        CHECK(is_own(rig.resolve(token, "plain_t2"), "plain_t2"));
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kPlainRbacRow});
    }
}

// ---- a local write does not make an unconfirmed enforcement flag look fresh -----------
//
// A role, grant or group write made on this server changes the permission cache and the cached
// generation. It does not read the enforcement flag, so it must neither pair an old flag with a
// new freshness nor put the next refresh off. The flag is changed elsewhere (the helpers write the
// durable row the way another server's toggle does), the view is aged past its bound, and one
// local write is made here with no refresh in between.

namespace {

// A token of a legacy administrator (no grant row), and of a plain user.
struct LocalWriteAccounts {
    httplib::Request admin;
    httplib::Request plain;
};

LocalWriteAccounts local_write_accounts(VisibilityRig& rig, const std::string& tag) {
    LocalWriteAccounts a;
    REQUIRE(rig.auth_mgr.upsert_user("lw_admin_" + tag, "password1234", auth::Role::admin));
    REQUIRE(rig.auth_mgr.upsert_user("lw_plain_" + tag, "password1234", auth::Role::user));
    auto admin_raw = rig.api_tokens->create_token("plain", "lw_admin_" + tag, now_seconds() + 3600);
    auto plain_raw = rig.api_tokens->create_token("plain", "lw_plain_" + tag, now_seconds() + 3600);
    REQUIRE(admin_raw.has_value());
    REQUIRE(plain_raw.has_value());
    a.admin = rig.bearer_request(*admin_raw);
    a.plain = rig.bearer_request(*plain_raw);
    return a;
}

// One local write of the kind the case is run for: a role write, or a membership-changing
// reconcile of an identity provider's groups. Each moves the cached generation.
void make_local_write(RbacStore& rbac, int kind) {
    if (kind == 0) {
        REQUIRE(rbac.create_role({"LocalWriteRole", "", false, 0}).has_value());
    } else {
        const auto reconciled = rbac.reconcile_idp_memberships(
            "oidc:https://idp.example.com/#local-write", "entra", {{"g1", "G1"}});
        REQUIRE(reconciled.has_value());
        REQUIRE(reconciled->added == 1);
    }
}

} // namespace

TEST_CASE("request read scope: a local write leaves a cached RBAC-on flag stale, never own",
          "[pg][outbound_request_visibility][unconfirmed_view][local_write]") {
    const int kind = GENERATE(0, 1);
    CAPTURE(kind);
    VisibilityRig rig;
    const std::string dsn = rig.rbac_bundle.dsn();
    rig.rbac.set_rbac_enabled(true);
    auto accounts = local_write_accounts(rig, "a1");

    SECTION("RBAC was turned off elsewhere and this server's refresh can read it: once "
            "refreshed, a legacy administrator reads all") {
        change_flag_elsewhere(dsn, false);
        rig.rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
        make_local_write(rig.rbac, kind);
        // The write did not read the flag: the cached "on" is as stale as it was.
        const auto view = rig.rbac.enforcement_view();
        CHECK(view.enabled);
        CHECK(view.stale);
        CHECK(rig.rbac.rbac_enabled_view_degraded());
        // The next read refreshes (the write did not put it off) and finds RBAC off.
        CHECK(is_all(rig.resolve(accounts.admin, "lw_admin_a1")));
        CHECK(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDisabled);
        CHECK_FALSE(rig.rbac.rbac_enabled_view_degraded());
    }

    SECTION("this server cannot read the flag: the view stays stale, the label stays enabled "
            "and a legacy administrator is Unavailable, never own") {
        make_enforcement_view_unconfirmed(rig.rbac, dsn);
        make_local_write(rig.rbac, kind);
        const auto view = rig.rbac.enforcement_view();
        CHECK(view.enabled);
        CHECK(view.stale);
        CHECK(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
        CHECK(is_unavailable(rig.resolve(accounts.admin, "lw_admin_a1")));
        CHECK(is_unavailable(rig.resolve(accounts.plain, "lw_plain_a1")));
        // The refresh that the label's read attempted could not confirm the flag either.
        CHECK(rig.rbac.rbac_enabled_view_degraded());
    }
}

TEST_CASE("request read scope: a local write leaves a cached RBAC-off flag stale, never kDisabled",
          "[pg][outbound_request_visibility][unconfirmed_view][local_write]") {
    const int kind = GENERATE(0, 1);
    CAPTURE(kind);
    VisibilityRig rig;
    const std::string dsn = rig.rbac_bundle.dsn();
    REQUIRE_FALSE(rig.rbac.is_rbac_enabled());
    auto accounts = local_write_accounts(rig, "a2");

    SECTION("RBAC was turned on elsewhere and this server's refresh can read it: once "
            "refreshed, a legacy administrator without the grant reads own") {
        change_flag_elsewhere(dsn, true);
        rig.rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200));
        make_local_write(rig.rbac, kind);
        const auto view = rig.rbac.enforcement_view();
        CHECK_FALSE(view.enabled);
        CHECK(view.stale);
        // The label's first read refreshes and adopts the flag.
        CHECK(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
        CHECK(is_own(rig.resolve(accounts.admin, "lw_admin_a2"), "lw_admin_a2"));
    }

    SECTION("this server cannot read the flag: the label is degraded, never disabled, and a "
            "legacy administrator is Unavailable, never all") {
        make_enforcement_view_unconfirmed(rig.rbac, dsn);
        make_local_write(rig.rbac, kind);
        const auto view = rig.rbac.enforcement_view();
        CHECK_FALSE(view.enabled);
        CHECK(view.stale);
        CHECK(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
        CHECK(is_unavailable(rig.resolve(accounts.admin, "lw_admin_a2")));
        CHECK(is_unavailable(rig.resolve(accounts.plain, "lw_plain_a2")));
    }
}

// ---- one confirmed "no grant" (RbacStore::check_permission_confirmed) -----------------
//
// The grant and the stored RBAC setting are read by ONE statement. The cached view, fresh or stale,
// does not decide a missing grant.

namespace {

// One statement on the test database, outside the store under test: no generation moves, so the
// store's cached view stays as it was.
void raw_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(c.get(), sql.c_str())};
    INFO(PQerrorMessage(c.get()));
    REQUIRE(r.ok());
}

httplib::Request token_of(VisibilityRig& rig, const std::string& name, auth::Role role) {
    REQUIRE(rig.auth_mgr.upsert_user(name, "password1234", role));
    auto raw = rig.api_tokens->create_token("plain", name, now_seconds() + 3600);
    REQUIRE(raw.has_value());
    return rig.bearer_request(*raw);
}

} // namespace

TEST_CASE("request read scope: RBAC turned off and the grant removed after the label, with this "
          "server's view fresh and on, is Unavailable, never own",
          "[pg][outbound_request_visibility][unconfirmed_view][race][confirmed]") {
    // The view is fresh and the cached flag is on, so nothing in the cached state hints at a
    // change. Between the label and the statement both the stored setting and the account's
    // grant change in the database (no generation moves). The statement sees RBAC off.
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto token = token_of(rig, "plain_b1", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "plain_b1", "OutboundAllReader"}).has_value());
    REQUIRE(is_all(rig.resolve(token, "plain_b1"))); // sanity: the grant is read
    REQUIRE_FALSE(rig.rbac.rbac_enabled_view_degraded());
    const std::string dsn = rig.rbac_bundle.dsn();
    int hook_runs = 0;
    rig.rbac.set_confirmed_check_hook_for_test([&] {
        ++hook_runs;
        raw_sql(dsn, "UPDATE rbac_store.rbac_meta SET value = 'false' WHERE key = 'rbac_enabled'");
        raw_sql(dsn, "DELETE FROM rbac_store.principal_roles WHERE principal_id = 'plain_b1'");
    });
    CHECK(is_unavailable(rig.resolve(token, "plain_b1")));
    CHECK(hook_runs == 1);
    CHECK(rig.rbac.enforcement_view().enabled); // the cached view was never told
    CHECK_FALSE(rig.rbac.rbac_enabled_view_degraded());
    CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kUnconfirmedRow});
}

TEST_CASE("request read scope: a missing grant on a stored setting that is on is own, also when "
          "this server's cached view is stale; a statement that fails is Unavailable",
          "[pg][outbound_request_visibility][unconfirmed_view][confirmed]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto token = token_of(rig, "plain_b2", auth::Role::user);
    const std::string dsn = rig.rbac_bundle.dsn();

    SECTION("fresh view: own, with the plain refusal row") {
        CHECK(is_own(rig.resolve(token, "plain_b2"), "plain_b2"));
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kPlainRbacRow});
    }

    SECTION("the view goes stale after the label: still own, no 503") {
        rig.rbac.set_confirmed_check_hook_for_test(
            [&] { rig.rbac.age_refresh_state_for_test(std::chrono::milliseconds(5200)); });
        CHECK(is_own(rig.resolve(token, "plain_b2"), "plain_b2"));
        CHECK(rig.rbac.rbac_enabled_view_degraded()); // the statement does not refresh
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kPlainRbacRow});
    }

    SECTION("the statement fails: Unavailable") {
        rig.rbac.set_confirmed_check_hook_for_test([&] {
            raw_sql(dsn, "ALTER TABLE rbac_store.role_permissions RENAME TO role_permissions_gone");
        });
        CHECK(is_unavailable(rig.resolve(token, "plain_b2")));
        raw_sql(dsn, "ALTER TABLE rbac_store.role_permissions_gone RENAME TO role_permissions");
        CHECK(permission_row_details(*rig.audit).size() == 1);
    }
}

TEST_CASE("request read scope: a grant committed between the label and the statement is read, "
          "and a stored setting that is not canonical is Unavailable",
          "[pg][outbound_request_visibility][unconfirmed_view][confirmed]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto token = token_of(rig, "plain_b3", auth::Role::user);
    const std::string dsn = rig.rbac_bundle.dsn();

    SECTION("the grant lands before the statement, the flag is on: all") {
        rig.rbac.set_confirmed_check_hook_for_test([&] {
            REQUIRE(rig.rbac.assign_role({"user", "plain_b3", "OutboundAllReader"}).has_value());
        });
        CHECK(is_all(rig.resolve(token, "plain_b3")));
        CHECK(permission_row_details(*rig.audit).empty());
    }

    SECTION("the stored setting is not exactly true (non-canonical): Unavailable") {
        // The schema refuses a value outside true/false; drop the constraint to reach that state.
        raw_sql(dsn,
                "ALTER TABLE rbac_store.rbac_meta DROP CONSTRAINT rbac_meta_enabled_canonical");
        raw_sql(dsn, "UPDATE rbac_store.rbac_meta SET value = 'TRUE' WHERE key = 'rbac_enabled'");
        CHECK(is_unavailable(rig.resolve(token, "plain_b3")));
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kUnconfirmedRow});
    }

    SECTION("the stored setting is missing: Unavailable; a found grant still reads all") {
        raw_sql(dsn, "DELETE FROM rbac_store.rbac_meta WHERE key = 'rbac_enabled'");
        CHECK(is_unavailable(rig.resolve(token, "plain_b3")));
        REQUIRE(rig.rbac.assign_role({"user", "plain_b3", "OutboundAllReader"}).has_value());
        CHECK(is_all(rig.resolve(token, "plain_b3")));
    }
}

TEST_CASE("request read scope: a cached allow whose grant was removed is not served by the "
          "opt-in gate",
          "[pg][outbound_request_visibility][unconfirmed_view][confirmed]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto token = token_of(rig, "plain_b4", auth::Role::user);
    REQUIRE(rig.rbac.assign_role({"user", "plain_b4", "OutboundAllReader"}).has_value());
    REQUIRE(rig.rbac.check_permission("plain_b4", "OutboundRequestAll", "Read")); // cached allow
    raw_sql(rig.rbac_bundle.dsn(),
            "DELETE FROM rbac_store.principal_roles WHERE principal_id = 'plain_b4'");
    REQUIRE(rig.rbac.check_permission("plain_b4", "OutboundRequestAll", "Read")); // still cached
    // The opt-in gate answers from the statement: the grant is gone, the setting is on.
    CHECK(is_own(rig.resolve(token, "plain_b4"), "plain_b4"));
}

TEST_CASE("request read scope: with the stored setting missing, two requests in a row are "
          "Unavailable, never all",
          "[pg][outbound_request_visibility][unconfirmed_view][confirmed]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto token = token_of(rig, "plain_b5", auth::Role::user);
    auto admin = token_of(rig, "admin_b5", auth::Role::admin);
    // The stored setting is missing, so no read of it can confirm RBAC is on.
    make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
    CHECK(is_unavailable(rig.resolve(token, "plain_b5")));
    CHECK(is_unavailable(rig.resolve(token, "plain_b5")));
    CHECK(is_unavailable(rig.resolve(admin, "admin_b5")));
    CHECK(rig.rbac.rbac_enabled_view_degraded());
}

TEST_CASE("a missing stored RBAC setting is Unavailable at every opt-in consumer for an account "
          "without the grant",
          "[pg][outbound_request_visibility][unconfirmed_view][consumers]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    auto plain = rig.cookie_request("plain_t4", auth::Role::user);
    const ForensicsVisibilityDeps forensics{.auth_routes = rig.ar.get(), .metrics = nullptr};
    const auto probe = [&](const char* securable) {
        httplib::Response res;
        const bool granted =
            rig.ar->probe_permission_unavailable_aware(plain, res, securable, "Read");
        return std::pair{granted, res.status};
    };

    // Healthy and fresh: a definitive refusal at each consumer.
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
    REQUIRE_FALSE(rig.rbac.rbac_enabled_view_degraded());
    {
        const auto answer = resolve_forensics_visible(forensics, plain);
        CHECK((answer.has_value() && answer->has_value() && (*answer)->empty()));
    }
    CHECK(rig.ar->probe_permission_for_read_tier(plain, "Approval", "Read") ==
          AuthRoutes::TierProbe::kDenied);
    CHECK(probe("ManagementGroup") == std::pair{false, 403});

    make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kEnabled);
    REQUIRE(rig.rbac.rbac_enabled_view_degraded());
    // The Forensics resolver: the rows are withheld as an unknown, never as a denial.
    const auto answer = resolve_forensics_visible(forensics, plain);
    CHECK((!answer.has_value() && answer.error() == ForensicsUnknown::RbacUnavailable));
    // The approval read tier: the decision could not be made.
    CHECK(rig.ar->probe_permission_for_read_tier(plain, "Approval", "Read") ==
          AuthRoutes::TierProbe::kUnavailable);
    // The collection settings gate call (the per-group routes answer this 503 as their own).
    CHECK(probe("ManagementGroup") == std::pair{false, 503});
}

// ---- a cached RBAC-off flag whose view is stale, and what the stored setting says ----------

namespace {

// The cached flag is off and its view is stale: the setting is missing, so no refresh can read it
// and the view stays stale however long the case takes. The confirmed check's test hook stores
// `stored` right before its one statement, so that statement alone reads it. Call this before each
// resolve; `statements` counts the statements that ran.
void cached_off_stale_with_stored(VisibilityRig& rig, const char* stored, int& statements) {
    const std::string dsn = rig.rbac_bundle.dsn();
    make_enforcement_view_unconfirmed(rig.rbac, dsn);
    rig.rbac.set_confirmed_check_hook_for_test([dsn, stored, &statements] {
        ++statements;
        raw_sql(dsn, std::string{"INSERT INTO rbac_store.rbac_meta (key, value) VALUES "
                                 "('rbac_enabled', '"} +
                         stored + "') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value");
    });
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
    REQUIRE(rig.rbac.rbac_enabled_view_degraded());
}

} // namespace

TEST_CASE("request read scope: a stale cached RBAC-off view is decided by the stored setting",
          "[pg][outbound_request_visibility][unconfirmed_view][confirmed]") {
    int statements = 0; // outlives the rig, whose store holds the hook
    VisibilityRig rig;
    auto plain = token_of(rig, "plain_s1", auth::Role::user);
    auto admin = token_of(rig, "admin_s1", auth::Role::admin);

    SECTION("stored off, no grant: Unavailable, for a plain account and a legacy administrator") {
        cached_off_stale_with_stored(rig, "false", statements);
        CHECK(is_unavailable(rig.resolve(plain, "plain_s1")));
        cached_off_stale_with_stored(rig, "false", statements);
        CHECK(is_unavailable(rig.resolve(admin, "admin_s1")));
        CHECK(statements == 2);
        CHECK(permission_row_details(*rig.audit) ==
              std::vector<std::string>{kUnconfirmedRow, kUnconfirmedRow});
    }

    SECTION("stored on, no grant: own, with the plain refusal row") {
        cached_off_stale_with_stored(rig, "true", statements);
        CHECK(is_own(rig.resolve(plain, "plain_s1"), "plain_s1"));
        cached_off_stale_with_stored(rig, "true", statements);
        CHECK(is_own(rig.resolve(admin, "admin_s1"), "admin_s1"));
        CHECK(statements == 2);
        CHECK(permission_row_details(*rig.audit) ==
              std::vector<std::string>{kPlainRbacRow, kPlainRbacRow});
    }

    SECTION("an engine principal on that view is Unavailable, and no confirmed check runs") {
        REQUIRE(rig.auth_mgr.upsert_user("owner_s1", "password1234", auth::Role::admin));
        REQUIRE(rig.engines
                    ->create("Outbound Vis S1", "owner_s1", "stale view test", "internal", "admin",
                             "engine:outboundviss1")
                    .has_value());
        auto raw = rig.api_tokens->create_token("engine-token-s1", "engine:outboundviss1",
                                                now_seconds() + 3600, "", "readonly", "engine");
        REQUIRE(raw.has_value());
        auto engine = rig.bearer_request(*raw);
        const auto session = rig.ar->resolve_session(engine);
        REQUIRE(session.has_value());
        REQUIRE(session->is_engine());
        cached_off_stale_with_stored(rig, "true", statements);
        CHECK(is_unavailable(rig.resolve(engine, session->username)));
        CHECK(statements == 0);
    }
}

TEST_CASE("request read scope: an account role that cannot be read is Unavailable, never own",
          "[pg][outbound_request_visibility][unread_role]") {
    AuthDbRig rig;
    rig.seed_account("v3admin", auth::Role::admin);
    rig.seed_account("v3plain", auth::Role::user);
    REQUIRE_FALSE(rig.rbac.is_rbac_enabled());
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDisabled);

    for (const bool mcp_tier : {false, true}) {
        SECTION(mcp_tier ? "an MCP-tier token" : "a plain API token") {
            auto admin = rig.token_request("v3admin", mcp_tier);
            auto plain = rig.token_request("v3plain", mcp_tier);
            auto ghost = rig.token_request("v3ghost", mcp_tier); // an account with no row
            CHECK(rig.role_read_errors() == 0);
            CHECK(is_all(rig.resolve(admin, "v3admin")));
            CHECK(is_own(rig.resolve(plain, "v3plain"), "v3plain"));
            // An account the store does not hold is a miss: it reads own, and is not a fault.
            CHECK(is_own(rig.resolve(ghost, "v3ghost"), "v3ghost"));
            CHECK(rig.role_read_errors() == 0);
            CHECK(permission_row_details(rig.audit).size() == 2);

            const auto before = permission_row_details(rig.audit).size();
            yuzu::test::SqlFault accounts(rig.db.pool(),
                                          "ALTER TABLE auth.users RENAME TO users_gone",
                                          "ALTER TABLE auth.users_gone RENAME TO users");
            accounts.arm();
            // The role of the token owner cannot be read: neither all nor own is decided. Each
            // read counts at least one role-read error (the audit row reads the role again), which
            // a 401 would not.
            double errors = rig.role_read_errors();
            CHECK(is_unavailable(rig.resolve(admin, "v3admin")));
            CHECK(rig.role_read_errors() > errors);
            errors = rig.role_read_errors();
            CHECK(is_unavailable(rig.resolve(plain, "v3plain")));
            CHECK(rig.role_read_errors() > errors);
            errors = rig.role_read_errors();
            CHECK(is_unavailable(rig.resolve(ghost, "v3ghost")));
            CHECK(rig.role_read_errors() > errors);
            const auto rows = permission_row_details(rig.audit);
            REQUIRE(rows.size() == before + 3);
            // Newest first: the three rows of the faulted reads lead the list.
            for (std::size_t i = 0; i < 3; ++i)
                CHECK(rows[i] == kRoleUnreadRow);

            // Repaired, the same requests read as they did, with no restart.
            accounts.repair();
            CHECK(is_all(rig.resolve(admin, "v3admin")));
            CHECK(is_own(rig.resolve(plain, "v3plain"), "v3plain"));
            CHECK(is_own(rig.resolve(ghost, "v3ghost"), "v3ghost"));
        }
    }
}

TEST_CASE("request read scope: an account role that cannot be read is Unavailable when the "
          "enforcement view is also unconfirmed",
          "[pg][outbound_request_visibility][unread_role][unconfirmed_view]") {
    AuthDbRig rig;
    rig.seed_account("v3badmin", auth::Role::admin);
    auto admin = rig.token_request("v3badmin", false);
    REQUIRE(is_all(rig.resolve(admin, "v3badmin")));

    make_enforcement_view_unconfirmed(rig.rbac, rig.db.dsn());
    REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);
    yuzu::test::SqlFault accounts(rig.db.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                  "ALTER TABLE auth.users_gone RENAME TO users");
    accounts.arm();
    CHECK(is_unavailable(rig.resolve(admin, "v3badmin")));
    const double errors = rig.role_read_errors();
    CHECK(errors > 0); // the role was read and failed, so this was not a 401
    // The account store recovers; the unconfirmed view alone keeps the answer Unavailable.
    accounts.repair();
    CHECK(is_unavailable(rig.resolve(admin, "v3badmin")));
    CHECK(rig.role_read_errors() == errors);
    CHECK(permission_row_details(rig.audit) ==
          std::vector<std::string>{kUnconfirmedRow, kUnconfirmedRow});
}

TEST_CASE("require_permission keeps its 403 and its plain audit detail on the same faults",
          "[pg][outbound_request_visibility][unconfirmed_view][unread_role]") {
    SECTION("an unconfirmed enforcement view") {
        VisibilityRig rig;
        REQUIRE(rig.auth_mgr.upsert_user("admin_v4", "password1234", auth::Role::admin));
        auto raw = rig.api_tokens->create_token("plain", "admin_v4", now_seconds() + 3600);
        REQUIRE(raw.has_value());
        auto token = rig.bearer_request(*raw);
        make_enforcement_view_unconfirmed(rig.rbac, rig.rbac_bundle.dsn());
        REQUIRE(rbac_enforcement_label(&rig.rbac) == RbacEnforcementLabel::kDegraded);

        httplib::Response res;
        CHECK_FALSE(rig.ar->require_permission(token, res, "OutboundRequestAll", "Read"));
        CHECK(res.status == 403);
        CHECK(permission_row_details(*rig.audit) == std::vector<std::string>{kPlainRbacRow});
    }

    SECTION("an account role that cannot be read") {
        AuthDbRig rig;
        rig.seed_account("v4admin", auth::Role::admin);
        auto token = rig.token_request("v4admin", false);
        yuzu::test::SqlFault accounts(rig.db.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                      "ALTER TABLE auth.users_gone RENAME TO users");
        accounts.arm();
        httplib::Response res;
        CHECK_FALSE(rig.ar->require_permission(token, res, "OutboundRequestAll", "Read"));
        CHECK(res.status == 403);
        CHECK(rig.role_read_errors() > 0);
        CHECK(permission_row_details(rig.audit) == std::vector<std::string>{kPlainFloorRow});
    }
}
