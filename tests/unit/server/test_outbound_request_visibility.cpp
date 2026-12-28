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
#include "auth_routes.hpp"
#include "engine_principal_store.hpp"
#include "management_group_store.hpp"
#include "oidc_provider.hpp"
#include "outbound_request_read_scope.hpp"
#include "rbac_store.hpp"
#include "test_api_token_pg_helper.hpp"
#include "test_mgmt_group_pg_helper.hpp"
#include "test_rbac_store_pg_helper.hpp"

#include "../test_helpers.hpp"

#include "pg/pg_pool.hpp"

#include <catch2/catch_test_macros.hpp>
#include <httplib.h>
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
        auth_mgr.set_metrics_registry(&metrics);
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, &mgmt, /*tag_store=*/nullptr,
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

TEST_CASE("request read scope: a caller with no session is a refusal, not Unavailable",
          "[pg][outbound_request_visibility]") {
    VisibilityRig rig;
    rig.rbac.set_rbac_enabled(true);
    httplib::Request anonymous;
    CHECK(is_own(rig.resolve(anonymous, "nobody"), "nobody"));
    rig.rbac.set_rbac_enabled(false);
    CHECK(is_own(rig.resolve(anonymous, "nobody"), "nobody"));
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
