/**
 * test_token_admin_authority.cpp -- session synthesis gives an eligible SSO administrator's API
 * token `admin` (#5182): AuthRoutes::synthesize_token_session.
 *
 * Real Postgres throughout (AuthDB, RbacStore, ApiTokenStore and AuditStore on one database, as
 * the server runs them), so every case SKIPs green without YUZU_TEST_POSTGRES_DSN. The sign-in
 * record is written through AuthDB::upsert_sso_identity, the write a sign-in makes.
 */

#include "auth_routes.hpp"

#include "api_token_store.hpp"
#include "approver_assurance.hpp"
#include "audit_store.hpp"
#include "oidc_principal.hpp"
#include "oidc_provider.hpp"
#include "pg/pg_raii.hpp"
#include "rbac_admin_predicate.hpp"
#include "rbac_store.hpp"
#include "request_credential_pin.hpp"
#include "rest_api_v1.hpp"
#include "saml_principal.hpp"
#include "test_auth_db_rbac_pg_template.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <httplib.h>
#include <libpq-fe.h>

#include <ctime>
#include <memory>
#include <shared_mutex>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

constexpr const char* kIssuer = "https://idp.example";
constexpr const char* kGroup = "Yuzu-Admins";
constexpr const char* kMetric = "yuzu_auth_token_admin_authority_total";
constexpr const char* kResults[] = {"admin",         "no_grant",           "no_group_fact",
                                    "unavailable",   "token_unavailable",  "token_not_live",
                                    "token_changed", "lifetime_ineligible"};

int64_t now_secs() {
    return static_cast<int64_t>(std::time(nullptr));
}

struct Rig {
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    yuzu::test::AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    RbacStore rbac{db.pool()};
    ApiTokenStore tokens{db.pool()};
    AuditStore audit{db.pool()};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> ar;
    const std::string alice = oidc::oidc_principal_id(kIssuer, "alice");

    Rig() {
        REQUIRE(rbac.is_open());
        REQUIRE(tokens.is_open());
        REQUIRE(audit.is_open());
        cfg.oidc_issuer = kIssuer;
        cfg.oidc_client_id = "client";
        cfg.oidc_admin_group = kGroup;
        auth_mgr.set_metrics_registry(&metrics);
        auth_mgr.set_auth_db(db.get());
        auth_mgr.set_rbac_store(&rbac);
        ar = make_routes(&rbac, &tokens);
    }

    std::unique_ptr<AuthRoutes> make_routes(RbacStore* r, ApiTokenStore* t) {
        return std::make_unique<AuthRoutes>(cfg, auth_mgr, r, t, &audit,
                                            /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr,
                                            /*analytics_store=*/nullptr, oidc_mu, oidc_provider);
    }

    void sql(const std::string& statement) {
        yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), statement.c_str())};
        REQUIRE(r.ok());
    }

    /// One sign-in's durable write; an empty group is a sign-in that resolved `user`.
    void sign_in(const std::string& principal, const std::string& group = kGroup,
                 const std::string& source = "oidc") {
        REQUIRE(db.get()
                    ->upsert_sso_identity(principal, kIssuer, "sub-" + principal, "Display", source,
                                          group)
                    .has_value());
    }

    void grant(const std::string& principal) {
        REQUIRE(rbac.assign_role({"user", principal, "Administrator"}).has_value());
    }

    /// Signed in as administrator and granted: the two owner-side conditions.
    void enable_alice() {
        sign_in(alice);
        grant(alice);
    }

    std::string mint(const std::string& principal, int64_t lifetime_secs = 86400,
                     const std::string& service = {}, const std::string& tier = {}) {
        auto raw =
            tokens.create_token("authority", principal,
                                lifetime_secs == 0 ? 0 : now_secs() + lifetime_secs, service, tier);
        INFO((raw ? std::string() : raw.error()));
        REQUIRE(raw.has_value());
        return *raw;
    }

    static httplib::Request bearer(const std::string& raw) {
        httplib::Request req;
        req.headers.emplace("Authorization", "Bearer " + raw);
        return req;
    }

    std::optional<auth::Session> resolve(const std::string& raw) {
        return ar->resolve_session(bearer(raw));
    }

    bool is_admin(const std::string& raw) {
        const auto s = resolve(raw);
        REQUIRE(s.has_value());
        return s->role == auth::Role::admin;
    }

    double count(const char* result) {
        return metrics.counter(kMetric, {{"result", result}}).value();
    }

    double total() {
        double sum = 0;
        for (const char* r : kResults)
            sum += count(r);
        return sum;
    }

    /// Resolves once and checks the answer and that exactly `label` moved, by one.
    void expect(const std::string& raw, auth::Role role, const char* label) {
        const double before = count(label);
        const double before_total = total();
        const auto s = resolve(raw);
        REQUIRE(s.has_value());
        CHECK(s->role == role);
        CHECK(count(label) == before + 1);
        CHECK(total() == before_total + 1);
    }

    /// Resolves once and checks `user` with no decision counted: the rule did not apply.
    void expect_not_considered(const std::string& raw) {
        const double before = total();
        const auto s = resolve(raw);
        REQUIRE(s.has_value());
        CHECK(s->role == auth::Role::user);
        CHECK(total() == before);
    }
};

} // namespace

TEST_CASE("token admin authority: every condition is needed", "[pg][auth][token_authority]") {
    Rig r;
    r.sign_in(r.alice);
    const auto token = r.mint(r.alice);
    r.expect(token, auth::Role::user, "no_grant");

    r.grant(r.alice);
    r.expect(token, auth::Role::admin, "admin");

    SECTION("the grant removed between two requests") {
        // In SQL: the store refuses to unassign the last Administrator.
        r.sql("DELETE FROM rbac_store.principal_roles WHERE principal_id = '" + r.alice + "'");
        r.expect(token, auth::Role::user, "no_grant");
    }
    SECTION("the account deactivated") {
        r.sql("UPDATE auth.users SET is_active = FALSE WHERE username = '" + r.alice + "'");
        // The existing role read finds no active account, so the new reads are skipped.
        r.expect_not_considered(token);
    }
    SECTION("a later sign-in that resolved user clears the record") {
        r.sign_in(r.alice, "");
        r.expect(token, auth::Role::user, "no_group_fact");
        r.sign_in(r.alice);
        r.expect(token, auth::Role::admin, "admin");
    }
    SECTION("the record older than the limit") {
        r.sql("UPDATE auth.users SET idp_admin_asserted_at = now() - interval '91 days' "
              "WHERE username = '" +
              r.alice + "'");
        r.expect(token, auth::Role::user, "no_group_fact");
    }
    SECTION("the configured group changed, then changed back") {
        r.cfg.oidc_admin_group = "Other-Admins";
        r.expect(token, auth::Role::user, "no_group_fact");
        r.cfg.oidc_admin_group = kGroup;
        r.expect(token, auth::Role::admin, "admin");
    }
    SECTION("another configured issuer") {
        r.cfg.oidc_issuer = "https://other.example";
        r.expect(token, auth::Role::user, "no_group_fact");
    }
    SECTION("single sign-on not configured") {
        r.cfg.oidc_admin_group.clear();
        r.cfg.oidc_issuer.clear();
        r.expect(token, auth::Role::user, "no_group_fact");
    }
    SECTION("single sign-on turned off by removing the client id alone") {
        r.cfg.oidc_client_id.clear();
        r.expect(token, auth::Role::user, "no_group_fact");
    }
    SECTION("RBAC enforcement on answers the same") {
        REQUIRE(r.rbac.set_rbac_enabled(true).has_value());
        r.expect(token, auth::Role::admin, "admin");
    }
}

TEST_CASE("token admin authority: a token that died is refused at once, not served from the cache",
          "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    const auto id = r.tokens.token_id_of(token);
    r.expect(token, auth::Role::admin, "admin"); // now cached in r.tokens

    ApiTokenStore other{r.db.pool()}; // another replica's store
    SECTION("revoked") {
        REQUIRE(other.revoke_token(id).has_value());
    }
    SECTION("revoked with every token of the principal") {
        REQUIRE(other.revoke_for_principal(r.alice).has_value());
    }
    SECTION("deleted") {
        REQUIRE(other.delete_token(id).has_value());
    }
    SECTION("expired in the durable row") {
        r.sql("UPDATE api_token_store.api_tokens SET expires_at = 1 WHERE token_id = '" + id + "'");
    }
    // The cache still authenticates it, so the refusal is the authoritative read's.
    REQUIRE(r.tokens.validate_token(token).has_value());
    const double before = r.count("token_not_live");
    CHECK_FALSE(r.resolve(token).has_value());
    CHECK(r.count("token_not_live") == before + 1);

    httplib::Response res;
    CHECK_FALSE(r.ar->require_auth(Rig::bearer(token), res));
    CHECK(res.status == 401);
}

TEST_CASE("token admin authority: a rotation predecessor stops at confirm",
          "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto old_token = r.mint(r.alice, 10 * 86400);
    REQUIRE(r.is_admin(old_token));
    auto successor =
        r.tokens.rotate_token(r.tokens.token_id_of(old_token), 86400, now_secs(), r.alice, "", "");
    INFO((successor ? std::string() : successor.error()));
    REQUIRE(successor.has_value());
    CHECK(r.is_admin(*successor));
    ApiTokenStore other{r.db.pool()};
    REQUIRE(
        other.confirm_token_rotation(r.tokens.token_id_of(*successor), *successor, r.alice, "", "")
            .has_value());
    CHECK_FALSE(r.resolve(old_token).has_value());
    CHECK(r.is_admin(*successor));
}

TEST_CASE("token admin authority: a row that changed under the cache is not admin",
          "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    const auto id = r.tokens.token_id_of(token);
    r.expect(token, auth::Role::admin, "admin");

    SECTION("now service-scoped") {
        r.sql("UPDATE api_token_store.api_tokens SET scope_service = 'printers' "
              "WHERE token_id = '" +
              id + "'");
    }
    SECTION("now MCP-tiered") {
        r.sql("UPDATE api_token_store.api_tokens SET mcp_tier = 'readonly' WHERE token_id = '" +
              id + "'");
    }
    SECTION("now longer-lived than the limit") {
        r.sql("UPDATE api_token_store.api_tokens SET lifetime_origin_at = lifetime_origin_at - "
              "200 * 86400 WHERE token_id = '" +
              id + "'");
    }
    SECTION("now another principal's") {
        r.sql("UPDATE api_token_store.api_tokens SET principal_id = 'oidc:x#other' "
              "WHERE token_id = '" +
              id + "'");
    }
    r.expect(token, auth::Role::user, "token_changed");
}

TEST_CASE("token admin authority: the configured limit bounds the age of the sign-in record",
          "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    const auto age = [&](int days) {
        r.sql("UPDATE auth.users SET idp_admin_asserted_at = now() - interval '" +
              std::to_string(days) + " days' WHERE username = '" + r.alice + "'");
    };
    SECTION("a shorter limit than the default") {
        r.cfg.sso_admin_token_max_lifetime_days = 30;
        age(31);
        r.expect(token, auth::Role::user, "no_group_fact");
        age(29);
        r.expect(token, auth::Role::admin, "admin");
    }
    SECTION("a longer limit than the default") {
        r.cfg.sso_admin_token_max_lifetime_days = 365;
        age(100);
        r.expect(token, auth::Role::admin, "admin");
    }
}

TEST_CASE("token admin authority: which tokens the rule covers", "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();

    SECTION("service-scoped") {
        r.expect_not_considered(r.mint(r.alice, 86400, "printers"));
    }
    SECTION("MCP tier") {
        r.expect_not_considered(r.mint(r.alice, 86400, "", "readonly"));
    }
    SECTION("a local user with the grant") {
        REQUIRE(
            r.auth_mgr.upsert_user("local_user", "correct-horse-battery-staple", auth::Role::user));
        r.grant("local_user");
        r.expect_not_considered(r.mint("local_user"));
    }
    SECTION("a SAML account with the grant and a stored group") {
        const auto saml = saml::saml_principal_id(kIssuer, "bob");
        r.sign_in(saml, "", "saml");
        r.sql("UPDATE auth.users SET idp_admin_group = 'Yuzu-Admins', "
              "idp_admin_asserted_at = now() WHERE username = '" +
              saml + "'");
        r.grant(saml);
        r.expect_not_considered(r.mint(saml));
    }
    SECTION("an account that is already admin stays admin, grant or no grant") {
        const auto root = oidc::oidc_principal_id(kIssuer, "root");
        r.sign_in(root, "");
        r.sql("UPDATE auth.users SET role = 'admin' WHERE username = '" + root + "'");
        const double before = r.total();
        CHECK(r.is_admin(r.mint(root)));
        CHECK(r.total() == before);
    }
    SECTION("lifetime") {
        r.expect(r.mint(r.alice, 89 * 86400), auth::Role::admin, "admin");
        r.expect(r.mint(r.alice, 91 * 86400), auth::Role::user, "lifetime_ineligible");
        const auto never = r.mint(r.alice, 0);
        r.expect(never, auth::Role::user, "lifetime_ineligible");
        r.cfg.sso_admin_token_max_lifetime_days = 0; // no limit
        r.expect(never, auth::Role::admin, "admin");
        // With no limit the sign-in record still ages out at 90 days.
        r.sql("UPDATE auth.users SET idp_admin_asserted_at = now() - interval '91 days' "
              "WHERE username = '" +
              r.alice + "'");
        r.expect(never, auth::Role::user, "no_group_fact");
    }
    SECTION("authority switched off") {
        const auto token = r.mint(r.alice);
        r.expect(token, auth::Role::admin, "admin");
        r.cfg.sso_admin_token_max_lifetime_days = -1;
        r.expect(token, auth::Role::user, "lifetime_ineligible");
        r.expect(r.mint(r.alice, 0), auth::Role::user, "lifetime_ineligible");
    }
}

TEST_CASE("token admin authority: an unanswered read leaves user", "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    r.expect(token, auth::Role::admin, "admin");

    SECTION("no RBAC store") {
        r.ar = r.make_routes(nullptr, &r.tokens);
        r.expect(token, auth::Role::user, "unavailable");
    }
    SECTION("the grant read fails") {
        r.sql("ALTER TABLE rbac_store.principal_roles RENAME TO principal_roles_gone");
        r.expect(token, auth::Role::user, "unavailable");
    }
    SECTION("the token row read fails") {
        r.sql("ALTER TABLE api_token_store.api_tokens RENAME TO api_tokens_gone");
        r.expect(token, auth::Role::user, "token_unavailable"); // authenticated from the cache
    }
    SECTION("the legacy role read fails") {
        r.sql("ALTER TABLE auth.users RENAME TO users_gone");
        r.expect(token, auth::Role::user, "unavailable");
    }
}

TEST_CASE("token admin authority: the audit row names the role the request was admitted with",
          "[pg][auth][token_authority]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    const auto req = Rig::bearer(token);
    const request_pin::RequestScope scope;
    httplib::Response res;
    const auto admitted = r.ar->require_auth(req, res);
    REQUIRE(admitted.has_value());
    REQUIRE(admitted->role == auth::Role::admin);
    // The grant goes while the handler runs, so a fresh resolution answers `user`.
    r.sql("DELETE FROM rbac_store.principal_roles WHERE principal_id = '" + r.alice + "'");
    CHECK(r.ar->make_audit_event(req, "test.action", "ok").principal_role == "admin");
}

TEST_CASE("token admin authority: the label set is closed and seeded; a stream recheck counts "
          "nothing",
          "[pg][auth][token_authority]") {
    Rig r;
    const auto text = r.metrics.serialize();
    std::size_t series = 0;
    for (auto at = text.find(std::string(kMetric) + "{"); at != std::string::npos;
         at = text.find(std::string(kMetric) + "{", at + 1))
        ++series;
    CHECK(series == std::size(kResults));
    for (const char* result : kResults)
        CHECK(text.find(std::string(kMetric) + "{result=\"" + result + "\"} 0") !=
              std::string::npos);

    r.enable_alice();
    const auto raw = r.mint(r.alice);
    const auto row = r.tokens.validate_token(raw);
    REQUIRE(row.has_value());
    auto session = r.ar->synthesize_token_session(*row, /*count_role_cap=*/false);
    REQUIRE(session.has_value());
    CHECK(session->role == auth::Role::admin);
    REQUIRE(r.tokens.revoke_token(row->token_id).has_value());
    CHECK_FALSE(r.ar->synthesize_token_session(*row, /*count_role_cap=*/false).has_value());
    CHECK(r.total() == 0);
}

// The reach of a token that resolves `admin`, beside the same owner shape without the sign-in
// record (grant only, so the token stays `user`), with RBAC enforcement off and on. With
// enforcement on the gates read the role grant, not the session role, so the two differ only
// where the session role is read directly (`require_admin`, and what derives from
// `effective_role`, such as dispatch without an approval ticket).
TEST_CASE("token admin authority: what an administrator's token reaches",
          "[pg][auth][token_authority][reach]") {
    Rig r;
    r.enable_alice();
    const auto bob = oidc::oidc_principal_id(kIssuer, "bob");
    r.sign_in(bob, "");
    r.grant(bob);
    const auto admin_token = r.mint(r.alice);
    const auto user_token = r.mint(bob);

    const bool enforced = GENERATE(false, true);
    CAPTURE(enforced);
    if (enforced)
        REQUIRE(r.rbac.set_rbac_enabled(true).has_value());

    for (const bool admin : {true, false}) {
        CAPTURE(admin);
        const auto req = Rig::bearer(admin ? admin_token : user_token);
        const auto session = r.ar->resolve_session(req);
        REQUIRE(session.has_value());
        CHECK(auth::effective_role(*session) == (admin ? auth::Role::admin : auth::Role::user));

        {
            httplib::Response res;
            CHECK(r.ar->require_admin(req, res) == admin);
            if (!admin)
                CHECK(res.status == 403);
        }
        // A write, and two reads the topology floor keeps for administrators when RBAC is off.
        const std::pair<const char*, const char*> pairs[] = {
            {"UserManagement", "Write"}, {"AuditLog", "Read"}, {"Forensics", "Read"}};
        for (const auto& [type, op] : pairs) {
            CAPTURE(type, op);
            httplib::Response res;
            CHECK(r.ar->require_permission(req, res, type, op) == (admin || enforced));
        }
        {
            // The per-device gate the app-usage read sits behind.
            httplib::Response res;
            CHECK(r.ar->require_scoped_permission(req, res, "Forensics", "Read", "agent-1") ==
                  (admin || enforced));
        }

        // Role administration does not read the session role: denied for both with
        // enforcement off (it re-reads the account, whose stored role is `user`), open
        // to any grant holder's plain token with it on.
        for (const auto surface : {RbacAdminSurface::kRest, RbacAdminSurface::kMcp})
            CHECK(is_rbac_administrator(*session, r.db.get(), &r.rbac, surface) ==
                  (enforced ? RbacAdminGate::kAdmin : RbacAdminGate::kDenied));

        // Never an approver, whatever the role.
        CHECK(approval::check_approver_class(*session) ==
              approval::ApproverRefusal::kNonInteractiveSession);
    }
}

TEST_CASE("token admin authority: the password routes refuse an administrator's token",
          "[pg][auth][token_authority][reach]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);
    const bool enforced = GENERATE(false, true);
    CAPTURE(enforced);
    if (enforced)
        REQUIRE(r.rbac.set_rbac_enabled(true).has_value());
    REQUIRE(r.is_admin(token));

    yuzu::server::test::TestRouteSink sink;
    RestApiV1 api;
    api.set_password_change_deps(RestApiV1::PasswordChangeDeps{
        &r.auth_mgr, r.ar->password_change_verify_fn(),
        [](const httplib::Request&, const std::string&, const std::string&, const std::string&,
           const std::string&, const std::string&, const std::string&,
           const std::string&) { return true; },
        std::string{},
        [&r](const httplib::Request& req, const std::string& principal,
             const std::string& principal_role, const std::string& target_type,
             const std::string& target_id) {
            return r.ar->make_audit_event_for_principal(req, {}, {}, principal, principal_role,
                                                        target_type, target_id);
        }});
    auto auth_fn = [&r](const httplib::Request& req, httplib::Response& res) {
        return r.ar->require_auth(req, res);
    };
    auto perm_fn = [&r](const httplib::Request& req, httplib::Response& res,
                        const std::string& type, const std::string& op) {
        return r.ar->require_permission(req, res, type, op);
    };
    auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&) { return true; };
    api.register_routes(sink, auth_fn, perm_fn, audit_fn, &r.rbac,
                        /*mgmt_store=*/nullptr, &r.tokens,
                        /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                        /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                        /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                        /*tag_store=*/nullptr, &r.audit);
    sink.default_headers["Authorization"] = "Bearer " + token;

    for (const char* path : {"/api/v1/users/me/password", "/api/v1/users/someone/password"}) {
        CAPTURE(path);
        auto res = sink.Post(path, R"({"new_password":"correct-horse-battery-staple"})");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("interactive dashboard session") != std::string::npos);
    }
}

// What one request with an administrator's token costs in the two added reads. Each synthesis
// that answers `admin` makes exactly one grant read and one token row read, so the reads are
// twice the movement of the `admin` label. The server also resolves the session outside the
// handler: once in pre-routing for every request, and once more in the MFA step-up stage for a
// route in its table (bearer callers are exempt from step-up, not from that resolution). The
// test sink runs neither, so each is reproduced here by one `resolve_session`.
TEST_CASE("token admin authority: reads per request on three routes",
          "[pg][auth][token_authority][cost]") {
    Rig r;
    r.enable_alice();
    const auto token = r.mint(r.alice);

    yuzu::server::test::TestRouteSink sink;
    RestApiV1 api;
    auto auth_fn = [&r](const httplib::Request& req, httplib::Response& res) {
        return r.ar->require_auth(req, res);
    };
    auto perm_fn = [&r](const httplib::Request& req, httplib::Response& res,
                        const std::string& type, const std::string& op) {
        return r.ar->require_permission(req, res, type, op);
    };
    auto audit_fn = [&r](const httplib::Request& req, const std::string& action,
                         const std::string& result, const std::string& type, const std::string& id,
                         const std::string& detail) {
        return r.ar->audit_log(req, action, result, type, id, detail);
    };
    api.register_routes(sink, auth_fn, perm_fn, audit_fn, &r.rbac,
                        /*mgmt_store=*/nullptr, &r.tokens,
                        /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                        /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                        /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                        /*tag_store=*/nullptr, &r.audit);
    // The shape of an admin-only mutating route: the gate, then one audit row.
    sink.Post("/admin-only", [&r](const httplib::Request& req, httplib::Response& res) {
        if (!r.ar->require_admin(req, res))
            return;
        (void)r.ar->audit_log(req, "test.admin_action", "success", "", "", "");
        res.status = 200;
    });
    sink.default_headers["Authorization"] = "Bearer " + token;

    const auto reads = [&](int outside_handler, auto&& request) {
        const double before = r.count("admin");
        for (int i = 0; i < outside_handler; ++i)
            REQUIRE(r.resolve(token).has_value());
        request();
        return static_cast<int>(2 * (r.count("admin") - before));
    };

    const int admin_route = reads(2, [&] {
        auto res = sink.Post("/admin-only", "{}");
        REQUIRE(res);
        REQUIRE(res->status == 200);
    });
    const int write_route = reads(2, [&] {
        auto res = sink.Post("/api/v1/tokens", R"({"name":"child","expires_at":)" +
                                                   std::to_string(now_secs() + 3600) + "}");
        REQUIRE(res);
        INFO(res->body);
        REQUIRE(res->status == 201);
    });
    const int read_route = reads(1, [&] {
        auto res = sink.Get("/api/v1/tokens");
        REQUIRE(res);
        REQUIRE(res->status == 200);
    });
    WARN("authority reads per request: require_admin=" << admin_route
                                                       << " POST /api/v1/tokens=" << write_route
                                                       << " GET /api/v1/tokens=" << read_route);
    // Measured values, pinned so a change in the cost is seen.
    CHECK(admin_route == 8);
    CHECK(write_route == 10);
    CHECK(read_route == 6);
}
