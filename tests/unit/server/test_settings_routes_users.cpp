/**
 * test_settings_routes_users.cpp — HTTP-level tests for the Users section of
 * the Settings page, covering the self-deletion lockout guard added for
 * issues #397 and #403, the sibling self-demotion guard added in the Gate 4
 * ca-B1 hardening round, and the SOC 2 CC7.2 audit chain (CO-1).
 *
 * The bugs:
 *  - #397 (handler): DELETE /api/settings/users/:name did not reject self-
 *    targeted deletes. Confirming the hx-confirm dialog dropped the only
 *    usable credential on the running server.
 *  - #403 (UI): Settings > Users rendered a Remove button next to the
 *    operator's own row.
 *  - ca-B1 (sibling, found in governance Gate 4): POST /api/settings/users
 *    let an admin demote themselves to role=user — the same lockout class
 *    via a different route. Closed in the same hardening round.
 *  - CO-1 (compliance, found in governance Gate 6): the rejected and
 *    successful user lifecycle ops did not emit audit_fn_ events, breaking
 *    SOC 2 CC7.2 evidence chain. Closed in the hardening round.
 *
 * Pattern: register SettingsRoutes against an in-process TestRouteSink
 * and dispatch synthesized httplib::Request objects through the captured
 * handlers. The audit_fn mock captures every call into a vector so tests
 * can assert the SOC 2 evidence chain is intact on each guarded path.
 *
 * Why in-process and not a real httplib::Server: the prior fixture spun
 * up a listening server behind a std::thread acceptor, which crashes
 * deterministically under TSan with no TSan report (#438).
 */

#include "rbac_store.hpp"
#include "settings_routes.hpp"

#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "management_group_store.hpp"
#include "oidc_principal.hpp"
#include "oidc_provider.hpp"
#include "runtime_config_store.hpp"
#include "secure_random.hpp"
#include "session_store.hpp"
#include "tag_store.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp" // clone already carries the rbac_store schema
#include "test_principal_lock_gate.hpp"
#include "test_route_sink.hpp"
#include "test_token_issuance_fault.hpp"
#include "update_registry.hpp"
#include "../test_helpers.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/auto_approve.hpp>
#include <yuzu/server/scim_store.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>

#include <ctime>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using yuzu::server::auth::SessionTouch;

namespace fs = std::filesystem;
using namespace yuzu::server;

namespace {

/// Shim: callers below pass a "prefix" string; route through the canonical
/// helper in tests/unit/test_helpers.hpp so we don't recreate the
/// hash<thread::id>+chrono+getpid pattern that drove flake #473.
static fs::path unique_temp_path(const std::string& prefix) {
    return yuzu::test::unique_temp_path(prefix + "-");
}

/// RAII wrapper around a temp directory. Constructing it creates the
/// directory; destruction removes it. Declared as the FIRST member of the
/// harness so that even if a later REQUIRE inside the harness constructor
/// throws (port allocation, server bind, etc.) the directory is still
/// cleaned up — fully-constructed members of a partially-constructed object
/// have their destructors invoked, but the object's own destructor does
/// not. Governance Gate 3 qe-B1.
struct TmpDirGuard {
    fs::path path;
    explicit TmpDirGuard(fs::path p) : path(std::move(p)) {
        fs::create_directories(path);
    }
    ~TmpDirGuard() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TmpDirGuard(const TmpDirGuard&) = delete;
    TmpDirGuard& operator=(const TmpDirGuard&) = delete;
};

/// Single audit call captured by the mock audit_fn.
struct AuditCall {
    std::string action;
    std::string result;
    std::string target_type;
    std::string target_id;
    std::string detail;
};

/// Harness that stands up a real httplib::Server with SettingsRoutes bound
/// to an AuthManager seeded with two accounts ("admin" + "bob"). The mock
/// auth/admin callbacks read `session_user` / `session_role` so individual
/// tests can switch perspective between calls without rebuilding the server.
/// The mock audit_fn appends every call into `audit_calls` so tests can
/// verify the SOC 2 evidence chain (CO-1).
struct SettingsRoutesHarness {
    // tmp must come first — its destructor handles cleanup if any of the
    // REQUIREs in the constructor body throw.
    TmpDirGuard tmp;
    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    SettingsRoutes routes;

    yuzu::server::test::TestRouteSink sink;

    // Mock session state — the auth_fn / admin_fn closures read this so
    // tests can act as different principals against the same harness.
    std::string session_user;
    auth::Role session_role{auth::Role::admin};
    bool elevated{false};

    // Audit capture — each audit_fn_ call from the routes layer appends an
    // entry. Tests assert on this to verify CC7.2 evidence emission.
    std::vector<AuditCall> audit_calls;
    // The audit-first `attempted` rows (the bool-returning hook) and a switch that makes that
    // write fail. A token caller is exempt from the same-site gate; the cross-site cases set a
    // cookie source ("local") and Origin/Host headers explicitly.
    std::vector<AuditCall> attempts;
    bool attempt_audit_ok{true};
    bool outcome_audit_ok{true}; // the post-change success row (bool hook)
    std::string session_source{"api_token"};

    SettingsRoutesHarness() : tmp(unique_temp_path("settings-routes-users")) {
        cfg.auth_config_path = tmp.path / "auth.cfg";
        auth_mgr.load_config(cfg.auth_config_path);
        REQUIRE(auth_mgr.upsert_user("admin", "adminpassword1", auth::Role::admin));
        REQUIRE(auth_mgr.upsert_user("bob", "bobpassword12", auth::Role::user));

        auto auth_fn =
            [this](const httplib::Request&, httplib::Response&)
            -> std::optional<auth::Session> {
            if (session_user.empty())
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = session_role;
            s.auth_source = session_source;
            return s;
        };

        auto admin_fn = [this](const httplib::Request&, httplib::Response& res) {
            // `elevated` models a JIT-elevated `user` session: require_admin admits it through
            // effective_role while the session's own durable role stays `user`.
            if (session_user.empty() || (session_role != auth::Role::admin && !elevated)) {
                res.status = 403;
                return false;
            }
            return true;
        };

        auto perm_fn = [](const httplib::Request&, httplib::Response&,
                          const std::string&, const std::string&) {
            return true;
        };

        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return true;
        };

        auto audit_read_fn = [this](const httplib::Request&, const std::string& action,
                                    const std::string& result, const std::string& target_type,
                                    const std::string& target_id,
                                    const std::string& detail) -> bool {
            const bool attempted = result == "attempted";
            if (attempted ? !attempt_audit_ok : !outcome_audit_ok)
                return false;
            (attempted ? attempts : audit_calls)
                .push_back({action, result, target_type, target_id, detail});
            return true;
        };
        auto gateway_count_fn = []() -> std::size_t { return 0; };
        auto agents_json_fn = []() -> std::string { return "[]"; };

        routes.register_routes(sink, auth_fn, admin_fn, perm_fn, audit_fn,
                               cfg, auth_mgr, auto_approve,
                               /*api_token_store=*/nullptr,
                               /*mgmt_group_store=*/nullptr,
                               /*tag_store=*/nullptr,
                               /*update_registry=*/nullptr,
                               /*runtime_config_store=*/nullptr,
                               /*audit_store=*/nullptr,
                               /*gateway_enabled=*/false,
                               gateway_count_fn, agents_json_fn,
                               oidc_mu, oidc_provider, /*metrics_registry=*/nullptr,
                               /*step_up_fn=*/{}, audit_read_fn);
    }
    // No destructor — TmpDirGuard cleans the temp dir on its own; nothing
    // else owns OS resources. The previous fixture had to stop() the
    // httplib::Server and join the acceptor thread; both are gone (#438).

    /// Dispatch a request through the registered routes. Returns
    /// std::unique_ptr<httplib::Response> so existing test sites that
    /// access res->status / res->body / res->get_header_value(...) keep
    /// working unchanged.
    auto Get(const std::string& path) { return sink.Get(path); }
    auto Delete(const std::string& path) { return sink.Delete(path); }
    auto Post(const std::string& path, const std::string& body,
              const std::string& ct = "application/json") {
        return sink.Post(path, body, ct);
    }
    auto Put(const std::string& path, const std::string& body,
             const std::string& ct = "application/json") {
        return sink.Put(path, body, ct);
    }

    /// True if `auth_mgr` currently lists a user with the given name.
    bool has_user(std::string_view name) const {
        for (const auto& u : auth_mgr.list_users()) {
            if (u.username == name)
                return true;
        }
        return false;
    }

    /// Current role of `name`, or std::nullopt if no such user.
    std::optional<auth::Role> role_of(std::string_view name) const {
        for (const auto& u : auth_mgr.list_users()) {
            if (u.username == name)
                return u.role;
        }
        return std::nullopt;
    }

    /// True if any captured audit call matches all four fields.
    bool has_audit(std::string_view action, std::string_view result,
                   std::string_view target_type, std::string_view target_id) const {
        for (const auto& a : audit_calls) {
            if (a.action == action && a.result == result &&
                a.target_type == target_type && a.target_id == target_id)
                return true;
        }
        return false;
    }
};

// Exact toast payloads — must stay in sync with settings_routes.cpp,
// docs/user-manual/server-admin.md, and the CHANGELOG entries.
constexpr std::string_view kSelfDeleteToast =
    R"({"showToast":{"message":"Cannot delete your own account","level":"error"}})";
constexpr std::string_view kSelfDemoteToast =
    R"({"showToast":{"message":"Cannot change your own role","level":"error"}})";
constexpr std::string_view kDuplicateUsernameToast =
    R"({"showToast":{"message":"Username already exists","level":"error"}})";
constexpr std::string_view kShortPasswordToast =
    R"({"showToast":{"message":"Password must be at least 12 bytes","level":"error"}})";

} // namespace

// ── ADR-2001 Task 3: dashboard DELETE deprovision revoke ────────────────────
//
// `SettingsRoutesHarness` above is config-file-only (no AuthDB/ScimStore/
// ApiTokenStore) — the pre-existing shape this file predates, and DELETE's
// null-`api_token_store_` path (settings_routes.cpp) FAILS CLOSED (503,
// governance Gate 7 BLOCKING fix, UP-7) rather than skip-and-proceed, so any
// assertion that a delete actually SUCCEEDS needs the REAL PG-backed stores.
// Declared here (ahead of the plain-harness test cases below) so both the
// "admin can delete other users" / "unknown user" cases further down and the
// dedicated credential-revoke assertions at the end of this file can use it.

namespace {

/// PG-gated SettingsRoutes harness wiring a real AuthDB (yuzu::test::
/// AuthDbPg) + ScimStore + ApiTokenStore sharing one PgPool — the same
/// "one PgPool, independent connections" pattern test_scim_routes.cpp's
/// Fixture uses — so the ADR-2001 credentials-first revoke actually runs
/// (SettingsRoutesHarness above passes `api_token_store=nullptr`, which
/// deliberately fails closed on delete). Local to these ADR-2001 cases only.
struct SettingsAdr2001Harness {
    yuzu::test::AuthDbPg auth_db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    // #4966: the last-Administrator guard AuthManager::remove_user/update_role now require (fail
    // closed without it), built on the same pool: the production composition.
    std::unique_ptr<yuzu::server::RbacStore> rbac_guard;
    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<ScimStore> scim_store;
    std::unique_ptr<ApiTokenStore> token_store;
    // Wired only on request (`SettingsAdr2001Harness{true}`): the HTMX token-create arms audit
    // straight into the AuditStore, not through audit_fn, so a case that reads those rows needs one.
    std::unique_ptr<AuditStore> audit_store;
    SettingsRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    // #4966: wired so the last-Administrator refusal counter is observable.
    yuzu::MetricsRegistry metrics;

    // #4966: a durable SessionStore, wired only on request, so a case can make the post-commit
    // durable session wipe genuinely fail (`wipe_fault.arm()`). RAII-restored; detached from
    // `auth_mgr` in the destructor.
    std::unique_ptr<yuzu::server::SessionStore> session_store;
    yuzu::test::SessionWipeFault wipe_fault{auth_db.pool()};

    std::string session_user{"admin"};
    auth::Role session_role{auth::Role::admin};
    bool elevated{false};
    std::vector<AuditCall> audit_calls;
    // The audit-first `attempted` rows (the bool-returning hook) and a switch that makes that
    // write fail. A token caller is exempt from the same-site gate; the cross-site cases set a
    // cookie source ("local") and Origin/Host headers explicitly.
    std::vector<AuditCall> attempts;
    bool attempt_audit_ok{true};
    bool outcome_audit_ok{true}; // the post-change success row (bool hook)
    std::string session_source{"api_token"};
    // Token issuance hardening: a token-authenticated session carries the calling token's own id,
    // and the store re-reads that row before it mints. `use_live_bearer()` mints a real bearer for
    // the session principal and points the session at it; `bearer_rows` is how many rows that adds
    // to the store (so a count assertion states "the minted ones" as size() - bearer_rows).
    std::string session_api_token_id;
    std::size_t bearer_rows{0};
    // The MFA step-up gate: records every action label it is asked about and, while
    // `step_up_refuse` is set, refuses like a session without fresh MFA proof.
    bool step_up_refuse{false};
    bool step_up_plain_body{false}; // refuse with a non-envelope body
    std::vector<std::string> step_up_labels;

    ~SettingsAdr2001Harness() {
        wipe_fault.repair();
        auth_mgr.set_session_store(nullptr);
        session_store.reset();
    }
    SettingsAdr2001Harness(const SettingsAdr2001Harness&) = delete;
    SettingsAdr2001Harness& operator=(const SettingsAdr2001Harness&) = delete;

    void use_live_bearer() {
        const auto exp = static_cast<int64_t>(std::time(nullptr)) + 3600;
        REQUIRE(token_store->create_token("session-bearer", session_user, exp).has_value());
        const auto rows = token_store->list_tokens(session_user);
        REQUIRE(rows.has_value());
        for (const auto& t : *rows)
            if (t.name == "session-bearer")
                session_api_token_id = t.token_id;
        REQUIRE_FALSE(session_api_token_id.empty());
        bearer_rows = 1;
    }

    void use_session_store() {
        session_store = std::make_unique<yuzu::server::SessionStore>(auth_db.pool());
        REQUIRE(session_store->is_open());
        auth_mgr.set_session_store(session_store.get());
    }

    explicit SettingsAdr2001Harness(bool with_audit_store = false) {
        auth_mgr.set_auth_db(auth_db.get());
        rbac_guard = std::make_unique<yuzu::server::RbacStore>(auth_db.pool());
        REQUIRE(rbac_guard->is_open());
        auth_mgr.set_rbac_store(rbac_guard.get());
        REQUIRE(auth_mgr.upsert_user("admin", "adminpassword1", auth::Role::admin));
        REQUIRE(auth_mgr.upsert_user("bob", "bobpassword12", auth::Role::user));

        scim_store = std::make_unique<ScimStore>(auth_db.pool());
        REQUIRE(scim_store->is_open());
        token_store = std::make_unique<ApiTokenStore>(auth_db.pool());
        REQUIRE(token_store->is_open());
        routes.set_scim_store(scim_store.get());
        if (with_audit_store) {
            audit_store = std::make_unique<AuditStore>(auth_db.pool());
            REQUIRE(audit_store->is_open());
        }

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            if (session_user.empty())
                return std::nullopt;
            auth::Session s;
            s.username = session_user;
            s.role = session_role;
            s.auth_source = session_source;
            s.api_token_id = session_api_token_id;
            return s;
        };
        auto admin_fn = [this](const httplib::Request&, httplib::Response& res) {
            // `elevated` models a JIT-elevated `user` session: require_admin admits it through
            // effective_role while the session's own durable role stays `user`.
            if (session_user.empty() || (session_role != auth::Role::admin && !elevated)) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) { return true; };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return true;
        };
        auto audit_read_fn = [this](const httplib::Request&, const std::string& action,
                                    const std::string& result, const std::string& target_type,
                                    const std::string& target_id,
                                    const std::string& detail) -> bool {
            const bool attempted = result == "attempted";
            if (attempted ? !attempt_audit_ok : !outcome_audit_ok)
                return false;
            (attempted ? attempts : audit_calls)
                .push_back({action, result, target_type, target_id, detail});
            return true;
        };
        auto gateway_count_fn = []() -> std::size_t { return 0; };
        auto agents_json_fn = []() -> std::string { return "[]"; };

        auto step_up_fn = [this](const httplib::Request&, httplib::Response& res,
                                 const auth::Session&, const std::string& label) -> bool {
            step_up_labels.push_back(label);
            if (step_up_refuse) {
                res.status = 403;
                res.set_content(
                    step_up_plain_body
                        ? std::string("not json")
                        : std::string(
                              R"({"error":{"code":403,"message":"MFA step-up refused for test"}})"),
                    "application/json");
                return false;
            }
            return true;
        };

        routes.register_routes(sink, auth_fn, admin_fn, perm_fn, audit_fn, cfg, auth_mgr,
                               auto_approve, token_store.get(),
                               /*mgmt_group_store=*/nullptr,
                               /*tag_store=*/nullptr,
                               /*update_registry=*/nullptr,
                               /*runtime_config_store=*/nullptr, audit_store.get(),
                               /*gateway_enabled=*/false, gateway_count_fn, agents_json_fn,
                               oidc_mu, oidc_provider, &metrics, step_up_fn, audit_read_fn);
    }

    auto delete_user(const std::string& username) {
        return sink.Delete("/api/settings/users/" + username);
    }
    auto set_role(const std::string& username, const std::string& role) {
        return sink.Post("/api/settings/users/" + username + "/role",
                         R"({"role":")" + role + R"("})", "application/json");
    }
    double refused_dashboard() {
        return metrics
            .counter("yuzu_server_rbac_last_admin_guard_refused_total",
                     {{"transport", "dashboard"}})
            .value();
    }

    /// The detail of the (single) audit call matching action+result for `target`, or "<none>".
    std::string audit_detail(std::string_view action, std::string_view result,
                             std::string_view target) const {
        for (const auto& a : audit_calls)
            if (a.action == action && a.result == result && a.target_id == target)
                return a.detail;
        return "<none>";
    }

    /// True if any captured audit call matches all four fields — mirrors
    /// `SettingsRoutesHarness::has_audit` above.
    bool has_audit(std::string_view action, std::string_view result,
                   std::string_view target_type, std::string_view target_id) const {
        for (const auto& a : audit_calls) {
            if (a.action == action && a.result == result &&
                a.target_type == target_type && a.target_id == target_id)
                return true;
        }
        return false;
    }
};

} // namespace

// ── Self-deletion guard — handler side (#397) ────────────────────────────────

TEST_CASE("SettingsRoutes DELETE /api/settings/users: admin cannot delete self",
          "[settings][users][self-delete]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Delete("/api/settings/users/admin");
    REQUIRE(res);
    CHECK(res->status == 403);
    // Full-payload assertion: a substring match would tolerate a regression
    // that drops the level field or injects an extra key.
    CHECK(res->get_header_value("HX-Trigger") == kSelfDeleteToast);
    CHECK(h.has_user("admin"));
    // SOC 2 CC7.2 evidence emission — denied destructive ops must reach
    // audit_store, not just spdlog (governance Gate 6 CO-1).
    CHECK(h.has_audit("user.delete", "denied", "User", "admin"));
}

TEST_CASE("SettingsRoutes POST role: a JIT-elevated user cannot change an account role",
          "[settings][users][elevation]") {
    SettingsRoutesHarness h;
    h.session_user = "mallory";
    h.session_role = auth::Role::user; // durable role
    h.elevated = true;                 // admitted by admin_fn through the elevation
    auto res = h.Post("/api/settings/users/bob/role", R"({"role":"admin"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
    CHECK(h.audit_calls.back().detail == "elevated_session_role_change_blocked");
    CHECK(h.auth_mgr.get_user_role("bob") == auth::Role::user); // unchanged
}

TEST_CASE("SettingsRoutes POST role: a JIT-elevated user cannot mint a standing admin; "
          "an administrator still can",
          "[pg][settings][users][elevation]") {
    SettingsAdr2001Harness h;
    h.session_user = "mallory";
    h.session_role = auth::Role::user;
    h.elevated = true;
    auto res = h.set_role("bob", "admin");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.audit_detail("user.role_change", "denied", "bob") ==
          "elevated_session_role_change_blocked");
    CHECK(h.auth_mgr.get_user_role("bob") == auth::Role::user); // unchanged
    // The same call from a session whose own role is admin still works.
    h.session_user = "admin";
    h.session_role = auth::Role::admin;
    h.elevated = false;
    res = h.set_role("bob", "admin");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.auth_mgr.get_user_role("bob") == auth::Role::admin);
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: admin can delete other users",
          "[pg][settings][users]") {
    // Governance Gate 7 BLOCKING fix (UP-7): a null ApiTokenStore now fails
    // CLOSED (503), so a plain `SettingsRoutesHarness` (which wires
    // `api_token_store=nullptr`) can no longer exercise a successful
    // delete — this needs the PG-backed harness so the credentials-first
    // revoke actually runs and the delete completes.
    SettingsAdr2001Harness h;
    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
    // Successful destructive op also requires an audit entry (CO-1).
    CHECK(h.has_audit("user.delete", "success", "User", "bob"));
}

TEST_CASE("SettingsRoutes POST /api/settings/users: re-creating a removed username is refused "
          "honestly, not as a weak password",
          "[pg][settings][users]") {
    SettingsAdr2001Harness h;
    REQUIRE(h.delete_user("bob")->status == 200);
    h.audit_calls.clear();

    // A policy-valid password: the store (not the policy) refuses, because the removed account's
    // row still holds the name.
    auto res = h.sink.Post("/api/settings/users", "username=bob&password=anotherpassword1",
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("removed account") != std::string::npos);
    CHECK(res->body.find("at least") == std::string::npos);
    CHECK(res->body.find("anotherpassword1") == std::string::npos); // never echoed
    CHECK(res->get_header_value("HX-Trigger").find("anotherpassword1") == std::string::npos);
    CHECK(h.audit_detail("user.create", "denied", "bob") == "create_refused");
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());

    // A genuinely short password is still the weak-password answer.
    res = h.sink.Post("/api/settings/users", "username=carol&password=short",
                      "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("at least") != std::string::npos);
    CHECK(h.audit_detail("user.create", "denied", "carol") == "weak_password");
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: a null ApiTokenStore fails CLOSED "
         "(503) rather than skip-and-proceed — MUTATION-CHECK target, see the comment below",
         "[settings][users][adr2001][failclosed]") {
    // SettingsRoutesHarness deliberately wires api_token_store=nullptr
    // (config-file-only, no PG) — governance Gate 7 BLOCKING fix (UP-7):
    // this null branch used to spdlog::warn and proceed straight to
    // remove_user, silently skipping the credentials-first revoke. It must
    // now refuse instead, mirroring the SCIM seam's
    // `api_token_store_unavailable` fail-closed branch.
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Delete("/api/settings/users/bob");
    REQUIRE(res);
    CHECK(res->status == 503);
    // MUTATION-CHECK (manually verified during development): reverting the
    // null-`api_token_store_` branch in settings_routes.cpp back to
    // spdlog::warn-and-proceed makes this assertion fail — bob is deleted
    // (has_user returns false) and the response is 200, not 503.
    CHECK(h.has_user("bob"));
    CHECK(h.has_audit("user.delete", "failure", "User", "bob"));
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: non-admin session rejected",
          "[settings][users]") {
    SettingsRoutesHarness h;
    h.session_user = "bob";
    h.session_role = auth::Role::user;

    auto res = h.Delete("/api/settings/users/admin");
    REQUIRE(res);
    // admin_fn_ rejects with 403 before the self-delete guard is even reached.
    CHECK(res->status == 403);
    CHECK(h.has_user("admin"));
    // No audit emission expected — the request never reached the handler
    // body, so no user-level audit event should be recorded.
    CHECK_FALSE(h.has_audit("user.delete", "denied", "User", "admin"));
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: unauthenticated session rejected",
          "[settings][users][auth]") {
    SettingsRoutesHarness h;
    // Empty session_user → mock auth_fn returns nullopt and admin_fn
    // returns false; admin_fn_ gate fires before either of the handler's
    // own defensive branches. Verifies the unauthenticated path does not
    // accidentally permit a destructive op (governance Gate 3 qe-S3).
    h.session_user = "";

    auto res = h.Delete("/api/settings/users/admin");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.has_user("admin"));
    CHECK(h.audit_calls.empty());
}

// ── Self-demotion guard — POST upsert sibling (ca-B1) ────────────────────────

TEST_CASE("SettingsRoutes POST /api/settings/users: role parameter ignored on create",
          "[settings][users][c1-fix]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // C1 FIX: The role parameter is IGNORED on user creation. New users are
    // always created as 'user' role regardless of what the form sends.
    // Role changes must go through the dedicated POST /api/settings/users/:username/role endpoint.
    auto res = h.Post("/api/settings/users",
                        "username=newadmin&password=newadminpass1&role=admin",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 200);
    // Role must be 'user' — the role=admin parameter was ignored (C1 fix).
    auto role = h.role_of("newadmin");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
    // Audit chain captures the creation.
    CHECK(h.has_audit("user.create", "success", "User", "newadmin"));
}

TEST_CASE("SettingsRoutes POST /api/settings/users: re-posting your own username is a 409 "
          "and never a password change",
          "[settings][users]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // The create endpoint can NEVER change a password — an existing username
    // (here the caller's own) is a duplicate-username 409 (C1 fix: creation
    // always uses 'user' role, duplicates blocked; AuthDB::upsert_user is
    // INSERT-only). Changing your own password is POST
    // /api/v1/users/me/password (#5342, test_rest_password_routes.cpp), which
    // demands the current password.
    auto res = h.Post("/api/settings/users",
                        "username=admin&password=anotherpass12&role=admin",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(h.has_audit("user.create", "denied", "User", "admin"));
}

TEST_CASE("SettingsRoutes POST /api/settings/users: success path renders self-row guard",
          "[settings][users][ui]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // Add a new user. Response body is the re-rendered fragment; verify
    // (a) the new user shows up with a Remove button and (b) the operator's
    // own row still has the Current user badge — the self_name threading
    // through the success path matters because the dashboard swaps this
    // body into #user-section.
    auto res = h.Post("/api/settings/users",
                        "username=carol&password=carolpassword1&role=user",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(h.has_user("carol"));
    CHECK(res->body.find("hx-delete=\"/api/settings/users/carol\"") != std::string::npos);
    CHECK(res->body.find("hx-delete=\"/api/settings/users/admin\"") == std::string::npos);
    CHECK(res->body.find("Current user") != std::string::npos);
    CHECK(h.has_audit("user.create", "success", "User", "carol"));
}

// ── Duplicate-username guard (#399) ──────────────────────────────────────────

TEST_CASE("SettingsRoutes POST /api/settings/users: duplicate username rejected",
          "[settings][users][duplicate]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // 'bob' is pre-seeded by the harness with role=user. Re-creating must
    // fail with 409 + duplicate-username toast — the prior behavior was a
    // silent password overwrite via upsert_user (#399).
    auto res = h.Post("/api/settings/users",
                        "username=bob&password=newbobpassword&role=user",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("HX-Trigger") == kDuplicateUsernameToast);
    CHECK(h.has_audit("user.create", "denied", "User", "bob"));
    // The original password must still authenticate — the rejection must
    // not have run upsert_user under the hood.
    CHECK(h.auth_mgr.authenticate("bob", "bobpassword12").has_value());
}

// ── Reserved SSO-principal prefix guard (#1837 governance follow-up) ───────
//
// A local user literally named `oidc:<iss>#<sub>` would re-open the severed
// elevation-borrow (that local `users` row would supply the eligibility/TOTP
// the SSO principal lacks). `is_valid_username`'s pre-existing ':' rejection
// already makes the exact stable-principal string unconstructable as a local
// username — this test exercises that outcome end-to-end through the create
// route (colon survives URL-decoding intact, exercising the same branch as
// the "$bogus" invalid-username test above).

TEST_CASE("SettingsRoutes POST /api/settings/users: oidc-namespaced username rejected",
          "[settings][users][reserved-prefix]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // "oidc:x#y" percent-encoded so url_decode reconstructs the literal
    // colon/hash bytes in the handler.
    auto res = h.Post("/api/settings/users",
                        "username=oidc%3Ax%23y&password=newuserpassword&role=user",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK_FALSE(h.has_user("oidc:x#y"));
}

// Direct unit coverage of the new reserved-prefix helper itself: the route-
// level test above is preempted by is_valid_username's ':' rejection before
// ever reaching is_reserved_identity_prefix, so it does not exercise the new
// logic. These pin the helper's contract directly (case-insensitivity,
// prefix-only matching, and that it does not false-positive on ordinary
// usernames that merely start with the same letters).
TEST_CASE("is_reserved_identity_prefix: rejects oidc:/saml:/ad: case-insensitively",
          "[settings][users][reserved-prefix]") {
    CHECK(is_reserved_identity_prefix("oidc:whatever"));
    CHECK(is_reserved_identity_prefix("OIDC:Whatever"));
    CHECK(is_reserved_identity_prefix("saml:whatever"));
    CHECK(is_reserved_identity_prefix("SaMl:whatever"));
    CHECK(is_reserved_identity_prefix("ad:whatever"));
    CHECK(is_reserved_identity_prefix("AD:whatever"));
}

TEST_CASE("is_reserved_identity_prefix: does not false-positive on ordinary usernames",
          "[settings][users][reserved-prefix]") {
    CHECK_FALSE(is_reserved_identity_prefix("bob"));
    CHECK_FALSE(is_reserved_identity_prefix("admin"));
    // Starts with the same letters but no colon — not a namespaced principal.
    CHECK_FALSE(is_reserved_identity_prefix("adam"));
    CHECK_FALSE(is_reserved_identity_prefix("oidcuser"));
    CHECK_FALSE(is_reserved_identity_prefix(""));
}

// ── is_valid_principal (#1852 durable SSO identity) ─────────────────────────
//
// A strict superset of is_valid_username: every string the strict validator
// accepts is accepted unchanged, and a reserved-prefixed SSO principal is
// ADDITIONALLY accepted after a narrow control-byte/metacharacter blocklist.
// Used ONLY at target-lookup chokepoints for an EXISTING user (elevation
// eligibility, session revoke) — never at user-creation, which stays on
// is_valid_username (+ is_reserved_identity_prefix).

TEST_CASE("is_valid_principal: accepts a well-formed OIDC/SAML stable principal",
          "[settings][users][principal]") {
    CHECK(is_valid_principal("oidc:https://idp.example.com/#sub-123"));
    CHECK(is_valid_principal("saml:https://idp.example.com/metadata#user@example.com"));
    CHECK(is_valid_principal("ad:corp.example.com#S-1-5-21-123"));
    // Opaque sub alphabets a real IdP may emit: URL path segments, tildes,
    // percent-encoding, pipe-separated composite subs.
    CHECK(is_valid_principal("oidc:https://idp/#a~b%20c|d"));
}

TEST_CASE("is_valid_principal: still accepts a strict local username unchanged",
          "[settings][users][principal]") {
    CHECK(is_valid_principal("bob"));
    CHECK(is_valid_principal("admin"));
    CHECK(is_valid_principal("alice.smith-1_2"));
    CHECK_FALSE(is_valid_principal("")); // is_valid_username already rejects; no prefix either
}

TEST_CASE("is_valid_principal: rejects a bad-prefix string that is also not a strict username",
          "[settings][users][principal]") {
    // Contains ':' (fails is_valid_username) but not a reserved prefix.
    CHECK_FALSE(is_valid_principal("notreserved:whatever"));
    CHECK_FALSE(is_valid_principal("http://evil.example/#sub"));
}

TEST_CASE("is_valid_principal: rejects control bytes, injection metacharacters, and space",
          "[settings][users][principal]") {
    CHECK_FALSE(is_valid_principal(std::string("oidc:https://idp/#sub\x01")));
    CHECK_FALSE(is_valid_principal(std::string("oidc:https://idp/#sub\x7F")));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub\nwith-newline"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub;DROP TABLE users"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub=malicious"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub\\backslash"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub'quote"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub\"dquote"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub`backtick"));
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#sub with space"));
}

TEST_CASE("is_valid_principal: rejects an embedded NUL in every position "
          "(#4020/#2755e3871 Gate 2/4 re-review follow-up)",
          "[settings][users][principal][security]") {
    // A plain string literal truncates at an embedded '\0', so every case
    // here is built by concatenating clean literal pieces around a single
    // explicit '\0' char, avoiding any error-prone manual byte-counting -
    // std::string::operator+ computes each piece's length correctly. Mirrors
    // the exact attack shape (a NUL-mangled username reaching
    // AuthDB::get_user via url_decode).
    CHECK_FALSE(is_valid_principal(std::string(1, '\0') + "admin"));   // leading
    CHECK_FALSE(is_valid_principal(std::string("admin") + '\0'));      // trailing
    CHECK_FALSE(is_valid_principal(std::string("adm") + '\0' + "in")); // mid, non-prefixed
    // Inside a reserved-prefix (SSO) principal, both before and after the
    // colon - proves the reserved-prefix branch's c<0x20 scan covers the
    // WHOLE string, not just the portion after the prefix.
    CHECK_FALSE(is_valid_principal(std::string("oi") + '\0' + "dc:https://idp#sub"));
    CHECK_FALSE(is_valid_principal(std::string("oidc:https://idp#su") + '\0' + "b"));
}

TEST_CASE("is_valid_principal: rejects an over-255-byte principal", "[settings][users][principal]") {
    std::string long_sub(300, 'a');
    CHECK_FALSE(is_valid_principal("oidc:https://idp/#" + long_sub));
}

// ── Weak-password guard — UAT-reported silent fail ─────────────────────────
//
// Before this fix, POSTing a new user with a password shorter than 12 chars
// (the G2-SEC-A1-003 minimum enforced inside AuthManager::upsert_user) caused
// the handler to fire-and-forget the bool return value, then log
// "User added/updated", write a SUCCESS audit row, and emit the
// "User created" success toast — while nothing was persisted. UAT observed
// this as "setting a password less than 12 characters silently fails."
//
// The guard must: (1) return 400, (2) emit the short-password error toast,
// (3) audit the attempt as denied with detail="weak_password", (4) leave
// the user NOT persisted.

TEST_CASE("SettingsRoutes POST /api/settings/users: a dot-only username is refused",
          "[settings][users]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;
    for (const char* name : {".", "..", "..."}) {
        INFO(name);
        auto res = h.Post("/api/settings/users",
                          std::string("username=") + name + "&password=a-long-enough-password",
                          "application/x-www-form-urlencoded");
        REQUIRE(res);
        CHECK(res->status == 400);
        CHECK_FALSE(h.has_user(name));
        CHECK(h.has_audit("user.create", "denied", "User", name));
    }
    // A name that merely contains a dot is fine, at either end.
    for (const char* name : {"a.b", ".hidden", "x.", "-x"}) {
        INFO(name);
        auto ok = h.Post("/api/settings/users",
                         std::string("username=") + name + "&password=a-long-enough-password",
                         "application/x-www-form-urlencoded");
        REQUIRE(ok);
        CHECK(ok->status == 200);
    }
}

TEST_CASE("SettingsRoutes POST /api/settings/users: short password rejected with toast",
          "[settings][users][weak-password]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // "shortpw" = 7 chars, below the 12-char minimum. Must be rejected
    // before any persistence or success audit occurs.
    auto res = h.Post("/api/settings/users",
                        "username=charlie&password=shortpw&role=user",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->get_header_value("HX-Trigger") == kShortPasswordToast);
    // User must NOT have been persisted.
    CHECK_FALSE(h.has_user("charlie"));
    // Audit chain must capture the denial with the weak_password reason.
    CHECK(h.has_audit("user.create", "denied", "User", "charlie"));
    // And must NOT show a success row for the same target.
    CHECK_FALSE(h.has_audit("user.upsert", "success", "User", "charlie"));
}

TEST_CASE("SettingsRoutes POST /api/settings/users: exactly-11-char password rejected",
          "[settings][users][weak-password]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // Boundary: 11 chars (one below the minimum). 12 chars must pass, 11
    // must fail — this pins the inclusive-lower-bound on 12, not 11.
    auto res = h.Post("/api/settings/users",
                        "username=dave&password=elevenchars&role=user",
                        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->get_header_value("HX-Trigger") == kShortPasswordToast);
    CHECK_FALSE(h.has_user("dave"));
}

TEST_CASE("SettingsRoutes /fragments/settings/users: add-user form carries minlength=12 hint",
          "[settings][users][ui][weak-password]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // The rendered fragment must carry the HTML5 minlength hint so the
    // browser surfaces the rule natively before a short password even
    // reaches the server. Defence-in-UX, not a security control — the
    // server-side check above is canonical.
    auto res = h.Get("/fragments/settings/users");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    CHECK(res->body.find("minlength=\"12\"") != std::string::npos);
    CHECK(res->body.find("(12-1024 bytes)") != std::string::npos);
}

// ── Self-deletion guard — UI side (#403) ─────────────────────────────────────

TEST_CASE("SettingsRoutes GET /fragments/settings/users: Remove button hidden for self",
          "[settings][users][ui][self-delete]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Get("/fragments/settings/users");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    // The admin's own row must not carry a DELETE action; the other user's
    // row must. Searching for the hx-delete URL is the most surgical check —
    // presence of the text "Remove" alone would miss a future button rename.
    CHECK(res->body.find("hx-delete=\"/api/settings/users/admin\"") == std::string::npos);
    CHECK(res->body.find("hx-delete=\"/api/settings/users/bob\"") != std::string::npos);
    CHECK(res->body.find("Current user") != std::string::npos);
}

TEST_CASE("SettingsRoutes GET /fragments/settings/users: non-self rows all get Remove",
          "[settings][users][ui]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));

    auto res = h.Get("/fragments/settings/users");
    REQUIRE(res);
    REQUIRE(res->status == 200);

    CHECK(res->body.find("hx-delete=\"/api/settings/users/bob\"") != std::string::npos);
    CHECK(res->body.find("hx-delete=\"/api/settings/users/carol\"") != std::string::npos);
    CHECK(res->body.find("hx-delete=\"/api/settings/users/admin\"") == std::string::npos);
}

// ── DELETE /api/settings/users — invalid_username + user_not_found audit ─────
//
// PR 4 closed two evidence-chain holes on DELETE: (1) a hand-crafted DELETE
// against an invalid username reached remove_user() with bytes that should
// never have entered the user-store path, and (2) DELETE on an unknown user
// silently re-rendered the fragment without auditing the privileged-mutation
// attempt. Both are SOC 2 CC7.2 evidence-chain failures.

TEST_CASE("SettingsRoutes DELETE /api/settings/users: invalid username audited and 400",
          "[settings][users][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // is_valid_username rejects anything outside [A-Za-z0-9._-]; a literal
    // `$` survives URL canonicalisation and reaches the handler with
    // exactly that byte, exercising the username-validation branch.
    auto res = h.Delete("/api/settings/users/$bogus");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.has_audit("user.delete", "denied", "User", "$bogus"));
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: unknown user audited and 404",
          "[pg][settings][users][audit]") {
    // Governance Gate 7 BLOCKING fix (UP-7): the credentials-first revoke
    // (which now fails closed on a null ApiTokenStore) runs BEFORE the
    // `remove_user` not-found check below it, so this needs the PG-backed
    // harness to reach that 404 at all — see the comment on "admin can
    // delete other users" above.
    SettingsAdr2001Harness h;

    auto res = h.delete_user("nosuchuser");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(h.has_audit("user.delete", "denied", "User", "nosuchuser"));
}

// ── POST /api/settings/users/:username/role — success + audit ────────────────

TEST_CASE("SettingsRoutes POST role: admin promotes user to admin",
          "[settings][users][role]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/bob/role", R"({"role":"admin"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto role = h.role_of("bob");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::admin);
    CHECK(h.has_audit("user.role_change", "success", "User", "bob"));
}

TEST_CASE("SettingsRoutes POST role: self-target denied and audited",
          "[settings][users][role][self]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/admin/role", R"({"role":"user"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->get_header_value("HX-Trigger") == kSelfDemoteToast);
    auto role = h.role_of("admin");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::admin);
    CHECK(h.has_audit("user.role_change", "denied", "User", "admin"));
}

TEST_CASE("SettingsRoutes POST role: invalid username audited and 400",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/$evil/role", R"({"role":"user"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.has_audit("user.role_change", "denied", "User", "$evil"));
}

TEST_CASE("SettingsRoutes POST role: invalid JSON audited and 400",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/bob/role", "not-json-at-all");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
}

TEST_CASE("SettingsRoutes POST role: missing role field audited and 400",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/bob/role", R"({"foo":"bar"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
}

TEST_CASE("SettingsRoutes POST role: invalid role value audited and 400",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/bob/role", R"({"role":"superadmin"})");
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
}

TEST_CASE("SettingsRoutes POST role: unknown user audited and 404",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    auto res = h.Post("/api/settings/users/nosuchuser/role",
                      R"({"role":"admin"})");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(h.has_audit("user.role_change", "denied", "User", "nosuchuser"));
}

TEST_CASE("SettingsRoutes POST role: same-role no-op audited as no_op",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    // bob is seeded as Role::user; setting role=user is a no-op. The handler
    // returns 200 and does not invoke update_role(), but the operator's
    // intent is captured as a `no_op` audit so compliance review can
    // distinguish "tried to set already-current role" from "no request was
    // made at all."
    auto res = h.Post("/api/settings/users/bob/role", R"({"role":"user"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.has_audit("user.role_change", "no_op", "User", "bob"));
    auto role = h.role_of("bob");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
}

TEST_CASE("SettingsRoutes POST role: non-admin session rejected by admin_fn",
          "[settings][users][role]") {
    SettingsRoutesHarness h;
    h.session_user = "bob";
    h.session_role = auth::Role::user;

    auto res = h.Post("/api/settings/users/admin/role", R"({"role":"user"})");
    REQUIRE(res);
    CHECK(res->status == 403);
    // The handler is gated by admin_fn_ which fires before the body even
    // executes, so no user.role_change audit is emitted.
    CHECK_FALSE(h.has_audit("user.role_change", "denied", "User", "admin"));
}

// ── ADR-2001 Task 3: dashboard DELETE deprovision revoke ────────────────────
//
// `SettingsAdr2001Harness` (declared above, ahead of the plain-harness cases)
// wires the REAL PG-backed stores so these credential-revoke assertions
// actually exercise the credentials-first revoke.

TEST_CASE("SettingsRoutes DELETE /api/settings/users: revokes a slug-keyed API token before "
         "the account is removed (ADR-2001)",
         "[pg][settings][users][adr2001]") {
    SettingsAdr2001Harness h;
    auto token = h.token_store->create_token("bob-token", "bob");
    REQUIRE(token.has_value());

    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
    CHECK_FALSE(h.token_store->validate_token(*token).has_value());
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: revokes a SCIM-linked OIDC identity's "
         "tokens too, not just the deleted username's own (the linkage this seam exists to "
         "close)",
         "[pg][settings][users][adr2001]") {
    SettingsAdr2001Harness h;
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));

    auto resource = h.scim_store->create_resource("carol");
    REQUIRE(resource.has_value());
    const std::string iss = "https://idp.example.com/";
    const std::string sub = "sub-carol-1";
    REQUIRE(h.scim_store->upsert_link(iss, sub, resource->scim_id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, sub);

    auto slug_token = h.token_store->create_token("slug-token", "carol");
    REQUIRE(slug_token.has_value());
    auto oidc_token = h.token_store->create_token("oidc-token", oidc_principal);
    REQUIRE(oidc_token.has_value());

    auto res = h.delete_user("carol");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.token_store->validate_token(*slug_token).has_value());
    CHECK_FALSE(h.token_store->validate_token(*oidc_token).has_value());

    bool found_success = false;
    for (const auto& a : h.audit_calls) {
        if (a.action == "user.delete" && a.result == "success" && a.target_id == "carol" &&
            a.detail.find("api_tokens_revoked=2") != std::string::npos)
            found_success = true;
    }
    CHECK(found_success);
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: the post-commit erasure hook gets the slug "
          "and every linked principal; a refused delete never runs it; a throwing hook never "
          "changes the answer (ADR-0071)",
          "[pg][settings][users][adr2001][erasure]") {
    SettingsAdr2001Harness h;
    std::vector<std::vector<std::string>> calls;
    bool throws = false;
    h.routes.set_on_deprovisioned([&](const std::vector<std::string>& principals) {
        calls.push_back(principals);
        if (throws)
            throw std::runtime_error("erasure exploded");
    });

    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));
    auto resource = h.scim_store->create_resource("carol");
    REQUIRE(resource.has_value());
    const std::string iss = "https://idp.example.com/";
    REQUIRE(h.scim_store->upsert_link(iss, "sub-carol-2", resource->scim_id));
    auto res = h.delete_user("carol");
    REQUIRE(res);
    CHECK(res->status == 200);
    REQUIRE(calls.size() == 1);
    CHECK(std::ranges::find(calls[0], std::string("carol")) != calls[0].end());
    CHECK(std::ranges::find(calls[0], oidc::oidc_principal_id(iss, "sub-carol-2")) !=
          calls[0].end());

    // The last administrator is refused (409): the account stays, so nothing is erased.
    h.session_user = "ops";
    REQUIRE(h.delete_user("admin")->status == 409);
    CHECK(calls.size() == 1);

    // A throwing hook: the committed delete still answers 200.
    throws = true;
    auto bob = h.delete_user("bob");
    REQUIRE(bob);
    CHECK(bob->status == 200);
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
    REQUIRE(calls.size() == 2);
    CHECK(calls[1] == std::vector<std::string>{"bob"});
}

// ── #5342 password buttons + CSP (no hx-on) ─────────────────────────────────
//
// Own LOCAL row → "Change password" (data-pw-action="self"); every other LOCAL
// row → "Reset password" (data-pw-action="reset"); SSO and SCIM rows → no
// password control at all. The fragment must never carry an `hx-on`
// attribute: htmx compiles hx-on:* with new Function(), which the dashboard
// CSP (no 'unsafe-eval') blocks at runtime, so the handler silently does
// nothing (CLAUDE.md "No htmx hx-on").

namespace {
std::size_t count_of(const std::string& hay, std::string_view needle) {
    std::size_t n = 0;
    for (auto pos = hay.find(needle); pos != std::string::npos;
         pos = hay.find(needle, pos + needle.size()))
        ++n;
    return n;
}
} // namespace

TEST_CASE("SettingsRoutes GET /fragments/settings/users: password buttons on local rows only, "
          "no hx-on",
          "[settings][users][ui][password]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));

    auto res = h.Get("/fragments/settings/users");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    const auto& body = res->body;

    // Exactly one self form, on the caller's own row; one reset form per
    // other local account.
    CHECK(count_of(body, "data-pw-action=\"self\"") == 1);
    CHECK(body.find("data-pw-action=\"self\" data-username=\"admin\"") != std::string::npos);
    CHECK(count_of(body, "data-pw-action=\"reset\"") == 2);
    CHECK(body.find("data-pw-action=\"reset\" data-username=\"bob\"") != std::string::npos);
    CHECK(body.find("data-pw-action=\"reset\" data-username=\"carol\"") != std::string::npos);
    CHECK(body.find("data-pw-action=\"reset\" data-username=\"admin\"") == std::string::npos);
    CHECK(count_of(body, ">Change password</button>") == 2); // toggle + submit
    CHECK(count_of(body, ">Reset password</button>") == 4);  // 2 x (toggle + submit)
    // Only the self form asks for the current password.
    CHECK(count_of(body, "name=\"current_password\"") == 1);
    CHECK(count_of(body, "name=\"confirm_password\"") == 3);
    // The forms are hidden until toggled and carry the policy bounds.
    CHECK(count_of(body, "class=\"pw-form-row\"") == 3);
    // self: current+new+confirm; 2 x reset: new+confirm; + the add-user form's password.
    CHECK(count_of(body, "maxlength=\"1024\"") == 8);
    // No CSP-blocked inline htmx handlers anywhere in the fragment —
    // including the "Sign out everywhere" button, which used one before.
    CHECK(body.find("hx-on") == std::string::npos);
    CHECK(body.find("data-signout-everywhere") != std::string::npos);
    CHECK(body.find("hx-delete=\"/api/v1/sessions/me\" hx-swap=\"none\"") != std::string::npos);
}

TEST_CASE("SettingsRoutes GET /fragments/settings/users: no password controls on SSO or SCIM rows",
          "[pg][settings][users][ui][password]") {
    SettingsAdr2001Harness h;
    const std::string principal = "oidc:https://idp.example#sub-77";
    REQUIRE(h.auth_db->upsert_sso_identity(principal, "https://idp.example", "sub-77", "Ola", "oidc")
                .has_value());
    REQUIRE(h.auth_mgr.upsert_user("scimmy", "scimpassword12", auth::Role::user));
    REQUIRE(h.auth_db->set_identity_source("scimmy", "scim").has_value());
    REQUIRE(h.auth_db->set_provisioning_source("scimmy", "scim").has_value());

    SECTION("local admin viewing") {
        auto res = h.sink.Get("/fragments/settings/users");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto& body = res->body;
        CHECK(body.find("data-pw-action=\"self\" data-username=\"admin\"") != std::string::npos);
        CHECK(body.find("data-pw-action=\"reset\" data-username=\"bob\"") != std::string::npos);
        CHECK(body.find("data-username=\"scimmy\"") == std::string::npos);
        CHECK(body.find("data-username=\"oidc:") == std::string::npos);
        CHECK(count_of(body, "data-pw-action=") == 2);
        CHECK(body.find("hx-on") == std::string::npos);
    }
    SECTION("an SSO admin viewing has no self form (409 not_local on the route)") {
        h.session_user = principal;
        auto res = h.sink.Get("/fragments/settings/users");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto& body = res->body;
        CHECK(body.find("data-pw-action=\"self\"") == std::string::npos);
        // Both local accounts are "other" rows for this caller.
        CHECK(body.find("data-pw-action=\"reset\" data-username=\"admin\"") != std::string::npos);
        CHECK(body.find("data-pw-action=\"reset\" data-username=\"bob\"") != std::string::npos);
        CHECK(count_of(body, "data-pw-action=") == 2);
        CHECK(body.find("hx-on") == std::string::npos);
    }
}

// ── #4644: the API-token form's ttl_hours is strict, and refusal mints nothing ──
// `ttl_hours` of `0x5` used to read as 0 (never expires) and a negative TTL still computes 0.
// This form answers 200 with a feedback span (its existing convention), so the proof that
// matters is that NO token exists afterwards. `0`, an empty field and `-0` keep their documented
// meaning (no expiry).
TEST_CASE("SettingsRoutes POST api-tokens: a malformed or negative ttl_hours mints nothing",
          "[pg][settings][api_tokens][numeric_params]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    for (const char* body : {"name=t1&ttl_hours=0x5", "name=t1&ttl_hours=5h", "name=t1&ttl_hours=%205",
                             "name=t1&ttl_hours=1e1", "name=t1&ttl_hours=-1",
                             "name=t1&ttl_hours=99999999999999999999"}) {
        SettingsAdr2001Harness h;
        INFO(body);
        auto res = h.sink.Post("/api/settings/api-tokens", body, kFormCt);
        REQUIRE(res);
        CHECK(res->body.find("Invalid TTL value") != std::string::npos);
        const auto listed = h.token_store->list_tokens();
        REQUIRE(listed.has_value());
        CHECK(listed->empty());
    }
}

// ── Token issuance hardening: the refusal arms of the dashboard create form ──
// htmx 2 drops 4xx/5xx responses for #api-token-section, so every arm answers HTTP 200 with the
// `feedback-error` fragment (what the operator sees); the machine-visible signal is the audit row
// (written straight to the AuditStore, not through audit_fn) and, for a retryable fault, Retry-After.
TEST_CASE("SettingsRoutes POST api-tokens: an issuance refusal or a store fault renders the error "
          "fragment with HTTP 200; the audit row and Retry-After carry the signal",
          "[pg][settings][api_tokens][issuance][audit]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    SettingsAdr2001Harness h{/*with_audit_store=*/true};
    h.session_source = "local"; // a cookie session: interactive, no bearer to recheck
    auto post = [&] { return h.sink.Post("/api/settings/api-tokens", "name=t1&ttl_hours=24", kFormCt); };
    auto create_rows = [&] {
        AuditQuery q;
        q.action = "api_token.create";
        auto rows = h.audit_store->query(q);
        REQUIRE(rows.has_value());
        return *rows;
    };
    auto minted = [&] {
        const auto listed = h.token_store->list_tokens();
        REQUIRE(listed.has_value());
        return listed->size();
    };

    SECTION("a gate refusal: 200, the fixed refusal text, no Retry-After, denied/issuance_refused") {
        h.token_store->set_issuance_gate(
            [](const std::string&) { return IssuanceVerdict::kRefused; });
        auto res = post();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("feedback-error") != std::string::npos);
        CHECK(res->body.find(kIssuanceRefusedMsg) != std::string::npos);
        CHECK(res->get_header_value("Retry-After").empty());
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "denied");
        CHECK(rows[0].detail == "issuance_refused");
        CHECK(minted() == 0);
    }
    SECTION("a bearer that may not carry administrator authority: 200, its own refusal text, "
            "denied/bearer_not_admin_eligible") {
        h.session_user = "oidc:alice";
        h.session_source = "api_token";
        REQUIRE(h.token_store->create_token("bearer", "oidc:alice", 0).has_value());
        h.session_api_token_id = h.token_store->list_tokens("oidc:alice")->front().token_id;
        auto res = post();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find(kIssuanceBearerIneligibleMsg) != std::string::npos);
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "denied");
        CHECK(rows[0].detail == "bearer_not_admin_eligible");
        CHECK(minted() == 1); // only the bearer
    }
    SECTION("a gate that cannot decide: 200, a retry hint, Retry-After: 2, failure/store_unavailable") {
        h.token_store->set_issuance_gate(
            [](const std::string&) { return IssuanceVerdict::kUnavailable; });
        auto res = post();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("feedback-error") != std::string::npos);
        CHECK(res->body.find("Token store unavailable, please retry.") != std::string::npos);
        CHECK(res->get_header_value("Retry-After") == "2");
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "failure");
        CHECK(rows[0].detail == "store_unavailable");
        CHECK(minted() == 0);
    }
    SECTION("the store's INSERT is rejected with a permanent SQLSTATE: 200, the fixed rejection "
            "text, no Retry-After, failure/store_rejected, never the database's own text") {
        std::string body;
        {
            yuzu::test::IssuanceStoreFault fault{h.auth_db.dsn()};
            auto res = post();
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->get_header_value("Retry-After").empty());
            CHECK(res->get_header_value("Sec-Audit-Failed").empty());
            body = res->body;
        }
        CHECK(body.find("feedback-error") != std::string::npos);
        CHECK(body.find("token store rejected the request") != std::string::npos);
        CHECK(body.find("lifetime_origin_at") == std::string::npos);
        CHECK(body.find("column") == std::string::npos);
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "failure");
        CHECK(rows[0].detail == "store_rejected"); // exactly: no appended store text
        CHECK(h.token_store->issuance_store_unavailable() == 1);
        CHECK(minted() == 0); // the column is restored above, so the read-back works
    }
    SECTION("the store's INSERT fails with a transient SQLSTATE: 200, the retry text, "
            "Retry-After: 2, failure/store_unavailable, never store_rejected") {
        std::string body;
        {
            yuzu::test::IssuanceTransientInsertFault fault{h.auth_db.dsn()};
            auto res = post();
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->get_header_value("Retry-After") == "2");
            CHECK(res->get_header_value("Sec-Audit-Failed").empty());
            body = res->body;
        }
        CHECK(body.find("feedback-error") != std::string::npos);
        CHECK(body.find("Token store unavailable, please retry.") != std::string::npos);
        CHECK(body.find("yuzu_test") == std::string::npos);
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "failure");
        CHECK(rows[0].detail == "store_unavailable");
        CHECK(minted() == 0);
    }
    SECTION("a CSPRNG failure: 200, the entropy text, Retry-After: 5, a csprng_unavailable audit row") {
        yuzu::server::test_hooks::force_next_failure_for_this_thread();
        auto res = post();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("feedback-error") != std::string::npos);
        CHECK(res->body.find("CSPRNG unavailable") != std::string::npos);
        CHECK(res->get_header_value("Retry-After") == "5");
        const auto rows = create_rows();
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "failure");
        CHECK(rows[0].detail.find("csprng_unavailable") != std::string::npos);
        CHECK(minted() == 0);
    }
}

TEST_CASE("SettingsRoutes POST api-tokens: an empty or literal-zero ttl_hours still mints a token",
          "[pg][settings][api_tokens][numeric_params]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    for (const char* body : {"name=t1", "name=t1&ttl_hours=", "name=t1&ttl_hours=0",
                             "name=t1&ttl_hours=-0", "name=t1&ttl_hours=24"}) {
        SettingsAdr2001Harness h;
        h.use_live_bearer();
        INFO(body);
        auto res = h.sink.Post("/api/settings/api-tokens", body, kFormCt);
        REQUIRE(res);
        CHECK(res->body.find("Invalid TTL value") == std::string::npos);
        const auto listed = h.token_store->list_tokens();
        REQUIRE(listed.has_value());
        CHECK(listed->size() == 1 + h.bearer_rows);
    }
}

// The auto-approve rule index is a `(\d+)` path segment: a 21-digit value made `stoul` THROW (a
// 500). It cannot name a rule, so the engine reports "not found": the page re-renders (200), a
// denied `rule_not_found` row is audited, and the rule list is untouched.
TEST_CASE("SettingsRoutes auto-approve: a rule index that overflows is not a 500 and changes nothing",
          "[pg][settings][numeric_params]") {
    SettingsAdr2001Harness h;
    h.auto_approve.add_rule({});
    const auto before = h.auto_approve.list_rules().size();
    auto toggle = h.sink.Post("/api/settings/auto-approve/99999999999999999999/toggle", "",
                              "application/x-www-form-urlencoded");
    REQUIRE(toggle);
    CHECK(toggle->status == 200);
    auto del = h.sink.Delete("/api/settings/auto-approve/99999999999999999999");
    REQUIRE(del);
    CHECK(del->status == 200);
    CHECK(h.auto_approve.list_rules().size() == before);
    std::size_t not_found_rows = 0;
    for (const auto& c : h.audit_calls)
        if (c.result == "denied" && c.detail.find("rule_not_found") != std::string::npos)
            ++not_found_rows;
    CHECK(not_found_rows == 2);
}

// ── #4966: the last-Administrator guard on the dashboard delete and role routes ──────────────
//
// The harness seeds exactly one active admin ("admin") and one user ("bob"). The caller is the
// mock session "ops" (admin_fn only looks at the mock role, never at the user table), so the
// self-target guards never fire and the only thing standing in the way is the account-lifecycle
// guard. RBAC is OFF in these cases, so the column floor (the active `role='admin'` population)
// is the one that applies.

namespace {

constexpr std::string_view kEarlyDeleteMsg =
    "Cannot delete: this account is the fleet's last administrator";
constexpr std::string_view kLateDeleteMsg =
    "Cannot delete: this account is the fleet's last administrator. Its credentials were "
    "revoked before the refusal; the account remains active";
constexpr std::string_view kDemoteMsg =
    "Cannot demote: this account is the fleet's last administrator";

std::string toast_for(std::string_view message) {
    return R"({"showToast":{"message":")" + std::string(message) + R"(","level":"error"}})";
}

} // namespace

TEST_CASE("SettingsRoutes DELETE: the last administrator is refused EARLY with 409, nothing "
          "revoked, counted and audited (#4966)",
          "[pg][settings][users][lifecycle_guard][lastadmin]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    auto token = h.token_store->create_token("t-admin", "admin");
    REQUIRE(token.has_value());

    auto res = h.delete_user("admin");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("HX-Trigger") == toast_for(kEarlyDeleteMsg));
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 409);
    CHECK(body["error"]["message"] == std::string(kEarlyDeleteMsg));
    CHECK_FALSE(body["error"]["correlation_id"].get<std::string>().empty());
    CHECK(body["error"]["retry_after_ms"].is_null()); // a business refusal is not retryable

    CHECK(h.has_audit("user.delete", "denied", "User", "admin"));
    CHECK(h.audit_detail("user.delete", "denied", "admin") == "last_administrator_blocked");
    CHECK(h.refused_dashboard() == 1.0);
    // The early refusal's whole point: NOTHING was revoked and the account is untouched.
    CHECK(h.auth_mgr.get_user_role("admin").has_value());
    CHECK(h.token_store->validate_token(*token).has_value());
}

TEST_CASE("SettingsRoutes DELETE: a LATE refusal (state changed after the early check) says "
          "the credentials were revoked and the account remains active (#4966)",
          "[pg][settings][users][lifecycle_guard][lastadmin][late]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    // Two admins: the early check passes. The revoke is parked on the principal advisory lock,
    // the OTHER admin is demoted (allowed: "admin" survives), then the revoke resumes and the
    // guard finds "admin" is now the last one.
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::admin));
    auto token = h.token_store->create_token("t-admin", "admin");
    REQUIRE(token.has_value());

    std::unique_ptr<httplib::Response> res;
    {
        yuzu::test::PrincipalLockGate gate(h.auth_db.pool(), "admin");
        // Declared AFTER the gate: destroyed first, releases the gate, then joins (RAII).
        yuzu::test::Workers workers([&] { gate.release(); });
        workers.add([&] { res = h.delete_user("admin"); });
        REQUIRE(gate.wait_until_contended());
        REQUIRE(h.auth_mgr.update_role_checked("carol", auth::Role::user) ==
                auth::UpdateRoleOutcome::Updated);
        gate.release();
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("HX-Trigger") == toast_for(kLateDeleteMsg));
    CHECK(nlohmann::json::parse(res->body)["error"]["message"] == std::string(kLateDeleteMsg));

    // `partial`, not `denied`: credentials were revoked before the refusal.
    CHECK(h.audit_detail("user.delete", "denied", "admin") == "<none>");
    const auto detail = h.audit_detail("user.delete", "partial", "admin");
    CHECK(detail.starts_with("last_administrator_blocked "));
    CHECK(detail.find("credentials_revoked_before_refusal=true") != std::string::npos);
    CHECK(detail.find("account_remains_active=true") != std::string::npos);
    CHECK(detail.find("api_tokens_revoked=1") != std::string::npos);
    CHECK(h.refused_dashboard() == 1.0);
    // The recorded state matches the sentence: credentials gone, account still active.
    CHECK_FALSE(h.token_store->validate_token(*token).has_value());
    CHECK(h.auth_mgr.get_user_role("admin").has_value());
}

TEST_CASE("SettingsRoutes DELETE: with a spare administrator the delete still succeeds and "
          "nothing is counted (#4966)",
          "[pg][settings][users][lifecycle_guard][lastadmin]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::admin));

    auto res = h.delete_user("admin");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.auth_mgr.get_user_role("admin").has_value());
    CHECK(h.has_audit("user.delete", "success", "User", "admin"));
    CHECK(h.refused_dashboard() == 0.0);
}

TEST_CASE("SettingsRoutes DELETE: an unwired guard answers the retryable 503 shape, never a "
          "bare delete (#4966)",
          "[pg][settings][users][lifecycle_guard][storefailure]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.auth_mgr.set_rbac_store(nullptr); // fail-closed arm: AuthDB set, guard not wired

    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK_FALSE(res->get_header_value("HX-Trigger").empty());
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 503);
    CHECK(body["error"]["retry_after_ms"] == 2000);
    CHECK(h.has_audit("user.delete", "failure", "User", "bob"));
    CHECK(h.audit_detail("user.delete", "failure", "bob").starts_with("store_failure"));
    // Nothing was removed: the unguarded AuthDB path is never reached.
    h.auth_mgr.set_rbac_store(h.rbac_guard.get());
    CHECK(h.auth_mgr.get_user_role("bob").has_value());
    CHECK(h.refused_dashboard() == 0.0);
}

TEST_CASE("SettingsRoutes POST role: demoting the last administrator is refused with 409, "
          "toast, audit and counter (#4966)",
          "[pg][settings][users][lifecycle_guard][lastadmin][role]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";

    auto res = h.set_role("admin", "user");
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->get_header_value("HX-Trigger") == toast_for(kDemoteMsg));
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 409);
    CHECK(body["error"]["message"] == std::string(kDemoteMsg));
    CHECK(h.has_audit("user.role_change", "denied", "User", "admin"));
    CHECK(h.audit_detail("user.role_change", "denied", "admin") == "last_administrator_blocked");
    CHECK(h.refused_dashboard() == 1.0);
    CHECK(h.auth_mgr.get_user_role("admin").value() == auth::Role::admin);
}

TEST_CASE("SettingsRoutes POST role: with a spare administrator the demotion succeeds "
          "unchanged (#4966)",
          "[pg][settings][users][lifecycle_guard][role]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::admin));

    auto res = h.set_role("admin", "user");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.auth_mgr.get_user_role("admin").value() == auth::Role::user);
    CHECK(h.audit_detail("user.role_change", "success", "admin") ==
          "old_role=admin,new_role=user");
    CHECK(h.refused_dashboard() == 0.0);
}

TEST_CASE("SettingsRoutes POST role: a store failure answers a 503 with NO retry hint and says to "
          "check the role and revoke the sessions (#4966)",
          "[pg][settings][users][lifecycle_guard][storefailure][role]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    REQUIRE(h.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::admin));
    h.auth_mgr.set_rbac_store(nullptr); // the fail-closed arm: a StoreFailure with nothing attempted

    auto res = h.set_role("carol", "user");
    REQUIRE(res);
    CHECK(res->status == 503);
    // The route cannot tell "nothing committed" from "committed, acknowledgement lost, and the
    // failure path's durable session wipe failed too", and a repeat in the second case is a 200
    // no-op that never redoes the wipe: so there is no Retry-After and no retry_after_ms.
    CHECK(res->get_header_value("Retry-After").empty());
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["retry_after_ms"].is_null());
    const auto msg = body["error"]["message"].get<std::string>();
    CHECK(msg.find("may or may not have been applied") != std::string::npos);
    CHECK(msg.find("Check the user's role") != std::string::npos);
    CHECK(msg.find("revoke the user's sessions") != std::string::npos);
    CHECK(msg.find("Try again") == std::string::npos);
    CHECK(h.has_audit("user.role_change", "failure", "User", "carol"));
    h.auth_mgr.set_rbac_store(h.rbac_guard.get());
    CHECK(h.auth_mgr.get_user_role("carol").value() == auth::Role::admin);
}

TEST_CASE("SettingsRoutes POST role: a lock-timeout store failure whose durable session wipe also "
          "fails leaves the durable session, and a repeat after a commit is a no-op (#4966)",
          "[pg][settings][users][lifecycle_guard][storefailure][role][wipefailed]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.use_session_store();
    // A short lock bound so the guarded write fails after 300 ms instead of 2 s.
    yuzu::server::RbacStore fast{h.auth_db.pool(), std::chrono::milliseconds(300)};
    REQUIRE(fast.is_open());
    struct Restore {
        SettingsAdr2001Harness& h;
        ~Restore() { h.auth_mgr.set_rbac_store(h.rbac_guard.get()); }
    } restore{h};
    h.auth_mgr.set_rbac_store(&fast);
    const auto token = h.auth_mgr.create_local_session_for_test("bob", auth::Role::user, false);
    REQUIRE_FALSE(token.empty());

    const auto durable_sessions_of_bob = [&] {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT 1 FROM session_store.sessions WHERE username = 'bob'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return PQntuples(r.get());
    };
    REQUIRE(durable_sessions_of_bob() == 1);

    std::unique_ptr<httplib::Response> res;
    {
        yuzu::test::HeldLocks hold(h.auth_db.pool());
        hold.lock_rbac_enabled(); // every guarded lifecycle write queues behind this row
        h.wipe_fault.arm();       // ... and the failure path's durable wipe cannot succeed either
        yuzu::test::Workers workers([&] { hold.rollback(); });
        workers.add([&] { res = h.set_role("bob", "admin"); });
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After").empty());
    CHECK(nlohmann::json::parse(res->body)["error"]["retry_after_ms"].is_null());
    CHECK(nlohmann::json::parse(res->body)["error"]["message"].get<std::string>().find(
              "revoke the user's sessions") != std::string::npos);
    // What actually holds: nothing committed (a lock timeout), and the DURABLE session SURVIVED
    // because its wipe failed. The response told the operator to revoke the user's sessions; it
    // does not claim a retry converges.
    h.wipe_fault.repair();
    CHECK(durable_sessions_of_bob() == 1);
    CHECK(h.auth_mgr.get_user_role("bob").value() == auth::Role::user);

    // The case the no-retry shape exists for: had the change COMMITTED (simulated here by writing
    // the role directly), the repeat is the 200 "Role unchanged" no-op and does NOT redo the wipe.
    {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "UPDATE auth.users SET role = 'admin' WHERE username = 'bob'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    h.auth_mgr.set_rbac_store(h.rbac_guard.get());
    auto again = h.set_role("bob", "admin");
    REQUIRE(again);
    CHECK(again->status == 200);
    CHECK(h.has_audit("user.role_change", "no_op", "User", "bob"));
    CHECK(durable_sessions_of_bob() == 1); // still there: the repeat is not a convergence path
}

namespace {
/// #4068: hold every connection of the harness pool so the next AuthDB lookup cannot lease one
/// (AuthDB::get_user -> a store error, the state get_user_role() reports as DbError).
std::vector<yuzu::server::pg::PgPool::Lease> drain_pool(yuzu::server::pg::PgPool& pool) {
    std::vector<yuzu::server::pg::PgPool::Lease> held;
    for (int i = 0; i < 64; ++i) {
        auto lease = pool.try_acquire_for(std::chrono::milliseconds(50));
        if (!lease)
            break;
        held.push_back(std::move(lease));
    }
    // The harness pool has 4 connections (AuthDbPg): a short drain would let the route succeed
    // and turn the 503 assertions into a flake, so say so loudly instead.
    REQUIRE(held.size() == 4);
    return held;
}
} // namespace

TEST_CASE("SettingsRoutes POST role: an AuthDB store error is a 503 audited store_unavailable, "
          "not a 404 user_not_found (#4068)",
          "[pg][settings][users][role][store-error]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";

    std::unique_ptr<httplib::Response> res;
    {
        auto held = drain_pool(h.auth_db.pool());
        REQUIRE_FALSE(held.empty());
        res = h.set_role("bob", "admin");
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK_FALSE(h.has_audit("user.role_change", "denied", "User", "bob"));
    CHECK(h.has_audit("user.role_change", "failure", "User", "bob"));
    CHECK(h.audit_detail("user.role_change", "failure", "bob") == "store_unavailable");
    CHECK(h.auth_mgr.get_user_role("bob") == auth::Role::user); // nothing changed

    // A genuinely absent user is still the 404 / user_not_found.
    auto missing = h.set_role("nobody_here", "admin");
    REQUIRE(missing);
    CHECK(missing->status == 404);
    CHECK(h.audit_detail("user.role_change", "denied", "nobody_here") == "user_not_found");
}

TEST_CASE("SettingsRoutes POST /users: an AuthDB store error on the duplicate check is a 503, "
          "creation does not proceed (#4068)",
          "[pg][settings][users][create][store-error]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";

    std::unique_ptr<httplib::Response> res;
    {
        auto held = drain_pool(h.auth_db.pool());
        REQUIRE_FALSE(held.empty());
        res = h.sink.Post("/api/settings/users", "username=newuser&password=anotherpassword1",
                          "application/x-www-form-urlencoded");
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(h.audit_detail("user.create", "failure", "newuser") == "store_unavailable");
    CHECK_FALSE(h.auth_mgr.get_user_role("newuser").has_value()); // never created
}

TEST_CASE("SettingsRoutes DELETE: a failed durable session wipe after the deactivation is a "
          "503 partial that says the account IS deactivated (#4966)",
          "[pg][settings][users][lifecycle_guard][wipefailed]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.use_session_store();
    const auto token = h.auth_mgr.create_local_session_for_test("bob", auth::Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto durable_sessions_of_bob = [&] {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT 1 FROM session_store.sessions WHERE username = 'bob'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return PQntuples(r.get());
    };
    REQUIRE(durable_sessions_of_bob() == 1);
    // Fires AFTER the deactivation commits, so the #4772 credentials-first revoke still persists
    // and only the post-commit wipe inside remove_user_checked faults.
    yuzu::test::SessionWipeFaultAfterDeactivation fault{h.auth_db.pool()};
    fault.arm();

    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 503);
    // The DELETE route DOES converge on a repeat (the second call re-runs the wipe), so it keeps
    // the retry shape.
    CHECK(res->get_header_value("Retry-After") == "2");
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"].get<std::string>().starts_with("User deactivated, but session"));
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value()); // deactivated
    CHECK(h.has_audit("user.delete", "partial", "User", "bob"));
    CHECK(h.audit_detail("user.delete", "partial", "bob")
              .starts_with("account_deactivated session_wipe_failed=true"));
    // Once the store is healthy a repeat answers 404 (already inactive); there is nothing left to
    // finish here, because the earlier revoke leg had already removed the session.
    fault.repair();
    // The credentials-first revoke (#4772) already deleted the durable session before the
    // deactivation, so the post-commit wipe that faulted had nothing left to remove.
    CHECK(durable_sessions_of_bob() == 0);
    auto again = h.delete_user("bob");
    REQUIRE(again);
    CHECK(again->status == 404);
    // ... and the repeat leaves it that way.
    CHECK(durable_sessions_of_bob() == 0);
    CHECK_FALSE(h.auth_mgr.validate_session(token, SessionTouch::kSlide).has_value());
}

// #4772: the credentials-first revoke holds the durable session DELETE to the same fail-closed
// contract as the token revoke. A row that did not delete survives and is rehydrated by another
// replica (or after a restart), so the delete must refuse BEFORE touching the account.
TEST_CASE("SettingsRoutes DELETE: a durable session delete that does not persist during the "
          "credential revoke is a 500 partial and the account is NOT deleted (#4772)",
          "[pg][settings][users][adr2001][sessions-persisted]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.use_session_store();
    const auto token = h.auth_mgr.create_local_session_for_test("bob", auth::Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto durable_sessions_of_bob = [&] {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT 1 FROM session_store.sessions WHERE username = 'bob'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return PQntuples(r.get());
    };
    REQUIRE(durable_sessions_of_bob() == 1);
    h.wipe_fault.arm();

    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 500);
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["message"].get<std::string>().starts_with("Failed to revoke sessions"));
    // NOT a clean delete: the account is untouched and the audit row says so.
    CHECK(h.auth_mgr.get_user_role("bob").has_value());
    CHECK(h.has_audit("user.delete", "partial", "User", "bob"));
    const auto detail = h.audit_detail("user.delete", "partial", "bob");
    CHECK(detail.find("sessions_db_error=true") != std::string::npos);
    CHECK(detail.find("api_tokens_db_error=true") == std::string::npos);
    CHECK_FALSE(h.has_audit("user.delete", "success", "User", "bob"));

    // The surviving durable row is exactly what the failed attempt left behind ...
    h.wipe_fault.repair();
    CHECK(durable_sessions_of_bob() == 1);
    // ... and a retry against a healthy store deprovisions for real.
    auto again = h.delete_user("bob");
    REQUIRE(again);
    CHECK(again->status == 200);
    CHECK(durable_sessions_of_bob() == 0);
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
    CHECK_FALSE(h.auth_mgr.validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("SettingsRoutes POST role: a failed durable session wipe after the role change is a "
          "503 partial with NO retry hint (a repeat is a 200 no-op that never redoes the wipe) "
          "(#4966)",
          "[pg][settings][users][lifecycle_guard][wipefailed][role]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.use_session_store();
    h.wipe_fault.arm();

    auto res = h.set_role("bob", "admin");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After").empty());
    const auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 503);
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(body["error"]["message"].get<std::string>().find("Revoke the user's sessions") !=
          std::string::npos);
    CHECK(h.auth_mgr.get_user_role("bob").value() == auth::Role::admin); // the role IS changed
    CHECK(h.has_audit("user.role_change", "partial", "User", "bob"));
    CHECK(h.audit_detail("user.role_change", "partial", "bob") ==
          "role_changed session_wipe_failed=true old_role=user new_role=admin");

    // The reason there is no hint: repeating the request is a no-op that does not redo the wipe.
    h.wipe_fault.repair();
    auto again = h.set_role("bob", "admin");
    REQUIRE(again);
    CHECK(again->status == 200);
    CHECK(h.has_audit("user.role_change", "no_op", "User", "bob"));
}

TEST_CASE("SettingsRoutes DELETE: the store-failure text says the delete MAY not have "
          "completed (a lost commit acknowledgement is possible) (#4966)",
          "[pg][settings][users][lifecycle_guard][storefailure]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    h.auth_mgr.set_rbac_store(nullptr);
    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 503);
    const auto msg = nlohmann::json::parse(res->body)["error"]["message"].get<std::string>();
    CHECK(msg.find("may not have completed") != std::string::npos);
    h.auth_mgr.set_rbac_store(h.rbac_guard.get());
}

TEST_CASE("SettingsRoutes POST role: an INACTIVE account is a 404 user_not_found at the route "
          "(the inactive-account store rules are reached through AuthManager and SCIM, not "
          "this route) (#4966)",
          "[pg][settings][users][lifecycle_guard][role][inactive]") {
    SettingsAdr2001Harness h;
    h.session_user = "ops";
    REQUIRE(h.auth_mgr.remove_user("bob")); // deactivated

    for (const char* role : {"admin", "user"}) {
        CAPTURE(role);
        auto res = h.set_role("bob", role);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(nlohmann::json::parse(res->body)["error"]["message"] == "User not found");
        CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
        CHECK(h.audit_detail("user.role_change", "denied", "bob") == "user_not_found");
    }
    // Never promoted, and no 409 inactive_promotion_refused leaked out of the route.
    auto lease = h.auth_db.pool().acquire();
    REQUIRE(lease);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
        lease.get(), "SELECT role FROM auth.users WHERE username = 'bob'",
        std::vector<std::string>{});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    CHECK(std::string(PQgetvalue(r.get(), 0, 0)) == "user");
}

// The dashboard API-token mutations sit behind the same MFA step-up gate as POST /api/v1/tokens
// and DELETE /api/v1/tokens/{id}. A refused step-up must stop the request before it mints or
// revokes anything, and a passing one must leave the existing behaviour unchanged.
TEST_CASE("SettingsRoutes POST api-tokens: a refused MFA step-up mints nothing",
          "[pg][settings][api_tokens][step_up]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    SettingsAdr2001Harness h;
    h.use_live_bearer();
    h.step_up_refuse = true;

    auto res = h.sink.Post("/api/settings/api-tokens", "name=t1&ttl_hours=24", kFormCt);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->get_header_value("HX-Trigger").find("MFA step-up refused for test") !=
          std::string::npos);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "POST /api/settings/api-tokens");
    const auto listed = h.token_store->list_tokens();
    REQUIRE(listed.has_value());
    CHECK(listed->size() == h.bearer_rows); // only the session's own bearer: nothing minted

    h.step_up_refuse = false;
    auto ok = h.sink.Post("/api/settings/api-tokens", "name=t1&ttl_hours=24", kFormCt);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    const auto after = h.token_store->list_tokens();
    REQUIRE(after.has_value());
    CHECK(after->size() == 1 + h.bearer_rows);
}

TEST_CASE("SettingsRoutes DELETE api-tokens: a refused MFA step-up revokes nothing",
          "[pg][settings][api_tokens][step_up]") {
    SettingsAdr2001Harness h;
    REQUIRE(h.token_store->create_token("keep-me", "admin").has_value());
    const auto before = h.token_store->list_tokens("admin");
    REQUIRE(before.has_value());
    REQUIRE(before->size() == 1);
    const std::string id = (*before)[0].token_id;

    h.step_up_refuse = true;
    auto res = h.sink.Delete("/api/settings/api-tokens/" + id);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->get_header_value("HX-Trigger").find("MFA step-up refused for test") !=
          std::string::npos);
    REQUIRE(h.step_up_labels.size() == 1);
    CHECK(h.step_up_labels[0] == "DELETE /api/settings/api-tokens/{id}");
    const auto still = h.token_store->list_tokens("admin");
    REQUIRE(still.has_value());
    REQUIRE(still->size() == 1);
    CHECK_FALSE((*still)[0].revoked);

    h.step_up_refuse = false;
    auto ok = h.sink.Delete("/api/settings/api-tokens/" + id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    const auto gone = h.token_store->list_tokens("admin");
    REQUIRE(gone.has_value());
    CHECK((gone->empty() || (*gone)[0].revoked));
}

// The gate runs before anything else in the handler. The dashboard answers a validation failure
// with HTTP 200 and a feedback span, so a refused request that still comes back 403 with the
// label recorded proves the step-up check ran before the form was read; for DELETE the same
// holds for an id that does not exist.
TEST_CASE("SettingsRoutes api-tokens: the step-up gate runs before form validation and lookup",
          "[pg][settings][api_tokens][step_up]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    SettingsAdr2001Harness h;
    h.step_up_refuse = true;

    for (const char* body : {"name=", "name=t1&ttl_hours=0x5", "name=t1&mcp_tier=bogus",
                             "name=t1&mcp_tier=operator"}) {
        INFO(body);
        h.step_up_labels.clear();
        auto res = h.sink.Post("/api/settings/api-tokens", body, kFormCt);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.step_up_labels == std::vector<std::string>{"POST /api/settings/api-tokens"});
    }
    {
        h.step_up_labels.clear();
        auto res = h.sink.Post("/api/settings/api-tokens",
                               "name=" + std::string(300, 'x'), kFormCt);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.step_up_labels.size() == 1);
    }
    {
        h.step_up_labels.clear();
        auto res = h.sink.Delete("/api/settings/api-tokens/does-not-exist");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.step_up_labels ==
              std::vector<std::string>{"DELETE /api/settings/api-tokens/{id}"});
    }
    const auto listed = h.token_store->list_tokens();
    REQUIRE(listed.has_value());
    CHECK(listed->empty());
}

// An MCP-tier token needs an expiry of at most 90 days. The form must refuse the request itself,
// as POST /api/v1/tokens does, instead of letting the store reject it and reporting the result as
// a CSPRNG failure (503, the entropy-failure counter and a csprng_unavailable audit row).
TEST_CASE("SettingsRoutes POST api-tokens: an MCP tier without a usable TTL is an input error, "
          "not a CSPRNG failure",
          "[pg][settings][api_tokens][numeric_params]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    auto csprng_failures = [](SettingsAdr2001Harness& h) {
        return h.metrics
            .counter("yuzu_secure_random_failure_total",
                     {{"reason", "prng_failure"}, {"site", "api_token_htmx"}})
            .value();
    };
    for (const char* body : {"name=t1&mcp_tier=operator", "name=t1&mcp_tier=operator&ttl_hours=0",
                             "name=t1&mcp_tier=operator&ttl_hours=2161"}) {
        SettingsAdr2001Harness h;
        INFO(body);
        auto res = h.sink.Post("/api/settings/api-tokens", body, kFormCt);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("feedback-error") != std::string::npos);
        CHECK(res->body.find("CSPRNG") == std::string::npos);
        CHECK(csprng_failures(h) == 0.0);
        const auto listed = h.token_store->list_tokens();
        REQUIRE(listed.has_value());
        CHECK(listed->empty());
    }
    SettingsAdr2001Harness h;
    h.use_live_bearer();
    auto ok = h.sink.Post("/api/settings/api-tokens", "name=t1&mcp_tier=operator&ttl_hours=2160",
                          kFormCt);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    const auto listed = h.token_store->list_tokens();
    REQUIRE(listed.has_value());
    CHECK(listed->size() == 1 + h.bearer_rows);
}

// With no token store behind the routes, both token mutations answer 503 with an A4 envelope and an
// error toast, before reaching any store call. SettingsRoutesHarness registers the routes with a
// null ApiTokenStore, so this needs no Postgres.
TEST_CASE("SettingsRoutes api-tokens: both mutations answer 503 when the token store is unavailable",
          "[settings][api_tokens]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";

    auto created = h.Post("/api/settings/api-tokens", "name=t1&ttl_hours=24",
                          "application/x-www-form-urlencoded");
    REQUIRE(created);
    CHECK(created->status == 503);
    CHECK(created->get_header_value("HX-Trigger").find("Token store unavailable") !=
          std::string::npos);
    CHECK(nlohmann::json::parse(created->body).contains("error"));

    auto revoked = h.Delete("/api/settings/api-tokens/some-token");
    REQUIRE(revoked);
    CHECK(revoked->status == 503);
    CHECK(revoked->get_header_value("HX-Trigger").find("Token store unavailable") !=
          std::string::npos);
    CHECK(nlohmann::json::parse(revoked->body).contains("error"));
}

// When the refusal body is not an A4 envelope the toast falls back to a fixed message instead of
// showing nothing.
TEST_CASE("SettingsRoutes api-tokens: a refused step-up without an envelope body still toasts",
          "[pg][settings][api_tokens][step_up]") {
    SettingsAdr2001Harness h;
    h.step_up_refuse = true;
    h.step_up_plain_body = true;

    auto created = h.sink.Post("/api/settings/api-tokens", "name=t1",
                               "application/x-www-form-urlencoded");
    REQUIRE(created);
    CHECK(created->status == 403);
    CHECK(created->get_header_value("HX-Trigger").find("MFA step-up required") !=
          std::string::npos);

    auto revoked = h.sink.Delete("/api/settings/api-tokens/some-token");
    REQUIRE(revoked);
    CHECK(revoked->status == 403);
    CHECK(revoked->get_header_value("HX-Trigger").find("MFA step-up required") !=
          std::string::npos);
}

// ── Same-site gate and audit-first on the Users and roles write path ────────────
//
// A cookie session needs an Origin/Referer naming this site (browser_write_is_cross_site); a
// token caller does not. An `attempted` row is written first and a failed write refuses the
// change with 503 + Sec-Audit-Failed (audited_write.hpp, ADR-0033 section 9).

namespace {

const std::unordered_map<std::string, std::string> kSiblingOrigin{
    {"Host", "yuzu.example"}, {"Origin", "https://evil.yuzu.example"}};
const std::unordered_map<std::string, std::string> kSameSite{
    {"Host", "yuzu.example"}, {"Origin", "https://yuzu.example"}};
const std::unordered_map<std::string, std::string> kNoOrigin{{"Host", "yuzu.example"}};

} // namespace

TEST_CASE("SettingsRoutes POST /api/settings/users: a cookie write from another origin or with no "
          "Origin is refused 403 and creates nothing",
          "[settings][users][security][csrf]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_source = "local"; // a cookie session
    const std::string form = "username=mallory&password=mallorypass12";
    const char* ct = "application/x-www-form-urlencoded";

    for (const auto* headers : {&kSiblingOrigin, &kNoOrigin}) {
        auto res = h.sink.dispatch("POST", "/api/settings/users", form, ct, *headers);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("cross-site request refused") != std::string::npos);
        CHECK_FALSE(h.has_user("mallory"));
    }
    CHECK(h.has_audit("csrf.denied", "denied", "Endpoint", "/api/settings/users"));
    CHECK(h.attempts.empty()); // refused before the audit-first row

    auto ok = h.sink.dispatch("POST", "/api/settings/users", form, ct, kSameSite);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.has_user("mallory"));
}

TEST_CASE("SettingsRoutes POST role: a cross-site or text/plain write is refused and changes "
          "nothing; a non-JSON same-site body is 415",
          "[settings][users][role][security][csrf]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_source = "local";
    const std::string body = R"({"role":"admin"})";

    auto cross = h.sink.dispatch("POST", "/api/settings/users/bob/role", body, "text/plain",
                                 kSiblingOrigin);
    REQUIRE(cross);
    CHECK(cross->status == 403);
    CHECK(h.role_of("bob") == auth::Role::user);
    CHECK(h.has_audit("csrf.denied", "denied", "Endpoint",
                      "/api/settings/users/{username}/role"));

    auto plain = h.sink.dispatch("POST", "/api/settings/users/bob/role", body, "text/plain",
                                 kSameSite);
    REQUIRE(plain);
    CHECK(plain->status == 415);
    CHECK(h.role_of("bob") == auth::Role::user);
    CHECK(h.has_audit("user.role_change", "denied", "User", "bob"));
    CHECK(h.attempts.empty());

    auto form = h.sink.dispatch("POST", "/api/settings/users/bob/role", body,
                                "application/x-www-form-urlencoded", kSameSite);
    REQUIRE(form);
    CHECK(form->status == 415);

    auto ok = h.sink.dispatch("POST", "/api/settings/users/bob/role", body,
                              "application/json; charset=utf-8", kSameSite);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.role_of("bob") == auth::Role::admin);
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: a cookie write from another origin is "
          "refused 403 and removes nothing",
          "[pg][settings][users][security][csrf]") {
    SettingsAdr2001Harness h;
    h.session_source = "local";
    // A credential that the credentials-first revoke would kill: it must survive the refusal.
    auto token = h.token_store->create_token("bob-refusal", "bob");
    REQUIRE(token);
    REQUIRE(h.token_store->validate_token(*token).has_value());
    for (const auto* headers : {&kSiblingOrigin, &kNoOrigin}) {
        auto res = h.sink.dispatch("DELETE", "/api/settings/users/bob", "", "application/json",
                                   *headers);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.auth_mgr.get_user_role("bob").has_value());
        CHECK(h.token_store->validate_token(*token).has_value());
    }
    CHECK(h.has_audit("csrf.denied", "denied", "Endpoint", "/api/settings/users/{username}"));
    CHECK(h.attempts.empty());

    auto ok = h.sink.dispatch("DELETE", "/api/settings/users/bob", "", "application/json",
                              kSameSite);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
}

TEST_CASE("SettingsRoutes add user and change role: the attempted row is written first and its "
          "failure refuses the change with 503 + Sec-Audit-Failed",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";

    h.attempt_audit_ok = false;
    auto create = h.Post("/api/settings/users", "username=carol&password=carolpassword1",
                         "application/x-www-form-urlencoded");
    REQUIRE(create);
    CHECK(create->status == 503);
    CHECK(create->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(h.has_user("carol"));

    auto role = h.Post("/api/settings/users/bob/role", R"({"role":"admin"})");
    REQUIRE(role);
    CHECK(role->status == 503);
    CHECK(role->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.role_of("bob") == auth::Role::user);
    CHECK_FALSE(h.has_audit("user.role_change", "success", "User", "bob"));

    h.attempt_audit_ok = true;
    REQUIRE(h.Post("/api/settings/users", "username=carol&password=carolpassword1",
                   "application/x-www-form-urlencoded")->status == 200);
    REQUIRE(h.Post("/api/settings/users/bob/role", R"({"role":"admin"})")->status == 200);
    REQUIRE(h.attempts.size() == 2);
    CHECK(h.attempts[0].action == "user.create");
    CHECK(h.attempts[0].result == "attempted");
    CHECK(h.attempts[0].target_id == "carol");
    CHECK(h.attempts[1].action == "user.role_change");
    CHECK(h.attempts[1].result == "attempted");
    CHECK(h.attempts[1].detail == "old_role=user,new_role=admin");
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: a failed attempted row refuses the delete "
          "before any credential is revoked",
          "[pg][settings][users][audit]") {
    SettingsAdr2001Harness h;
    auto token = h.token_store->create_token("bob-refusal", "bob");
    REQUIRE(token);
    REQUIRE(h.token_store->validate_token(*token).has_value());
    h.attempt_audit_ok = false;
    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.auth_mgr.get_user_role("bob").has_value());
    CHECK(h.token_store->validate_token(*token).has_value()); // nothing was revoked
    CHECK_FALSE(h.has_audit("user.delete", "success", "User", "bob"));

    h.attempt_audit_ok = true;
    auto ok = h.delete_user("bob");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    REQUIRE(h.attempts.size() == 1);
    CHECK(h.attempts[0].action == "user.delete");
    CHECK(h.attempts[0].result == "attempted");
}

TEST_CASE("SettingsRoutes add user and change role: a lost outcome row keeps the 2xx and marks "
          "Sec-Audit-Failed",
          "[settings][users][role][audit]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.outcome_audit_ok = false;

    auto create = h.Post("/api/settings/users", "username=carol&password=carolpassword1",
                         "application/x-www-form-urlencoded");
    REQUIRE(create);
    CHECK(create->status == 200);
    CHECK(create->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.has_user("carol"));

    auto role = h.Post("/api/settings/users/bob/role", R"({"role":"admin"})");
    REQUIRE(role);
    CHECK(role->status == 200);
    CHECK(role->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.role_of("bob") == auth::Role::admin);
    REQUIRE(h.attempts.size() == 2); // the attempted rows were written before the changes
}

TEST_CASE("SettingsRoutes DELETE /api/settings/users: a lost outcome row keeps the 200 and marks "
          "Sec-Audit-Failed",
          "[pg][settings][users][audit]") {
    SettingsAdr2001Harness h;
    h.outcome_audit_ok = false;
    auto res = h.delete_user("bob");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK_FALSE(h.auth_mgr.get_user_role("bob").has_value());
    REQUIRE(h.attempts.size() == 1);
}

// ── #6940: the Users and API-token fragments are never cached ─────────────────
// `set_header` appends, and `get_header_value` returns the first, so a doubled header would hide
// from a value-only assertion: count them.
namespace {
void check_private_no_store(const httplib::Response& res) {
    CHECK(res.get_header_value("Cache-Control") == "no-store, private");
    CHECK(res.get_header_value("Vary") == "Cookie");
    CHECK(res.headers.count("Cache-Control") == 1);
    CHECK(res.headers.count("Vary") == 1);
}
} // namespace

TEST_CASE("SettingsRoutes users fragment: the list and every mutation re-render is no-store "
          "and private",
          "[settings][users][cache]") {
    SettingsRoutesHarness h;
    h.session_user = "admin";
    h.session_role = auth::Role::admin;

    SECTION("GET /fragments/settings/users") {
        auto res = h.Get("/fragments/settings/users");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        check_private_no_store(*res);
    }
    SECTION("POST /api/settings/users: created") {
        auto res = h.Post("/api/settings/users", "username=carol&password=carolpassword1",
                          "application/x-www-form-urlencoded");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        check_private_no_store(*res);
    }
    SECTION("POST /api/settings/users: required-field refusal re-renders the list") {
        auto res = h.Post("/api/settings/users", "username=&password=",
                          "application/x-www-form-urlencoded");
        REQUIRE(res);
        REQUIRE(res->status == 400);
        CHECK(res->body.find("hx-delete=\"/api/settings/users/bob\"") != std::string::npos);
        check_private_no_store(*res);
    }
    SECTION("POST /api/settings/users/{name}/role: changed") {
        auto res = h.Post("/api/settings/users/bob/role", R"({"role":"admin"})");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(res->get_header_value("HX-Trigger").find("Role updated") != std::string::npos);
        check_private_no_store(*res);
    }
    SECTION("POST /api/settings/users/{name}/role: unchanged") {
        auto res = h.Post("/api/settings/users/bob/role", R"({"role":"user"})");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(res->get_header_value("HX-Trigger").find("Role unchanged") != std::string::npos);
        check_private_no_store(*res);
    }
}

TEST_CASE("SettingsRoutes users and API tokens: the PG-backed re-renders are no-store, private",
          "[pg][settings][users][api_tokens][cache]") {
    constexpr const char* kFormCt = "application/x-www-form-urlencoded";
    SettingsAdr2001Harness h;

    SECTION("DELETE /api/settings/users/{name}: removed") {
        auto res = h.delete_user("bob");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        check_private_no_store(*res);
    }
    SECTION("GET /fragments/settings/api-tokens") {
        REQUIRE(h.token_store->create_token("listed", "admin").has_value());
        auto res = h.sink.Get("/fragments/settings/api-tokens");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        CHECK(res->body.find("listed") != std::string::npos);
        check_private_no_store(*res);
    }
    SECTION("POST /api/settings/api-tokens: the response carries the raw token once") {
        h.use_live_bearer();
        auto res = h.sink.Post("/api/settings/api-tokens", "name=t1&ttl_hours=24", kFormCt);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        const auto listed = h.token_store->list_tokens();
        REQUIRE(listed.has_value());
        REQUIRE(listed->size() == 1 + h.bearer_rows); // it minted: the body is the reveal
        check_private_no_store(*res);
    }
    SECTION("DELETE /api/settings/api-tokens/{id}: revoked") {
        REQUIRE(h.token_store->create_token("revoke-me", "admin").has_value());
        const auto before = h.token_store->list_tokens("admin");
        REQUIRE(before.has_value());
        REQUIRE(before->size() == 1);
        auto res = h.sink.Delete("/api/settings/api-tokens/" + (*before)[0].token_id);
        REQUIRE(res);
        REQUIRE(res->status == 200);
        check_private_no_store(*res);
    }
}
