/**
 * test_settings_routes_management_groups.cpp — regression test for the F1
 * stored-XSS finding: a management-group name is stored verbatim
 * (ManagementGroupStore::create_group only rejects an empty name) and was
 * concatenated unescaped into the Settings "management-groups" fragment —
 * both as element text and inside the `hx-confirm` attribute, and again in
 * the "Create group" form's parent <option> list — while a sibling render
 * path elsewhere in this same file already escapes group names correctly.
 * Fixed by routing every render of a group's name/id through html_escape().
 *
 * PG-gated (ManagementGroupStore is a migrated Postgres store, ADR-0042):
 * skips when YUZU_TEST_POSTGRES_DSN is unset, fails when it is set but
 * broken. See test_management_group_store.cpp for the store-level template.
 */

#include "settings_routes.hpp"

#include "collection_settings_orphan_owner.hpp"
#include "management_group_store.hpp"
#include "software_collection_settings_store.hpp"
#include "mgmt_group_cascade_rows.hpp"
#include "pg/pg_pool.hpp"
#include "test_route_sink.hpp"
#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auto_approve.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <cstdio>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;

namespace {

// Pre-migrated template — see test_management_group_store.cpp's identical
// `mgmt_tpl` (a separate template key ("mgmtgroupstoreroutes") because
// PgTestTemplate replay-verifies a shared key's setup by structural
// fingerprint — an identical-looking lambda in a different TU is a
// different setup, not guaranteed to replay identically).
yuzu::test::PgTestTemplate mgmt_routes_tpl{"mgmtgroupstoreroutes", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ManagementGroupStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("mgmtgroupstoreroutes template: store failed to migrate");
}};

// One call the routes layer made to the bool-returning audit hook (the audit-first path).
struct AuditRow {
    std::string action;
    std::string result;
    std::string target_type;
    std::string target_id;
    std::string detail;
    bool stored{true}; // false: the hook refused the write (a failure-injection switch)
    // Who the row names: the re-resolving hook models production (the CURRENT session, empty once
    // it is gone), the session-bound writer stamps the session it is handed.
    std::string principal;
    bool bound{false}; // true: written through the session-bound writer
};

struct MgmtGroupsHarness {
    PgPool pool;
    ManagementGroupStore mgmt_group_store;
    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    // Declared BEFORE `routes`: the audit callbacks `routes` holds record into it, so it must
    // outlive them (members are destroyed in reverse order of declaration).
    std::vector<AuditRow> calls;
    SettingsRoutes routes;
    yuzu::server::test::TestRouteSink sink;

    // Failure injection for the audit-first create (#7074), copied from the users harness
    // (test_settings_routes_users.cpp): every call to the bool-returning audit hook lands in
    // `calls`; the two switches make the `attempted` row or the outcome rows unstorable.
    bool attempt_audit_ok{true};
    bool outcome_audit_ok{true};
    /// The per-grant `management_group.role_cascade_removed` rows of a group delete cannot be stored.
    bool fail_unassign_rows{false};
    /// Cascade rows: the hook refuses the row with this zero-based index and every later one
    /// (SIZE_MAX: never), and counts every attempt.
    std::size_t fail_cascade_from{static_cast<std::size_t>(-1)};
    std::size_t cascade_attempts{0};
    /// Every (securable, operation) the permission callback was asked, in order.
    std::vector<std::string> perm_asked;
    // The session / the grant disappear once an `attempted` row has been STORED (the audit write
    // can wait on the pool, so authority is decided again after it). They write their own 401 /
    // 403 into the response, as the production callbacks do.
    bool session_gone_after_attempt{false};
    bool perm_revoked_after_attempt{false};
    /// The grant is absent from the first check (a caller without the permission): the callback
    /// writes its own 403, as the production one does.
    bool perm_denied{false};
    /// After an `attempted` row is stored the request resolves to a DIFFERENT principal
    /// ("intruder"): the production resolver falls through cookie -> Bearer -> X-Yuzu-Token, so
    /// with the first credential gone a second credential on the same request resolves.
    bool other_principal_after_attempt{false};
    /// The session is gone only AFTER the route's post-attempted re-check passed (the re-check is
    /// the first session resolution once an `attempted` row is stored): the window in which the
    /// outcome row is written. A row the re-resolving hook stamps from then on names nobody, so a
    /// row that names the session went through the session-bound writer.
    bool session_gone_after_recheck{false};
    /// The session is already gone when the `attempted` row itself is written (it lapsed in the
    /// window after the route resolved it): the re-resolving hook names nobody on an `attempted`
    /// row, so a row that names the session went through the session-bound writer.
    bool session_gone_at_attempted{false};
    std::size_t post_attempted_auth_calls{0};
    /// The FIRST session resolution answers no session and writes the 401 itself, as the
    /// production callback does; every later call would answer a session. A route that carries on
    /// past that first answer would store rows and create the group.
    bool no_session_on_first_auth_call{false};
    std::size_t auth_calls{0};
    /// Runs ONCE, the first time the session is resolved after an `attempted` row is stored: the
    /// deterministic injection point for a change that lands between the route's pre-check and
    /// its insert (e.g. deleting the parent group).
    std::function<void()> after_attempted_hook{};

    /// Rows the hook actually stored, in order.
    std::vector<AuditRow> stored() const {
        std::vector<AuditRow> out;
        for (const auto& c : calls)
            if (c.stored)
                out.push_back(c);
        return out;
    }
    /// Every management_group.create row stored, of any result.
    std::vector<AuditRow> create_rows() const {
        std::vector<AuditRow> out;
        for (const auto& c : stored())
            if (c.action == "management_group.create")
                out.push_back(c);
        return out;
    }
    bool attempted_stored() const {
        for (const auto& c : calls)
            if (c.stored && c.result == "attempted")
                return true;
        return false;
    }

    explicit MgmtGroupsHarness(const std::string& dsn)
        : pool({.conninfo = dsn, .size = 4}), mgmt_group_store(pool) {
        REQUIRE(mgmt_group_store.is_open());

        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (no_session_on_first_auth_call && auth_calls++ == 0) {
                res.status = 401;
                return std::nullopt;
            }
            if (after_attempted_hook && attempted_stored()) {
                auto hook = std::move(after_attempted_hook);
                after_attempted_hook = nullptr;
                hook();
            }
            if (session_gone_after_attempt && attempted_stored()) {
                res.status = 401;
                return std::nullopt;
            }
            if (attempted_stored())
                ++post_attempted_auth_calls;
            auth::Session s;
            s.username = (other_principal_after_attempt && attempted_stored()) ? "intruder" : "admin";
            s.role = auth::Role::admin;
            return s;
        };
        auto admin_fn = [](const httplib::Request&, httplib::Response&) { return true; };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& securable, const std::string& operation) {
            perm_asked.push_back(securable + "/" + operation);
            if (perm_denied || (perm_revoked_after_attempt && attempted_stored())) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) {
            return true;
        };
        auto audit_read_fn = [this](const httplib::Request&, const std::string& action,
                                    const std::string& result, const std::string& target_type,
                                    const std::string& target_id,
                                    const std::string& detail) -> bool {
            const bool attempted = result == "attempted";
            const bool cascade = action == "management_group.role_cascade_removed";
            const bool ok = (attempted ? attempt_audit_ok : outcome_audit_ok) &&
                            !(fail_unassign_rows && cascade) &&
                            !(cascade && cascade_attempts++ >= fail_cascade_from);
            const bool alive = !(session_gone_after_attempt && attempted_stored()) &&
                               !(session_gone_after_recheck && post_attempted_auth_calls > 0) &&
                               !(session_gone_at_attempted && attempted);
            calls.push_back({action, result, target_type, target_id, detail, ok,
                             alive ? "admin" : "", /*bound=*/false});
            return ok;
        };
        // The session-bound writer, as `AuthRoutes::audit_as_session_fn()` is wired in production.
        // It writes every row of the create, the `attempted` row included, so the same two
        // switches govern it as govern the re-resolving hook.
        routes.set_audit_as_session_fn(
            [this](const httplib::Request&, const auth::Session& session, const std::string&,
                   const std::string& action, const std::string& result,
                   const std::string& target_type, const std::string& target_id,
                   const std::string& detail) -> bool {
                const bool cascade = action == "management_group.role_cascade_removed";
                const bool ok = (result == "attempted" ? attempt_audit_ok : outcome_audit_ok) &&
                                !(fail_unassign_rows && cascade) &&
                                !(cascade && cascade_attempts++ >= fail_cascade_from);
                calls.push_back({action, result, target_type, target_id, detail, ok,
                                 session.username, /*bound=*/true});
                return ok;
            });
        routes.register_routes(sink, auth_fn, admin_fn, perm_fn, audit_fn, cfg, auth_mgr,
                               auto_approve,
                               /*api_token_store=*/nullptr, &mgmt_group_store,
                               /*tag_store=*/nullptr,
                               /*update_registry=*/nullptr, /*runtime_config_store=*/nullptr,
                               /*audit_store=*/nullptr,
                               /*gateway_enabled=*/false, []() -> std::size_t { return 0; },
                               []() -> std::string { return "[]"; }, oidc_mu, oidc_provider,
                               /*metrics_registry=*/nullptr, /*step_up_fn=*/{}, audit_read_fn);
    }

    /// POST the create form. A form body needs its content type spelled out (test_route_sink.hpp).
    auto create(const std::string& name, const std::string& parent_id = {}) {
        return sink.Post("/api/settings/management-groups",
                         "name=" + httplib::encode_uri_component(name) +
                             "&parent_id=" + parent_id + "&membership_type=static",
                         "application/x-www-form-urlencoded");
    }
    /// DELETE the Settings form's way (hx-delete on the group's button).
    auto del(const std::string& id) { return sink.Delete("/api/settings/management-groups/" + id); }
    /// Every management_group.delete row stored, of any result.
    std::vector<AuditRow> delete_rows() const {
        std::vector<AuditRow> out;
        for (const auto& c : stored())
            if (c.action == "management_group.delete")
                out.push_back(c);
        return out;
    }
    bool group_id_exists(const std::string& id) const {
        return mgmt_group_store.get_group(id).has_value();
    }
    /// Names of every group in the store.
    std::vector<std::string> group_names() const {
        std::vector<std::string> out;
        for (const auto& g : mgmt_group_store.list_groups())
            out.push_back(g.name);
        return out;
    }
};

/// The `showToast` payload of an `HX-Trigger` response header, parsed: the header is JSON, so the
/// message and level are asserted as fields, not as substrings of the raw text.
nlohmann::json toast_of(const httplib::Response& res) {
    const auto header = res.get_header_value("HX-Trigger");
    const auto parsed = nlohmann::json::parse(header, nullptr, /*allow_exceptions=*/false);
    REQUIRE_FALSE(parsed.is_discarded());
    REQUIRE(parsed.is_object());
    REQUIRE(parsed.contains("showToast"));
    return parsed.at("showToast");
}

// Runs `sql` on the test database over its own connection (the harness pool is not reachable).
void exec_sql(const std::string& dsn, const char* sql) {
    std::unique_ptr<PGconn, decltype(&PQfinish)> conn{PQconnectdb(dsn.c_str()), &PQfinish};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    std::unique_ptr<PGresult, decltype(&PQclear)> r{PQexec(conn.get(), sql), &PQclear};
    REQUIRE(PQresultStatus(r.get()) == PGRES_COMMAND_OK);
}

// The same statement for a caller that runs INSIDE a route handler (an `after_attempted_hook`):
// CHECK, never REQUIRE, so a failure is reported without throwing through the handler.
void exec_sql_in_hook(const std::string& dsn, const char* sql) {
    std::unique_ptr<PGconn, decltype(&PQfinish)> conn{PQconnectdb(dsn.c_str()), &PQfinish};
    const bool connected = PQstatus(conn.get()) == CONNECTION_OK;
    CHECK(connected);
    if (!connected)
        return;
    std::unique_ptr<PGresult, decltype(&PQclear)> r{PQexec(conn.get(), sql), &PQclear};
    CHECK(PQresultStatus(r.get()) == PGRES_COMMAND_OK);
}

} // namespace

TEST_CASE(
    "management-groups fragment: a group list that cannot be read is not shown as zero groups",
    "[pg][settings][management-groups][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup g;
    g.name = "still-here";
    g.membership_type = "static";
    REQUIRE(h.mgmt_group_store.create_group(g).has_value());

    {
        std::vector<decltype(h.pool.acquire())> held; // every connection of the store's own pool
        for (std::size_t i = 0; i < h.pool.size(); ++i) {
            held.push_back(h.pool.acquire());
            REQUIRE(held.back());
        }
        auto res = h.sink.Get("/fragments/settings/management-groups");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("could not be read") != std::string::npos);
        CHECK(res->body.find("Total groups") == std::string::npos);
    }
    // With the pool back, the same page lists the group.
    auto res = h.sink.Get("/fragments/settings/management-groups");
    REQUIRE(res);
    CHECK(res->body.find("still-here") != std::string::npos);
    CHECK(res->body.find("could not be read") == std::string::npos);
}

TEST_CASE("management-groups fragment: member counts that cannot be read are not shown as zero",
          "[pg][settings][management-groups][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup g;
    g.name = "counted-group";
    g.membership_type = "static";
    const auto gid = h.mgmt_group_store.create_group(g);
    REQUIRE(gid.has_value());
    REQUIRE(h.mgmt_group_store.add_member(*gid, "agent-counted-1").has_value());

    {
        auto res = h.sink.Get("/fragments/settings/management-groups");
        REQUIRE(res);
        CHECK(res->body.find("counted-group") != std::string::npos);
        CHECK(res->body.find("Total memberships: 1") != std::string::npos);
    }
    // The group list still reads, but the member table does not: no "Members 0" row, no
    // "Total memberships: 0".
    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_group_members CASCADE");
    auto res = h.sink.Get("/fragments/settings/management-groups");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("could not be read") != std::string::npos);
    CHECK(res->body.find("Total memberships") == std::string::npos);
    CHECK(res->body.find("counted-group") == std::string::npos);
}

TEST_CASE("management-groups fragment escapes a name containing markup",
          "[pg][settings][management-groups][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup g;
    g.name = "<script>alert(1)</script>";
    g.membership_type = "static";
    auto created = h.mgmt_group_store.create_group(g);
    REQUIRE(created.has_value());

    auto res = h.sink.Get("/fragments/settings/management-groups");
    REQUIRE(res);
    CHECK(res->status == 200);
    // The raw payload must never reach the response body verbatim.
    CHECK(res->body.find("<script>alert(1)</script>") == std::string::npos);
    // It must appear in its escaped form as element text.
    CHECK(res->body.find("&lt;script&gt;alert(1)&lt;/script&gt;") != std::string::npos);
}

TEST_CASE("management-groups fragment escapes a name that breaks out of an HTML attribute",
          "[pg][settings][management-groups][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup g;
    // A double-quote breaks out of the hx-confirm="..." attribute; the
    // payload after it would otherwise land as a new, attacker-controlled
    // attribute/tag in the button's opening tag.
    g.name = "x\" onmouseover=\"alert(1)";
    g.membership_type = "static";
    auto created = h.mgmt_group_store.create_group(g);
    REQUIRE(created.has_value());

    auto res = h.sink.Get("/fragments/settings/management-groups");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("onmouseover=\"alert(1)") == std::string::npos);
    // Pin the specific escaped payload, not just any "&quot;" in the
    // fragment — a bare substring check would trivially pass once any
    // other markup in the page emits one.
    CHECK(res->body.find("x&quot; onmouseover=&quot;alert(1)") != std::string::npos);
}

TEST_CASE("create-group form's parent <option> list escapes group names",
          "[pg][settings][management-groups][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup g;
    g.name = "<b>evil</b>";
    g.membership_type = "static";
    auto created = h.mgmt_group_store.create_group(g);
    REQUIRE(created.has_value());

    auto res = h.sink.Get("/fragments/settings/management-groups");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("<option value=\"" + *created + "\"><b>evil</b></option>") ==
          std::string::npos);
    // Pin the escaped payload to this specific <option>, not just anywhere
    // in the fragment — the tree-row text (test above) also escapes the
    // same name, so a bare substring check wouldn't discriminate the two
    // render sites.
    CHECK(res->body.find("<option value=\"" + *created +
                          "\">&lt;b&gt;evil&lt;/b&gt;</option>") != std::string::npos);
}

// ---------------------------------------------------------------------------------------------
// #7074: Settings create is audit-first. Twins: POST /api/v1/management-groups (REST) and the MCP
// create_management_group tool; same verb, row strings, order and fixed failure tokens.
// ---------------------------------------------------------------------------------------------

namespace {
constexpr const char* kMarkupName = "<img src=x onerror=1>";
} // namespace

TEST_CASE("Settings group create: an unstorable attempted row refuses with 503, a toast, and "
          "creates nothing",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.attempt_audit_ok = false;

    auto res = h.create("Audit Down");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    // htmx drops a 5xx body, so the operator's only view of the refusal is the toast.
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "error");
    CHECK(toast.value("message", "") == "Audit log unavailable: the group was not created");
    CHECK(res->body.find("audit log unavailable") != std::string::npos);

    CHECK(h.group_names().empty());
    // Exactly one attempt, the failing attempted row; no outcome row of any result.
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0].action == "management_group.create");
    CHECK(h.calls[0].result == "attempted");
    CHECK_FALSE(h.calls[0].stored);
    CHECK(h.stored().empty());
}

// What this proves: a refusal's text is a fixed literal, so the caller's raw name and parent id
// are never echoed. It does NOT prove html_escape ran (no refusal text here contains markup for
// it to escape), so a removed html_escape on the refusal span would not fail this test.
TEST_CASE("Settings group create: refusals decided without a write burn no audit row and do not "
          "echo the raw name or parent id",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());

    SECTION("empty name") {
        auto res = h.create("");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("Name required") != std::string::npos);
    }
    SECTION("unknown parent (a parent id that would inject markup)") {
        auto res = h.create("Orphan", kMarkupName);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("<span class=\"feedback-error\">parent group not found</span>") !=
              std::string::npos);
        CHECK(res->body.find("<img") == std::string::npos);
    }
    SECTION("unknown parent, markup name") {
        auto res = h.create(kMarkupName, "does-not-exist");
        REQUIRE(res);
        CHECK(res->body.find("parent group not found") != std::string::npos);
        CHECK(res->body.find("<img") == std::string::npos);
    }
    SECTION("a membership_type outside {static, dynamic} (SG-5)") {
        for (const char* bad : {"manual", "Static", "DYNAMIC", "%20static"}) {
            INFO("membership_type=" << bad);
            auto res = h.sink.Post("/api/settings/management-groups",
                                   std::string("name=Typed&parent_id=&membership_type=") + bad,
                                   "application/x-www-form-urlencoded");
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->body.find("<span class=\"feedback-error\">membership_type must be "
                                 "&#39;static&#39; or &#39;dynamic&#39;</span>") !=
                  std::string::npos);
        }
        CHECK(h.group_names().empty());
    }
    SECTION("hierarchy depth overflow") {
        std::string prev_id;
        for (int i = 0; i < 5; ++i) {
            ManagementGroup g;
            g.name = "Chain " + std::to_string(i);
            g.membership_type = "static";
            g.parent_id = prev_id;
            auto r = h.mgmt_group_store.create_group(g);
            REQUIRE(r.has_value());
            prev_id = *r;
        }
        auto res = h.create(kMarkupName, prev_id);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("<span class=\"feedback-error\">maximum hierarchy depth (5) "
                             "exceeded</span>") != std::string::npos);
        CHECK(res->body.find("<img") == std::string::npos);
        CHECK(h.group_names().size() == 5);
    }
    // Nothing was written: no management_group.create row of any result, and no hook call at all.
    CHECK(h.calls.empty());
    CHECK(h.create_rows().empty());
}

TEST_CASE("Settings group create: a store that cannot answer the validation refuses with fixed "
          "text, a toast and no row",
          "[settings][management-groups][mgmt-audit-first][degrade]") {
    // No database: a construct-invalid pool makes the store report "database not open", a store
    // fault by mgmt_group_error_is_store_fault, which validate_new_group returns first.
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore closed_store{pool};
    REQUIRE(!closed_store.is_open());

    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    // Declared BEFORE `routes`: the audit callback registered below captures it by reference, and
    // `routes` (which holds that callback) must be destroyed first.
    std::vector<AuditRow> calls;
    SettingsRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    auto auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "admin";
        s.role = auth::Role::admin;
        return s;
    };
    auto admin_fn = [](const httplib::Request&, httplib::Response&) { return true; };
    auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) { return true; };
    auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&) {
        return true;
    };
    auto audit_read_fn = [&calls](const httplib::Request&, const std::string& a,
                                  const std::string& r, const std::string& tt,
                                  const std::string& ti, const std::string& d) -> bool {
        calls.push_back({a, r, tt, ti, d, true});
        return true;
    };
    routes.register_routes(sink, auth_fn, admin_fn, perm_fn, audit_fn, cfg, auth_mgr,
                           auto_approve,
                           /*api_token_store=*/nullptr, &closed_store, /*tag_store=*/nullptr,
                           /*update_registry=*/nullptr, /*runtime_config_store=*/nullptr,
                           /*audit_store=*/nullptr,
                           /*gateway_enabled=*/false, []() -> std::size_t { return 0; },
                           []() -> std::string { return "[]"; }, oidc_mu, oidc_provider,
                           /*metrics_registry=*/nullptr, /*step_up_fn=*/{}, audit_read_fn);

    auto res = sink.Post("/api/settings/management-groups",
                         "name=Closed&parent_id=&membership_type=static",
                         "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    CHECK(res->body.find("database not open") == std::string::npos);
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "error");
    CHECK(toast.value("message", "") == "Management group store unavailable, try again");
    CHECK(calls.empty());
}

TEST_CASE("Settings group create: a duplicate name writes attempted then failure/name_conflict",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup first;
    first.name = kMarkupName;
    first.membership_type = "static";
    REQUIRE(h.mgmt_group_store.create_group(first).has_value());

    auto res = h.create(kMarkupName);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("<span class=\"feedback-error\">a group with that name already "
                         "exists</span>") != std::string::npos);
    CHECK(res->body.find("<img") == std::string::npos);
    CHECK(h.group_names().size() == 1);

    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].target_type == "ManagementGroup");
    CHECK(rows[0].target_id.empty());
    CHECK(rows[0].detail == kMarkupName); // the raw name, the existing contract
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id.empty());
    CHECK(rows[1].detail == std::string("name_conflict ") + kMarkupName);
}

TEST_CASE("Settings group create: success writes attempted then success with the new id",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());

    auto res = h.create(kMarkupName);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(res->get_header_value("HX-Trigger").empty());
    // The refreshed section, with the name escaped.
    CHECK(res->body.find("&lt;img src=x onerror=1&gt;") != std::string::npos);
    CHECK(res->body.find("<img") == std::string::npos);

    const auto groups = h.mgmt_group_store.list_groups();
    REQUIRE(groups.size() == 1);
    CHECK(groups[0].name == kMarkupName);
    CHECK(groups[0].created_by == "admin");

    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].target_id.empty());
    CHECK(rows[0].detail == kMarkupName);
    CHECK(rows[1].result == "success");
    CHECK(rows[1].target_type == "ManagementGroup");
    CHECK(rows[1].target_id == groups[0].id);
    CHECK(rows[1].detail == kMarkupName);
}

TEST_CASE("Settings group create: a lost outcome row keeps the success and shows a warning toast",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.outcome_audit_ok = false;

    auto res = h.create("Outcome Lost");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "warning");
    CHECK(toast.value("message", "") == "Group created, but its audit record could not be stored");
    CHECK(res->body.find("Outcome Lost") != std::string::npos); // the refreshed section

    // Nothing rolled back; the attempted row stands as "started, outcome unknown".
    CHECK(h.group_names() == std::vector<std::string>{"Outcome Lost"});
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[0].result == "attempted");
    CHECK(h.calls[0].stored);
    CHECK(h.calls[1].result == "success");
    CHECK_FALSE(h.calls[1].stored);
}

TEST_CASE("Settings group create: a store fault answers fixed text, writes failure/store_error "
          "and leaks no database text",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    // With no parent, validate_new_group reads nothing, so the fault surfaces in the insert.
    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_groups CASCADE");

    yuzu::test::LogCapture cap;
    auto res = h.create("Store Down");
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 200);
    // The cause is recorded in the server log (not on the page, the toast or the audit rows).
    CHECK(cap.text().find("management_group.create store fault: failed to create group") !=
          std::string::npos);
    CHECK(cap.text().find("does not exist") != std::string::npos);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    for (const char* leak : {"relation \"", "does not exist", "management_groups", "ERROR",
                             "failed to create group"})
        CHECK(res->body.find(leak) == std::string::npos);
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "error");
    CHECK(toast.value("message", "") == "Management group store unavailable, try again");
    for (const char* leak : {"relation \"", "does not exist", "management_groups", "ERROR"})
        CHECK(toast.dump().find(leak) == std::string::npos);

    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id.empty());
    CHECK(rows[1].detail == "store_error Store Down");
}

TEST_CASE("Settings group create: a session or grant gone after the attempted row creates "
          "nothing and writes a revoked failure row",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());

    SECTION("session gone") {
        h.session_gone_after_attempt = true;
        auto res = h.create("Session Gone");
        REQUIRE(res);
        CHECK(res->status == 401);
        // htmx drops a 4xx body: the refusal must carry a fixed-text toast (K2, PR #7920).
        const auto toast = toast_of(*res);
        CHECK(toast.at("message") == "Session no longer valid: the group was not created");
        CHECK(toast.at("level") == "error");
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].target_id.empty());
        CHECK(rows[1].detail == "session_revoked Session Gone");
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempt = true;
        auto res = h.create("Grant Gone");
        REQUIRE(res);
        CHECK(res->status == 403);
        const auto toast = toast_of(*res);
        CHECK(toast.at("message") == "Permission revoked: the group was not created");
        CHECK(toast.at("level") == "error");
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].target_id.empty());
        CHECK(rows[1].detail == "permission_revoked Grant Gone");
        CHECK(rows[1].bound);
    }
    CHECK(h.group_names().empty());
}

TEST_CASE("Settings group create: a different principal at the post-attempted recheck creates "
          "nothing and writes a session_revoked row naming the original principal",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.other_principal_after_attempt = true;

    auto res = h.create("Other Principal");
    REQUIRE(res);
    CHECK(res->status == 401);
    const auto toast = toast_of(*res);
    CHECK(toast.at("message") == "Session no longer valid: the group was not created");
    CHECK(toast.at("level") == "error");
    CHECK(h.group_names().empty());
    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id.empty());
    CHECK(rows[1].detail == "session_revoked Other Principal");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "admin");
    CHECK(h.create_rows().back().result != "success");
}

TEST_CASE("Settings group create: no session on the first resolution answers the 401 before any "
          "audit row and creates nothing",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.no_session_on_first_auth_call = true;

    auto res = h.create("Never Authenticated");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.calls.empty()); // neither an attempted row nor a failure row, stored or refused
    CHECK(h.auth_calls == 1); // the route stopped at the first answer
    CHECK(h.group_names().empty());
}

TEST_CASE("Settings group create: a missing group store refuses with the fixed text, a toast "
          "and no audit row",
          "[settings][management-groups][mgmt-audit-first]") {
    // No Postgres needed: the route is registered with a null group store.
    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    yuzu::server::test::TestRouteSink sink;
    std::vector<AuditRow> calls;

    auto auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "admin";
        s.role = auth::Role::admin;
        return s;
    };
    auto admin_fn = [](const httplib::Request&, httplib::Response&) { return true; };
    auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) { return true; };
    auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&) {
        return true;
    };
    auto audit_read_fn = [&calls](const httplib::Request&, const std::string& action,
                                  const std::string& result, const std::string& target_type,
                                  const std::string& target_id,
                                  const std::string& detail) -> bool {
        calls.push_back({action, result, target_type, target_id, detail, true});
        return true;
    };
    SettingsRoutes routes;
    routes.register_routes(sink, auth_fn, admin_fn, perm_fn, audit_fn, cfg, auth_mgr, auto_approve,
                           /*api_token_store=*/nullptr, /*mgmt_group_store=*/nullptr,
                           /*tag_store=*/nullptr,
                           /*update_registry=*/nullptr, /*runtime_config_store=*/nullptr,
                           /*audit_store=*/nullptr,
                           /*gateway_enabled=*/false, []() -> std::size_t { return 0; },
                           []() -> std::string { return "[]"; }, oidc_mu, oidc_provider,
                           /*metrics_registry=*/nullptr, /*step_up_fn=*/{}, audit_read_fn);

    auto res = sink.Post("/api/settings/management-groups", "name=NoStore&membership_type=static",
                         "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "error");
    CHECK(toast.value("message", "") == "Management group store unavailable, try again");
    CHECK(calls.empty());
}

TEST_CASE("Settings group create: an over-long or unclean name or parent id is refused with fixed "
          "text, no row and no group",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const std::string fixed_name_text =
        "group name must be at most 256 bytes and must not contain control characters or invalid "
        "UTF-8";

    // No multi-MiB case: httplib answers 413 to an urlencoded body over its own cap before the
    // handler runs (and the sink models that), so a larger form never reaches this route.
    SECTION("257 B, 300 B and 3 KB names; 256 B is accepted") {
        for (const std::size_t n : {std::size_t{257}, std::size_t{300}, std::size_t{3 * 1024}}) {
            auto res = h.create(std::string(n, 'n'));
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->body ==
                  "<span class=\"feedback-error\">" + fixed_name_text + "</span>");
        }
        CHECK(h.calls.empty());
        CHECK(h.group_names().empty());

        auto ok = h.create(std::string(256, 'n'));
        REQUIRE(ok);
        CHECK(h.create_rows().size() == 2); // attempted + success
        CHECK(h.group_names().size() == 1);
    }
    SECTION("a 20-iteration retry loop of 3 KB names writes no row") {
        for (int i = 0; i < 20; ++i) {
            auto res = h.create(std::string(3 * 1024, 'r'));
            REQUIRE(res);
            CHECK(res->body.find(fixed_name_text) != std::string::npos);
        }
        CHECK(h.calls.empty());
        CHECK(h.group_names().empty());
    }
    SECTION("a newline, a NUL, a DEL and invalid UTF-8 in the name") {
        for (const auto& name :
             {std::string("line1\nline2"), std::string("nul\0byte", 8), std::string("del\x7f"),
              std::string("bad\xff\xfe utf8")}) {
            auto res = h.create(name);
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->body.find(fixed_name_text) != std::string::npos);
        }
        CHECK(h.calls.empty());
        CHECK(h.group_names().empty());
    }
    SECTION("an over-long or unclean parent id names no group") {
        for (const auto& pid : {std::string(300, 'a'), std::string(3 * 1024, 'b'),
                                std::string("ab\ncd"), std::string("bad\xff")}) {
            auto res = h.sink.Post("/api/settings/management-groups",
                                   "name=Child&parent_id=" + httplib::encode_uri_component(pid) +
                                       "&membership_type=static",
                                   "application/x-www-form-urlencoded");
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->body ==
                  "<span class=\"feedback-error\">parent group not found</span>");
        }
        CHECK(h.calls.empty());
        CHECK(h.group_names().empty());
    }
}

TEST_CASE("Settings group create: a parent deleted between the check and the insert refuses with "
          "attempted then failure/validation_refused and creates no group",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    bool deleted = false; // before `h`: the hook below captures it and `h` is destroyed first
    MgmtGroupsHarness h(db.dsn());
    ManagementGroup parent;
    parent.name = "Vanishing Parent";
    parent.membership_type = "static";
    const auto parent_id = h.mgmt_group_store.create_group(parent);
    REQUIRE(parent_id.has_value());
    h.after_attempted_hook = [&]() {
        deleted = h.mgmt_group_store.delete_group(*parent_id).has_value();
    };

    auto res = h.create("Orphaned Child", *parent_id);
    REQUIRE(res);
    REQUIRE(deleted);
    CHECK(res->status == 200);
    CHECK(res->body == "<span class=\"feedback-error\">parent group not found</span>");

    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id.empty());
    CHECK(rows[1].detail == "validation_refused Orphaned Child");
    CHECK(h.group_names().empty());
}

TEST_CASE("Settings group create: the session_revoked and permission_revoked failure rows name the "
          "principal of the attempted row",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());

    SECTION("session revoked") {
        h.session_gone_after_attempt = true;
        auto res = h.create("Revoked Session");
        REQUIRE(res);
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].principal == "admin");
        CHECK(rows[1].detail == "session_revoked Revoked Session");
        CHECK(rows[1].bound); // a re-resolved row would name nobody here
        CHECK(rows[1].principal == "admin");
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(rows[1].target_id == rows[0].target_id);
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempt = true;
        auto res = h.create("Revoked Perm");
        REQUIRE(res);
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "permission_revoked Revoked Perm");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == rows[0].principal);
        CHECK(rows[1].principal == "admin");
    }
    CHECK(h.group_names().empty());
}

// ── Every row after the attempted row is written through the session-bound writer ──────────────
// The re-check passes, then the session lapses (create_group can wait up to 4 s on the pool). The
// harness's re-resolving hook models production (it names nobody once the session is gone), so
// these cases fail on a route that writes any outcome row through `audit_read_fn_`.

TEST_CASE("Settings group create: the success and failure outcome rows are session-bound and name "
          "the attempted row's principal",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.session_gone_after_recheck = true;

    SECTION("success row") {
        auto res = h.create("Bound Success");
        REQUIRE(res);
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[0].result == "attempted");
        CHECK(rows[0].principal == "admin");
        CHECK(rows[1].result == "success");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == "admin");
        CHECK(rows[1].principal == rows[0].principal);
    }
    SECTION("name_conflict failure row") {
        ManagementGroup first;
        first.name = "Bound Dup";
        first.membership_type = "static";
        REQUIRE(h.mgmt_group_store.create_group(first).has_value());
        auto res = h.create("Bound Dup");
        REQUIRE(res);
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].bound);
        CHECK(rows[1].principal == rows[0].principal);
    }
}

// The route resolves the session before the `attempted` row, and the row can wait on the audit
// pool, so the session can lapse in between: the re-resolving hook would stamp an empty principal
// on the `attempted` row while every later row names the user. The harness hook models that, so
// this case fails on a route that writes the `attempted` row through `audit_read_fn_`.
TEST_CASE("Settings group create: the attempted row is written through the session-bound writer "
          "and names the principal when the session lapsed before it",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    h.session_gone_at_attempted = true;
    h.session_gone_after_attempt = true; // the re-check then refuses

    auto res = h.create("Attempt Bound");
    REQUIRE(res);
    const auto rows = h.create_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].bound);
    CHECK(rows[0].principal == "admin");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == rows[0].principal);
    CHECK(h.group_names().empty());
}

// A create's target_id is empty on both rows, so the group name is what pairs a failure row with
// its attempted row: detail is "<token> <name>", the name being the bounded clean-text value the
// attempted row carries.
TEST_CASE("Settings group create: a failure row's detail is the token, a space and the group name "
          "the attempted row carries",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    for (const char* n : {"Pair A", "Pair B"}) {
        ManagementGroup first;
        first.name = n;
        first.membership_type = "static";
        REQUIRE(h.mgmt_group_store.create_group(first).has_value());
    }

    std::vector<std::string> details;
    for (const std::string& name : {std::string("Pair A"), std::string("Pair B")}) {
        h.calls.clear();
        auto res = h.create(name);
        REQUIRE(res);
        const auto rows = h.create_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "name_conflict " + name);
        CHECK(rows[1].detail == "name_conflict " + rows[0].detail);
        for (const unsigned char c : rows[1].detail) {
            CHECK(c > 0x1F);
            CHECK(c != 0x7F);
        }
        details.push_back(rows[1].detail);
    }
    CHECK(details[0] != details[1]);
}

// ---------------------------------------------------------------------------------------------
// The Settings page group delete is audit-first like create, and writes the same rows as
// DELETE /api/v1/management-groups/{id} (test_rest_mgmt_group_audit_first.cpp): an `attempted`
// row before the delete, the session and the permission decided again, the outcome row, and a
// key of `members=<n> descendants=<n> name=<group name>` on every row.
// ---------------------------------------------------------------------------------------------

namespace {
std::string make_group(MgmtGroupsHarness& h, const std::string& name,
                       const std::string& parent = {}) {
    ManagementGroup g;
    g.name = name;
    g.parent_id = parent;
    g.membership_type = "static";
    g.created_by = "admin";
    auto id = h.mgmt_group_store.create_group(g);
    REQUIRE(id.has_value());
    return *id;
}

/// None of the strings a database error could carry reaches the page, the toast or a row.
void expect_no_database_text(const httplib::Response& res, const std::vector<AuditRow>& rows) {
    for (const char* leak : {"relation \"", "does not exist", "management_groups", "ERROR",
                             "delete failed", "query failed", "mg_renamed"}) {
        CHECK(res.body.find(leak) == std::string::npos);
        CHECK(res.get_header_value("HX-Trigger").find(leak) == std::string::npos);
        for (const auto& r : rows)
            CHECK(r.detail.find(leak) == std::string::npos);
    }
}
} // namespace

TEST_CASE("Settings group delete: an unstorable attempted row refuses with 503, a toast and "
          "deletes nothing",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Audit Down");
    h.attempt_audit_ok = false;

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "error");
    CHECK(toast.value("message", "") == "Audit log unavailable: the group was not deleted");

    CHECK(h.group_id_exists(gid));
    REQUIRE(h.calls.size() == 1); // exactly the failing attempted row, no outcome row
    CHECK(h.calls[0].action == "management_group.delete");
    CHECK(h.calls[0].result == "attempted");
    CHECK_FALSE(h.calls[0].stored);
    CHECK(h.stored().empty());
}

TEST_CASE("Settings group delete: success writes attempted then success with the id and the "
          "counts, and refreshes the section",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto parent = make_group(h, kMarkupName);
    const auto child = make_group(h, "Delete Child", parent);
    REQUIRE(h.mgmt_group_store.add_member(parent, "agent-1").has_value());
    REQUIRE(h.mgmt_group_store.add_member(child, "agent-2").has_value());
    GroupRoleAssignment grant;
    grant.group_id = parent;
    grant.principal_type = "user";
    grant.principal_id = "alice";
    grant.role_name = "Operator";
    REQUIRE(h.mgmt_group_store.assign_role(grant).has_value());

    auto res = h.del(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(res->get_header_value("HX-Trigger").empty());
    CHECK(res->body.find("<img") == std::string::npos);
    CHECK_FALSE(h.group_id_exists(parent));
    CHECK_FALSE(h.group_id_exists(child)); // the delete cascades

    const auto rows = h.delete_rows();
    const std::string key = std::string("members=1 descendants=1 name=") + kMarkupName;
    // The success row also carries the number of grants removed (alice's, on the parent).
    const std::string success_key =
        std::string("members=1 descendants=1 roles_removed=1 name=") + kMarkupName;
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[0].target_type == "ManagementGroup");
    CHECK(rows[0].target_id == parent);
    CHECK(rows[0].detail == key);
    CHECK(rows[0].bound);
    CHECK(rows[0].principal == "admin");
    CHECK(rows[1].result == "success");
    CHECK(rows[1].target_id == parent);
    CHECK(rows[1].detail == success_key);
    // The permission callback was asked for ManagementGroup:Delete, before the attempted row and
    // again after it, and for nothing else.
    CHECK(h.perm_asked == std::vector<std::string>{"ManagementGroup/Delete", "ManagementGroup/Delete"});
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "admin");
}

TEST_CASE("Settings group delete: a lost outcome row keeps the delete and shows a warning toast",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Outcome Lost");
    h.outcome_audit_ok = false;

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    const auto toast = toast_of(*res);
    CHECK(toast.value("level", "") == "warning");
    CHECK(toast.value("message", "") == "Group deleted, but its audit record could not be stored");
    CHECK_FALSE(h.group_id_exists(gid));
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[0].result == "attempted");
    CHECK(h.calls[0].stored);
    CHECK(h.calls[1].result == "success");
    CHECK_FALSE(h.calls[1].stored);
}

TEST_CASE("Settings group delete: refusals that need no write leave no audit row, delete nothing "
          "and carry a fixed-text toast",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Refused");

    SECTION("the root group is a 403") {
        auto res = h.del(ManagementGroupStore::kRootGroupId);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(res->body.find("<span class=\"feedback-error\">cannot delete root group</span>") !=
              std::string::npos);
        CHECK(toast_of(*res).value("message", "") == "cannot delete root group");
        CHECK(h.group_id_exists(gid));
    }
    SECTION("an unknown group is a 404") {
        auto res = h.del("deadbeef0000");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("<span class=\"feedback-error\">group not found</span>") !=
              std::string::npos);
        CHECK(toast_of(*res).value("message", "") == "group not found");
        CHECK(h.group_id_exists(gid));
    }
    SECTION("a group id over 256 bytes is a 404") {
        auto res = h.del(std::string(257, 'a'));
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->body.find("group not found") != std::string::npos);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("a caller without ManagementGroup:Delete is a 403") {
        h.perm_denied = true;
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.group_id_exists(gid));
    }
    SECTION("no session on the first resolution is a 401 before any row") {
        h.no_session_on_first_auth_call = true;
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(h.auth_calls == 1); // the route stopped at the first answer
        CHECK(h.group_id_exists(gid));
    }
    SECTION("an unreadable group is a 503 with fixed text, never a 404 or database text") {
        exec_sql(db.dsn(), "DROP TABLE management_group_store.management_groups CASCADE");
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->body.find("<span class=\"feedback-error\">Management group store "
                             "unavailable, try again</span>") != std::string::npos);
        CHECK(toast_of(*res).value("level", "") == "error");
        expect_no_database_text(*res, {});
        // The group table is gone, so the group's existence cannot be asserted here.
    }

    CHECK(h.calls.empty()); // not even a refused attempt
}

TEST_CASE("Settings group delete: a missing group store refuses with the fixed text, a toast and "
          "no audit row",
          "[settings][management-groups][mgmt-audit-first]") {
    // No Postgres needed: the route is registered with a null group store.
    Config cfg{};
    auth::AuthManager auth_mgr{};
    auth::AutoApproveEngine auto_approve{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    yuzu::server::test::TestRouteSink sink;
    std::vector<AuditRow> calls;

    auto auth_fn = [](const httplib::Request&, httplib::Response&) -> std::optional<auth::Session> {
        auth::Session s;
        s.username = "admin";
        s.role = auth::Role::admin;
        return s;
    };
    auto admin_fn = [](const httplib::Request&, httplib::Response&) {
        return true;
    };
    auto perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                      const std::string&) {
        return true;
    };
    auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&) {
        return true;
    };
    auto audit_read_fn = [&calls](const httplib::Request&, const std::string& action,
                                  const std::string& result, const std::string& target_type,
                                  const std::string& target_id, const std::string& detail) -> bool {
        calls.push_back({action, result, target_type, target_id, detail, true});
        return true;
    };
    SettingsRoutes routes;
    routes.register_routes(
        sink, auth_fn, admin_fn, perm_fn, audit_fn, cfg, auth_mgr, auto_approve,
        /*api_token_store=*/nullptr, /*mgmt_group_store=*/nullptr,
        /*tag_store=*/nullptr,
        /*update_registry=*/nullptr, /*runtime_config_store=*/nullptr,
        /*audit_store=*/nullptr,
        /*gateway_enabled=*/false, []() -> std::size_t { return 0; },
        []() -> std::string { return "[]"; }, oidc_mu, oidc_provider,
        /*metrics_registry=*/nullptr, /*step_up_fn=*/{}, audit_read_fn);

    auto res = sink.Delete("/api/settings/management-groups/abc123");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    CHECK(toast_of(*res).value("level", "") == "error");
    CHECK(calls.empty());
}

TEST_CASE("Settings group delete: a store fault on the delete answers 503 with fixed text, writes "
          "failure/store_error and leaks no database text",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Store Down");
    // Between the attempted row and the delete: make the delete itself fail.
    h.after_attempted_hook = [&db] {
        exec_sql_in_hook(db.dsn(),
                         "ALTER TABLE management_group_store.management_groups RENAME TO mg_renamed");
    };

    yuzu::test::LogCapture cap;
    auto res = h.del(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    CHECK(toast_of(*res).value("message", "") == "Management group store unavailable, try again");
    // The cause is recorded in the server log (by the store, once), not on the page, the toast or
    // the audit rows.
    CHECK(cap.text().find("delete_group_recording_grants") != std::string::npos);
    CHECK(cap.text().find("rolled back") != std::string::npos);

    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == "store_error members=0 descendants=0 name=Store Down");
    expect_no_database_text(*res, rows);
}

TEST_CASE("Settings group delete: a group removed between the read and the delete is a 404 with a "
          "group_not_found failure row",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Raced");
    h.after_attempted_hook = [&h, gid] {
        CHECK(h.mgmt_group_store.delete_group(gid).has_value());
    };

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 404);
    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "group_not_found members=0 descendants=0 name=Raced");
}

TEST_CASE("Settings group delete: a session, a different principal or a grant gone after the "
          "attempted row deletes nothing and writes a revoked failure row",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Revoked");
    std::string token;
    int status = 0;
    std::string toast_message;

    SECTION("session gone") {
        h.session_gone_after_attempt = true;
        token = "session_revoked";
        status = 401;
        toast_message = "Session no longer valid: the group was not deleted";
    }
    SECTION("a different principal") {
        h.other_principal_after_attempt = true;
        token = "session_revoked";
        status = 401;
        toast_message = "Session no longer valid: the group was not deleted";
    }
    SECTION("permission revoked") {
        h.perm_revoked_after_attempt = true;
        token = "permission_revoked";
        status = 403;
        toast_message = "Permission revoked: the group was not deleted";
    }

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == status);
    CHECK(toast_of(*res).value("message", "") == toast_message);
    CHECK(h.group_id_exists(gid));

    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].target_id == gid);
    CHECK(rows[1].detail == token + " members=0 descendants=0 name=Revoked");
    CHECK(rows[1].bound);
    CHECK(rows[1].principal == "admin");
}

TEST_CASE("Settings group delete: a member count that cannot be read is unreadable and the "
          "delete still succeeds",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Unreadable Members");
    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_group_members CASCADE");

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(h.group_id_exists(gid));
    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].detail == "members=unreadable descendants=0 name=Unreadable Members");
    CHECK(rows[1].detail == "members=unreadable descendants=0 roles_removed=0 name=Unreadable Members");
}

// ---------------------------------------------------------------------------------------------
// The delete takes the group's role grants (and every descendant's) with it, so it records ONE
// `management_group.role_cascade_removed` row per grant, the same rows as the REST delete
// (test_rest_mgmt_group_audit_first.cpp). The grants are read inside the delete's own
// transaction: a read that fails refuses the delete and nothing is deleted.
// ---------------------------------------------------------------------------------------------

namespace {
constexpr const char* kCascade = "management_group.role_cascade_removed";

std::vector<AuditRow> cascade_rows(const MgmtGroupsHarness& h) {
    std::vector<AuditRow> out;
    for (const auto& c : h.stored())
        if (c.action == kCascade)
            out.push_back(c);
    return out;
}

void grant(MgmtGroupsHarness& h, const std::string& group, const std::string& principal,
           const std::string& role) {
    GroupRoleAssignment a;
    a.group_id = group;
    a.principal_type = "user";
    a.principal_id = principal;
    a.role_name = role;
    REQUIRE(h.mgmt_group_store.assign_role(a).has_value());
}
} // namespace

TEST_CASE("Settings group delete: one cascade row per removed grant, in the deleted group and "
          "below it, after the delete's own success row",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto parent = make_group(h, "Grant Parent");
    const auto child = make_group(h, "Grant Child", parent);
    const auto other = make_group(h, "Grant Other");
    grant(h, parent, "alice", "Operator");
    grant(h, parent, "bob", "Viewer");
    grant(h, child, "carol", "Operator");
    grant(h, other, "dave", "Viewer"); // not below the deleted group: not touched, not recorded

    auto res = h.del(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK_FALSE(h.group_id_exists(parent));
    CHECK_FALSE(h.group_id_exists(child));
    CHECK(h.mgmt_group_store.get_group_roles(other).size() == 1);

    const auto rows = cascade_rows(h);
    REQUIRE(rows.size() == 3);
    std::set<std::string> details;
    for (const auto& r : rows) {
        CHECK(r.result == "success");
        CHECK(r.target_type == "ManagementGroup");
        CHECK(r.bound);
        CHECK(r.principal == "admin");
        details.insert(r.target_id + "|" + r.detail);
    }
    CHECK(details == std::set<std::string>{
                         parent + "|alice:Operator; cascade_of=" + parent,
                         parent + "|bob:Viewer; cascade_of=" + parent,
                         child + "|carol:Operator; cascade_of=" + parent});
    // Written after the delete's own attempted and success rows.
    const auto all = h.stored();
    REQUIRE(all.size() == 5);
    CHECK(all[0].action == "management_group.delete");
    CHECK(all[0].result == "attempted");
    CHECK(all[1].action == "management_group.delete");
    CHECK(all[1].result == "success");
    CHECK(all[2].action == kCascade);
}

TEST_CASE("Settings group delete: grants past the row cap are named in ONE roles_truncated row, "
          "never dropped silently",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Many Grants");
    const std::size_t total = kMgmtGroupDeleteGrantRowCap + 2;
    for (std::size_t i = 0; i < total; ++i) {
        char who[16];
        std::snprintf(who, sizeof who, "user%04zu", i);
        grant(h, gid, who, "Viewer");
    }

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto rows = cascade_rows(h);
    REQUIRE(rows.size() == kMgmtGroupDeleteGrantRowCap + 1);
    CHECK(rows.front().detail == "user0000:Viewer; cascade_of=" + gid);
    CHECK(rows[kMgmtGroupDeleteGrantRowCap - 1].detail == "user0499:Viewer; cascade_of=" + gid);
    CHECK(rows.back().detail == "roles_truncated=2; cascade_of=" + gid);
    CHECK(rows.back().target_id == gid);
}

TEST_CASE("Settings group delete: a grant read that fails inside the delete refuses it (503, a "
          "toast, nothing deleted, a store_error row, no cascade row)",
          "[pg][settings][management-groups][mgmt-audit-first][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Grants Unreadable");
    grant(h, gid, "alice", "Operator");
    // The group table, the member table and the descendant walk still answer; only the grant
    // read inside the delete transaction fails, and it fails the whole transaction.
    exec_sql(db.dsn(), "ALTER TABLE management_group_store.management_group_roles "
                       "RENAME TO mg_roles_renamed");

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("<span class=\"feedback-error\">Management group store unavailable, "
                         "try again</span>") != std::string::npos);
    CHECK(toast_of(*res).value("level", "") == "error");
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(h.group_id_exists(gid)); // rolled back: nothing was deleted

    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "failure");
    CHECK(rows[1].detail == "store_error members=0 descendants=0 name=Grants Unreadable");
    expect_no_database_text(*res, rows);
    CHECK(cascade_rows(h).empty());
}

TEST_CASE("Settings group delete: a lost cascade row keeps the delete and marks the response "
          "Sec-Audit-Failed",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Grant Row Lost");
    grant(h, gid, "alice", "Operator");
    h.fail_unassign_rows = true;

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(toast_of(*res).value("level", "") == "warning");
    CHECK_FALSE(h.group_id_exists(gid));
    CHECK(h.delete_rows().size() == 2); // attempted + success
    CHECK(cascade_rows(h).empty());
}

// ---------------------------------------------------------------------------------------------
// Round 6: the delete's COMMIT not acknowledged, and the shortfall evidence.
// ---------------------------------------------------------------------------------------------

TEST_CASE("Settings group delete: an unacknowledged COMMIT is resolved by the transaction status: "
          "committed is a delete, aborted is store_error, unsettled is outcome_unknown",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());

    SECTION("it did commit: the group is gone, with its cascade rows") {
        const auto gid = make_group(h, "Lost Ack");
        grant(h, gid, "alice", "Operator");
        h.mgmt_group_store.set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit);
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK_FALSE(h.group_id_exists(gid));
        const auto rows = h.delete_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "success");
        CHECK(rows[1].detail == "members=0 descendants=0 roles_removed=1 name=Lost Ack");
        CHECK(cascade_rows(h).size() == 1);
    }
    SECTION("the database says it aborted: the group is still there") {
        const auto gid = make_group(h, "Failed Commit");
        grant(h, gid, "alice", "Operator");
        h.mgmt_group_store.set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete);
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.group_id_exists(gid));
        const auto rows = h.delete_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "store_error members=0 descendants=0 name=Failed Commit");
        CHECK(cascade_rows(h).empty());
    }
    SECTION("nothing settles it: outcome_unknown, with its own text and the grants in the log") {
        const auto gid = make_group(h, "Unknown Outcome");
        grant(h, gid, "alice", "Operator");
        h.mgmt_group_store.set_commit_fault_for_test(
            ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete, {},
            ManagementGroupStore::XactStatusFaultForTest::kSkip);
        yuzu::test::LogCapture cap(spdlog::level::err);
        auto res = h.del(gid);
        cap.stop();
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.group_id_exists(gid));
        // Not "try again": check first.
        CHECK(toast_of(*res).value("message", "").find("outcome of the delete is unknown") !=
              std::string::npos);
        CHECK(toast_of(*res).value("message", "").find("try again, ") == std::string::npos);
        const auto rows = h.delete_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "outcome_unknown members=0 descendants=0 name=Unknown Outcome");
        expect_no_database_text(*res, rows);
        CHECK(cascade_rows(h).empty());
        CHECK(cap.text().find(gid + ":alice:Operator") != std::string::npos);
        CHECK(cap.text().find("0 audit row(s) written") != std::string::npos);
    }
}

TEST_CASE("Settings group delete: a cascade row lost part way stops the writer, marks the response "
          "and names the unrecorded grants in the log",
          "[pg][settings][management-groups][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    const auto gid = make_group(h, "Midstream");
    for (const char* who : {"u1", "u2", "u3", "u4", "u5"})
        grant(h, gid, who, "Viewer");
    h.fail_cascade_from = 2;

    yuzu::test::LogCapture cap(spdlog::level::err);
    auto res = h.del(gid);
    cap.stop();
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(toast_of(*res).value("level", "") == "warning");
    CHECK_FALSE(h.group_id_exists(gid));
    CHECK(cascade_rows(h).size() == 2);
    CHECK(h.cascade_attempts == 3); // the writer stopped at the first refusal
    const auto drows = h.delete_rows();
    REQUIRE(drows.size() == 2);
    CHECK(drows[1].detail == "members=0 descendants=0 roles_removed=5 name=Midstream");
    const auto log = cap.text();
    CHECK(log.find("3 grant(s) not recorded") != std::string::npos);
    CHECK(log.find(gid + ":u3:Viewer") != std::string::npos);
    CHECK(log.find(gid + ":u1:Viewer") == std::string::npos);
}

TEST_CASE("Settings group create: an empty membership_type still means static and dynamic is accepted",
          "[pg][settings][management-groups][mgmt-audit-first][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    auto e = h.sink.Post("/api/settings/management-groups",
                         "name=EmptyType&parent_id=&membership_type=",
                         "application/x-www-form-urlencoded");
    REQUIRE(e);
    auto d = h.sink.Post("/api/settings/management-groups",
                         "name=DynType&parent_id=&membership_type=dynamic",
                         "application/x-www-form-urlencoded");
    REQUIRE(d);
    CHECK(h.group_names().size() == 2);
}

// -- #7274: a confirmed Settings group delete reaps the group's collection settings --------------

namespace {

std::string settings_rows_of(const std::string& dsn, const std::string& gid) {
    std::unique_ptr<PGconn, decltype(&PQfinish)> conn{PQconnectdb(dsn.c_str()), &PQfinish};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    const std::string sql =
        "SELECT (SELECT count(*) FROM software_collection_settings_store.settings WHERE group_id = '" +
        gid + "') || '/' || (SELECT count(*) FROM software_collection_settings_store.settings_history "
              "WHERE group_id = '" + gid + "')";
    std::unique_ptr<PGresult, decltype(&PQclear)> r{PQexec(conn.get(), sql.c_str()), &PQclear};
    REQUIRE(PQresultStatus(r.get()) == PGRES_TUPLES_OK);
    return PQgetvalue(r.get(), 0, 0);
}

void seed_settings_rows(const std::string& dsn, const std::string& gid) {
    exec_sql(dsn, ("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
                   "plugins_json, version, updated_at) VALUES ('" + gid +
                   "', 86400, '{}', repeat('a', 64), 1)").c_str());
    exec_sql(dsn, ("INSERT INTO software_collection_settings_store.settings_history (group_id, "
                   "after_json, actor, at) VALUES ('" + gid + "', '{}', 'someone', 1)").c_str());
}

void make_root(MgmtGroupsHarness& h) {
    ManagementGroup g;
    g.id = ManagementGroupStore::kRootGroupId;
    g.name = "All Devices";
    g.membership_type = "dynamic";
    g.scope_expression = "*";
    g.created_by = "system";
    REQUIRE(h.mgmt_group_store.create_group(g).has_value());
}

} // namespace

TEST_CASE("Settings group delete: the group's collection settings and history are reaped after the "
          "audit rows, and a group that is not deleted keeps its own (#7274)",
          "[pg][settings][management-groups][mgmt-audit-first][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    SoftwareCollectionSettingsStore settings{h.pool}; // migrates the settings schema
    REQUIRE(settings.is_open());
    CollectionSettingsOrphanOwner owner{h.pool};
    h.routes.set_collection_settings_orphan_owner(&owner);
    make_root(h);
    const auto parent = make_group(h, "Reap Parent");
    const auto child = make_group(h, "Reap Child", parent);
    const auto keeper = make_group(h, "Reap Keeper");
    for (const auto& g : {parent, child, keeper})
        seed_settings_rows(db.dsn(), g);

    auto res = h.del(parent);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK(settings_rows_of(db.dsn(), parent) == "0/0");
    CHECK(settings_rows_of(db.dsn(), child) == "0/0");
    CHECK(settings_rows_of(db.dsn(), keeper) == "1/1");
    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[0].result == "attempted");
    CHECK(rows[1].result == "success");
}

TEST_CASE("Settings group delete: an owner pass that fails leaves the 200, the fragment and the "
          "audit rows as they are (#7274)",
          "[pg][settings][management-groups][mgmt-audit-first][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    SoftwareCollectionSettingsStore settings{h.pool};
    REQUIRE(settings.is_open());
    yuzu::MetricsRegistry metrics;
    CollectionSettingsOrphanOwner owner{h.pool, &metrics};
    h.routes.set_collection_settings_orphan_owner(&owner);
    make_root(h);
    const auto gid = make_group(h, "Reap Fails");
    seed_settings_rows(db.dsn(), gid);
    exec_sql(db.dsn(),
             "ALTER TABLE software_collection_settings_store.settings RENAME TO settings_gone");

    auto res = h.del(gid);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    CHECK_FALSE(h.group_id_exists(gid));
    const auto rows = h.delete_rows();
    REQUIRE(rows.size() == 2);
    CHECK(rows[1].result == "success");
    CHECK(metrics
              .counter("yuzu_server_collection_settings_orphan_sweep_total",
                       {{"trigger", "group_delete"}, {"result", "failed"}})
              .value() == 1.0);
}

TEST_CASE("Settings group delete: a retried delete (404, the group already gone) reaps that one "
          "group's collection settings and changes nothing else (#7274)",
          "[pg][settings][management-groups][mgmt-audit-first][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_routes_tpl);
    MgmtGroupsHarness h(db.dsn());
    SoftwareCollectionSettingsStore settings{h.pool};
    REQUIRE(settings.is_open());
    yuzu::MetricsRegistry metrics;
    CollectionSettingsOrphanOwner owner{h.pool, &metrics};
    h.routes.set_collection_settings_orphan_owner(&owner);
    make_root(h);
    const std::string gone = "dead00000002";
    seed_settings_rows(db.dsn(), gone);
    seed_settings_rows(db.dsn(), "dead00000003");
    const auto retry_ok = [&] {
        return metrics
            .counter("yuzu_server_collection_settings_orphan_sweep_total",
                     {{"trigger", "delete_retry"}, {"result", "ok"}})
            .value();
    };

    SECTION("pre-read 404: no audit row, the named group's rows go, nothing else") {
        auto res = h.del(gone);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(h.delete_rows().empty());
        CHECK(settings_rows_of(db.dsn(), gone) == "0/0");
        CHECK(settings_rows_of(db.dsn(), "dead00000003") == "1/1");
        CHECK(retry_ok() == 1.0);
    }
    SECTION("race 404: the group vanishes after the attempted row") {
        const auto raced = make_group(h, "Retry Raced");
        seed_settings_rows(db.dsn(), raced);
        h.after_attempted_hook = [&h, raced] {
            CHECK(h.mgmt_group_store.delete_group(raced).has_value());
        };
        auto res = h.del(raced);
        REQUIRE(res);
        CHECK(res->status == 404);
        const auto rows = h.delete_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].result == "failure");
        CHECK(rows[1].detail == "group_not_found members=0 descendants=0 name=Retry Raced");
        CHECK(settings_rows_of(db.dsn(), raced) == "0/0");
        CHECK(settings_rows_of(db.dsn(), "dead00000003") == "1/1");
        CHECK(retry_ok() == 1.0);
    }
    SECTION("unconfirmed arm: the answer is outcome_unknown as before; the group's rows go only "
            "when the group is gone") {
        const auto gid = make_group(h, "Unknown Reap");
        seed_settings_rows(db.dsn(), gid);
        bool group_gone = false;
        SECTION("it did commit") {
            h.mgmt_group_store.set_commit_fault_for_test(
                ManagementGroupStore::CommitFaultForTest::kReportUnconfirmedAfterCommit, {},
                ManagementGroupStore::XactStatusFaultForTest::kSkip);
            group_gone = true;
        }
        SECTION("it rolled back") {
            h.mgmt_group_store.set_commit_fault_for_test(
                ManagementGroupStore::CommitFaultForTest::kRollBackAfterDelete, {},
                ManagementGroupStore::XactStatusFaultForTest::kSkip);
        }
        auto res = h.del(gid);
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto rows = h.delete_rows();
        REQUIRE(rows.size() == 2);
        CHECK(rows[1].detail == "outcome_unknown members=0 descendants=0 name=Unknown Reap");
        CHECK(settings_rows_of(db.dsn(), gid) == (group_gone ? "0/0" : "1/1"));
        CHECK(settings_rows_of(db.dsn(), "dead00000003") == "1/1");
        CHECK(retry_ok() == 1.0);
    }
    SECTION("a failing reap leaves the 404 as it is") {
        exec_sql(db.dsn(),
                 "ALTER TABLE software_collection_settings_store.settings RENAME TO settings_gone");
        auto res = h.del(gone);
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(h.delete_rows().empty());
        CHECK(metrics
                  .counter("yuzu_server_collection_settings_orphan_sweep_total",
                           {{"trigger", "delete_retry"}, {"result", "failed"}})
                  .value() == 1.0);
    }
}
