/**
 * test_scim_routes.cpp — HTTP-level coverage for the SCIM v2 provisioning
 * surface (/scim/v2/*, slice 3 of 3). Registers ScimRoutes against an
 * in-process TestRouteSink (no socket, no acceptor thread — TSan-safe,
 * #438) over a REAL (born-on-Postgres, ADR-0006) AuthDB + ScimStore pair
 * sharing one PgPool/database, so the AuthManager provisioning path
 * (upsert_user/remove_user/get_provisioning_source) is exercised for real
 * rather than faked.
 *
 * Coverage: bearer gate (401 missing/wrong token), discovery documents,
 * POST provision (201 + Location/ETag, 409 duplicate userName), GET by id
 * (200/404), GET ?filter=, the full PATCH active=false -> active=true
 * deprovision/reactivate round-trip (asserts the underlying auth account
 * is ACTUALLY deactivated then reactivated — not just the SCIM resource
 * flag — and that lockout state is cleared on reactivation per AuthDB::
 * reactivate_user's contract), DELETE (204 + soft-deleted), and the
 * LOAD-BEARING provenance guard: SCIM must never mutate a LOCALLY-created
 * account, even when a scim_resource row happens to reference it
 * (defense-in-depth — see scim_routes.cpp `provenance_ok`), including on
 * the reactivate path.
 *
 * PG-gated: skips when YUZU_TEST_POSTGRES_DSN is unset, fails when set but
 * broken (test_helpers.hpp skip-vs-fail contract, via yuzu::test::AuthDbPg).
 */

#include "rbac_store.hpp"
#include "scim_routes.hpp"

#include "analytics_event.hpp"
#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "deprovision_revoke.hpp"
#include "engine_principal_store.hpp"
#include "oidc_principal.hpp"
#include "on_behalf_guard.hpp"
#include "rate_limiter.hpp"
#include "refusal_log_throttle.hpp"
#include "saml_principal.hpp"
#include "session_store.hpp"
#include "test_auth_db_rbac_pg_template.hpp" // clone already carries the rbac_store schema
#include "post_read_stage_test_support.hpp"
#include "test_loopback_http.hpp"
#include "../test_log_capture.hpp"
#include "test_principal_lock_gate.hpp"
#include "token_issuance_gate.hpp"
#include "test_route_sink.hpp"
#include "web_utils.hpp"

#include <yuzu/log_token.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/scim_json.hpp>
#include <yuzu/server/scim_store.hpp>
#include <yuzu/server/server.hpp>

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "test_auth_db_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <spdlog/sinks/base_sink.h>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

using yuzu::server::auth::SessionTouch;

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

/// Wires ScimRoutes against a real (born-on-PG) AuthDB + ScimStore SHARING
/// ONE PgPool (mirrors production: ScimStore holds its own independent
/// connection per call against the same database AuthDB manages — see
/// scim_store.hpp) plus a real AuditStore, all over an in-process
/// TestRouteSink. PG-gated: SKIPs when YUZU_TEST_POSTGRES_DSN is unset,
/// FAILs when set but broken (via yuzu::test::AuthDbPg).
struct Fixture {
    yuzu::test::AuthDbPg auth_db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    // #4966: the last-Administrator guard AuthManager::remove_user/update_role now require (fail
    // closed without it), built on the same pool: the production composition.
    std::unique_ptr<yuzu::server::RbacStore> rbac_guard;
    auth::AuthManager auth_mgr;
    std::unique_ptr<ScimStore> scim_store;
    // ADR-2001 §§1,3: shares auth_db's PgPool, same "one PgPool, independent
    // connections" pattern as scim_store above — wired into the deprovision
    // seams' credentials-FIRST revoke.
    std::unique_ptr<ApiTokenStore> token_store;
    // ADR-2001 D1: the codebase's actual severity channel — AnalyticsEvent
    // ::severity via AnalyticsEventStore, the SAME mechanism AuthRoutes::
    // emit_event uses for Severity::kCritical break-glass events. Ported to
    // Postgres (ADR-0049): shares auth_db's PgPool/database, same "one
    // PgPool, independent connections" pattern as ScimStore/ApiTokenStore
    // above — no separate ephemeral database needed.
    std::unique_ptr<AnalyticsEventStore> analytics_store;
    // AuditStore ported to Postgres (ADR-0006): shares auth_db's PgPool/
    // database (same "one PgPool" pattern as ScimStore above) in the normal
    // case; `broken_audit` instead points it at an unroutable pool so
    // is_open() reads false without needing mid-test fault injection.
    std::optional<yuzu::server::pg::PgPool> audit_bad_pool;
    std::unique_ptr<AuditStore> audit_store;
    test::TestRouteSink sink;
    std::unique_ptr<ScimRoutes> routes;
    // ADR-2001: wired unconditionally (harmless no-op for every existing
    // test that doesn't inspect it) so D1/D2 metric assertions can read it
    // directly, mirroring ScimIntegrationServer's `metrics` member below.
    yuzu::MetricsRegistry metrics;
    const std::string token{"unit-test-scim-bearer-token-0123456789"};
    // #4966: a durable SessionStore, wired only on request (`use_session_store()`), so a case can
    // make the post-commit durable session wipe genuinely fail (`wipe_fault.arm()`). RAII: the
    // renamed table is restored even when a REQUIRE unwinds. Declared after `auth_db` (they
    // borrow its pool) and detached from `auth_mgr` in the destructor.
    std::unique_ptr<yuzu::server::SessionStore> session_store;
    yuzu::test::SessionWipeFault wipe_fault{auth_db.pool()};

    /// `broken_audit=true` points AuditStore at an unroutable pool so every
    /// `AuditStore::log()` call returns false thereafter — used to exercise
    /// the set-and-proceed vs. fail-closed audit contract
    /// (M-AUDIT-FAILCLOSED) without needing mid-test fault injection.
    /// `scim_admin_group` mirrors `Config::scim_admin_group` (#2021
    /// Groups->role) — empty (the default) means no SCIM group ever
    /// promotes to admin.
    ///
    /// `lifecycle_lock_timeout` is the account-lifecycle guard's lock bound: the production 2000 ms
    /// by default, a short value for a case that needs a lock wait to EXPIRE (a StoreFailure from
    /// the guarded write) without paying two seconds.
    explicit Fixture(bool broken_audit = false, std::string scim_admin_group = {},
                     std::chrono::milliseconds lifecycle_lock_timeout =
                         yuzu::server::kDefaultLifecycleLockTimeout) {
        auth_mgr.set_auth_db(auth_db.get());
        rbac_guard = std::make_unique<yuzu::server::RbacStore>(auth_db.pool(),
                                                               lifecycle_lock_timeout);
        REQUIRE(rbac_guard->is_open());
        rbac_guard->use_no_session_store_for_test(); // no session_store schema in this fixture
        auth_mgr.set_rbac_store(rbac_guard.get());
        // A second active admin: cases that demote/remove an admin test the write path, not the
        // last-Administrator refusal (that has its own cases).
        REQUIRE(auth_db->upsert_user("spare_admin", "hash", "salt", auth::Role::admin).has_value());
        auth_mgr.set_metrics_registry(&metrics);

        scim_store = std::make_unique<ScimStore>(auth_db.pool());
        REQUIRE(scim_store->is_open());
        REQUIRE(scim_store->set_token(token, "test"));

        token_store = std::make_unique<ApiTokenStore>(auth_db.pool());
        REQUIRE(token_store->is_open());

        analytics_store = std::make_unique<AnalyticsEventStore>(auth_db.pool());
        REQUIRE(analytics_store->is_open());

        if (broken_audit) {
            audit_bad_pool.emplace(yuzu::server::pg::PgPool::Options{
                .conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1});
            audit_store = std::make_unique<AuditStore>(*audit_bad_pool);
            REQUIRE_FALSE(audit_store->is_open());
        } else {
            audit_store = std::make_unique<AuditStore>(auth_db.pool());
            REQUIRE(audit_store->is_open());
        }

        routes = std::make_unique<ScimRoutes>();
        routes->register_routes(sink, scim_store.get(), &auth_mgr, audit_store.get(),
                                std::move(scim_admin_group), /*engine_principal_store=*/nullptr,
                                token_store.get(), analytics_store.get());
    }

    ~Fixture() {
        wipe_fault.repair();
        auth_mgr.set_session_store(nullptr);
        session_store.reset();
        routes.reset();
        audit_store.reset();
        analytics_store.reset();
        token_store.reset();
        scim_store.reset();
    }

    /// Wire a real durable SessionStore so the post-commit session wipe is a real DELETE.
    void use_session_store() {
        session_store = std::make_unique<yuzu::server::SessionStore>(auth_db.pool());
        REQUIRE(session_store->is_open());
        auth_mgr.set_session_store(session_store.get());
    }

    std::unordered_map<std::string, std::string> auth_header() const {
        return {{"Authorization", "Bearer " + token}};
    }

    auto get(const std::string& path) {
        return sink.dispatch("GET", path, {}, "application/json", auth_header());
    }
    auto post(const std::string& path, const json& body) {
        return sink.dispatch("POST", path, body.dump(), "application/scim+json", auth_header());
    }
    auto patch(const std::string& path, const json& body) {
        return sink.dispatch("PATCH", path, body.dump(), "application/scim+json", auth_header());
    }
    auto put(const std::string& path, const json& body) {
        return sink.dispatch("PUT", path, body.dump(), "application/scim+json", auth_header());
    }
    auto del(const std::string& path) {
        return sink.dispatch("DELETE", path, {}, "application/scim+json", auth_header());
    }
};

} // namespace

// ── Bearer gate ──────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: 401 without a bearer token", "[pg][scim][routes][auth]") {
    Fixture f;
    auto res = f.sink.dispatch("GET", "/scim/v2/Users");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(res->get_header_value("WWW-Authenticate") == "Bearer");
    CHECK(json::parse(res->body)["status"] == "401");
}

TEST_CASE("ScimRoutes: 401 with the wrong bearer token", "[pg][scim][routes][auth]") {
    Fixture f;
    auto res = f.sink.dispatch("GET", "/scim/v2/Users", "", "application/json",
                               {{"Authorization", "Bearer wrong-token"}});
    REQUIRE(res);
    CHECK(res->status == 401);
}

// ── Discovery ─────────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: discovery endpoints return the right schemas", "[pg][scim][routes][discovery]") {
    Fixture f;

    auto spc = f.get("/scim/v2/ServiceProviderConfig");
    REQUIRE(spc);
    CHECK(spc->status == 200);
    CHECK(json::parse(spc->body)["schemas"][0] ==
         "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig");

    auto rt = f.get("/scim/v2/ResourceTypes");
    REQUIRE(rt);
    CHECK(rt->status == 200);
    auto rt_body = json::parse(rt->body);
    CHECK(rt_body["schemas"][0] == "urn:ietf:params:scim:api:messages:2.0:ListResponse");
    CHECK(rt_body["Resources"][0]["schema"] == "urn:ietf:params:scim:schemas:core:2.0:User");

    auto sch = f.get("/scim/v2/Schemas");
    REQUIRE(sch);
    CHECK(sch->status == 200);
    CHECK(json::parse(sch->body)["Resources"][0]["id"] ==
         "urn:ietf:params:scim:schemas:core:2.0:User");
}

// ── POST /Users (provision) ────────────────────────────────────────────────

TEST_CASE("ScimRoutes: POST provisions a user — 201 + Location + ETag", "[pg][scim][routes][post]") {
    Fixture f;
    auto res = f.post("/scim/v2/Users", {{"userName", "alice"}, {"externalId", "ext-1"}});
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(res->get_header_value("Location").empty());
    CHECK(res->get_header_value("Location").ends_with(
        json::parse(res->body)["id"].get<std::string>()));
    CHECK(res->get_header_value("ETag") == R"(W/"1")");

    auto body = json::parse(res->body);
    CHECK(body["userName"] == "alice");
    CHECK(body["active"] == true);
    CHECK(body["externalId"] == "ext-1");

    // The account is provisioned at the read-only 'user' role, and its
    // provenance is recorded so the guard can verify it later.
    auto role = f.auth_mgr.get_user_role("alice");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
    auto src = f.auth_db->get_provisioning_source("alice");
    REQUIRE(src.has_value());
    CHECK(*src == "scim");
}

TEST_CASE("ScimRoutes: POST duplicate userName — 409, existing account untouched",
         "[pg][scim][routes][post]") {
    Fixture f;
    auto first = f.post("/scim/v2/Users", {{"userName", "bob"}});
    REQUIRE(first);
    REQUIRE(first->status == 201);

    auto dup = f.post("/scim/v2/Users", {{"userName", "bob"}});
    REQUIRE(dup);
    CHECK(dup->status == 409);
    CHECK(json::parse(dup->body)["scimType"] == "uniqueness");

    // Only one scim_resource / auth account exists for "bob".
    int total = -1;
    auto page = f.scim_store->list(1, 100, total);
    CHECK(total == 1);
}

// ── GET /Users/{id}, GET /Users?filter= ────────────────────────────────────

TEST_CASE("ScimRoutes: GET /Users/{id} — 200 known, 404 unknown", "[pg][scim][routes][get]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "carol"}})->body);
    auto id = created["id"].get<std::string>();

    auto ok = f.get("/scim/v2/Users/" + id);
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(json::parse(ok->body)["userName"] == "carol");

    auto missing = f.get("/scim/v2/Users/deadbeefdeadbeefdeadbeefdeadbeef");
    REQUIRE(missing);
    CHECK(missing->status == 404);
}

TEST_CASE("ScimRoutes: GET ?filter=userName eq \"x\" returns the one match",
         "[pg][scim][routes][get][filter]") {
    Fixture f;
    REQUIRE(f.post("/scim/v2/Users", {{"userName", "dave"}})->status == 201);
    REQUIRE(f.post("/scim/v2/Users", {{"userName", "erin"}})->status == 201);

    auto res = f.get(R"(/scim/v2/Users?filter=userName%20eq%20%22dave%22)");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body);
    CHECK(body["totalResults"] == 1);
    CHECK(body["Resources"][0]["userName"] == "dave");
}

// ── PATCH — the critical deprovision path ──────────────────────────────────

TEST_CASE("ScimRoutes: PATCH active=false deactivates the auth account",
         "[pg][scim][routes][patch][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "frank"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("frank").has_value());

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(json::parse(res->body)["active"] == false);

    // The underlying auth account is ACTUALLY deactivated, not just the
    // SCIM resource flag.
    CHECK_FALSE(f.auth_mgr.get_user_role("frank").has_value());
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK_FALSE(stored->active);
}

TEST_CASE("ScimRoutes: PATCH active=false -> active=true round-trips (deprovision then "
         "reactivate), clearing stale lockout state",
         "[pg][scim][routes][patch][reactivate]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "grace"}})->body);
    auto id = created["id"].get<std::string>();

    // Seed a REAL lockout (threshold=1 so the first recorded failure both
    // increments the counter and crosses the lock threshold) so the
    // post-reactivation assertions below prove reactivate_user actually
    // cleared it, rather than coincidentally observing an all-zero row.
    auto lockout = f.auth_db->record_failed_login("grace", /*threshold=*/1,
                                                  /*window_secs=*/3600);
    REQUIRE(lockout.has_value());
    REQUIRE(lockout->locked);
    auto pre_status = f.auth_db->lockout_status("grace");
    REQUIRE(pre_status.has_value());
    CHECK(pre_status->locked);
    CHECK(pre_status->failed_count > 0);

    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    auto deactivate_res = f.patch("/scim/v2/Users/" + id, deactivate_body);
    REQUIRE(deactivate_res);
    CHECK(deactivate_res->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("grace").has_value());

    json reactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", true}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, reactivate_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(json::parse(res->body)["active"] == true);

    // The underlying auth account actually resolves again (is_active=1)...
    auto role = f.auth_mgr.get_user_role("grace");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
    // ...the SCIM resource flag flipped back too...
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK(stored->active);
    // ...provenance is untouched (still scim, not silently reset to local)...
    CHECK(f.auth_db->get_provisioning_source("grace").value() == "scim");
    // ...and the stale lockout from before deprovisioning is CLEARED, not
    // inherited by the returning user.
    auto post_status = f.auth_db->lockout_status("grace");
    REQUIRE(post_status.has_value());
    CHECK_FALSE(post_status->locked);
    CHECK(post_status->failed_count == 0);
}

TEST_CASE("ScimRoutes: PATCH active=true is a no-op when the resource is already active",
         "[pg][scim][routes][patch][reactivate]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "heidi2"}})->body);
    auto id = created["id"].get<std::string>();

    json reactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", true}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, reactivate_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.auth_mgr.get_user_role("heidi2").has_value());
}

// FIX-2 (MEDIUM-1, CC6.8 deprovision desync): a PATCH active=false against a
// resource whose MIRROR already reads inactive must not blindly no-op — it
// must verify the real auth account state first. Desync is induced directly
// at the store layer (`set_active`, bypassing `deactivate()`) so the auth
// account stays genuinely live while the mirror flips to inactive — the
// exact "IdP believes terminated, account is not" gap the fix closes.
TEST_CASE("ScimRoutes: PATCH active=false re-runs deactivation when the mirror is desynced "
         "from a still-live auth account",
         "[pg][scim][routes][patch][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivan"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("ivan").has_value());

    // Desync: flip the mirror to inactive WITHOUT touching the auth account.
    REQUIRE(f.scim_store->set_active(id, false));
    REQUIRE(f.auth_mgr.get_user_role("ivan").has_value()); // still live

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(json::parse(res->body)["active"] == false);

    // The desync is repaired: the auth account is now ACTUALLY deactivated,
    // and the real deactivation path fired — asserted via the dedicated
    // "scim.user.deactivated" audit action (NOT total_count(), which every
    // PATCH bumps via the routine "scim.user.updated" row regardless of
    // whether active actually transitioned).
    CHECK_FALSE(f.auth_mgr.get_user_role("ivan").has_value());
    AuditQuery q;
    q.action = "scim.user.deactivated";
    q.target_id = id;
    auto deactivated_rows = f.audit_store->query(q);
    REQUIRE(deactivated_rows.has_value());
    CHECK(deactivated_rows->size() == 1);
}

TEST_CASE("ScimRoutes: PATCH active=false stays a clean no-op when the account is genuinely "
         "already inactive",
         "[pg][scim][routes][patch][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivan2"}})->body);
    auto id = created["id"].get<std::string>();

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    REQUIRE(f.patch("/scim/v2/Users/" + id, patch_body)->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivan2").has_value());

    // Second active=false against an account that is ALSO genuinely
    // inactive at the auth layer — must stay a true no-op: 200, and no
    // SECOND "scim.user.deactivated" row (deactivate() is not re-run;
    // preserves the happy-path idempotency other reviewers verified). The
    // routine "scim.user.updated" audit still fires per-PATCH regardless —
    // that is pre-existing, orthogonal behavior, not what this fix guards.
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    AuditQuery q;
    q.action = "scim.user.deactivated";
    q.target_id = id;
    auto deactivated_rows = f.audit_store->query(q);
    REQUIRE(deactivated_rows.has_value());
    CHECK(deactivated_rows->size() == 1);
}

// ── DELETE ──────────────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: DELETE — 204 + account soft-deleted", "[pg][scim][routes][delete]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "heidi"}})->body);
    auto id = created["id"].get<std::string>();

    auto res = f.del("/scim/v2/Users/" + id);
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK(res->body.empty());

    CHECK_FALSE(f.auth_mgr.get_user_role("heidi").has_value());
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
}

TEST_CASE("ScimRoutes: concurrent DELETE on the same id never 500s on an already-gone mapping "
         "row (UP-N4)",
         "[pg][scim][routes][delete][race]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "wren"}})->body);
    auto id = created["id"].get<std::string>();

    // Deactivate first so both racing DELETEs land in the already-inactive
    // branch (no remove_user() call there) — isolates the delete_by_scim_id
    // idempotency this test targets from the separate, pre-existing
    // remove_user()-return-value residual on the active branch (see
    // deactivate()'s M-ATOMICITY comment; out of scope here).
    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    REQUIRE(f.patch("/scim/v2/Users/" + id, deactivate_body)->status == 200);

    std::atomic<int> status_204{0};
    std::atomic<int> status_404{0};
    std::atomic<int> unexpected{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&f, &id, &status_204, &status_404, &unexpected] {
            auto res = f.del("/scim/v2/Users/" + id);
            if (!res) {
                unexpected.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (res->status == 204)
                status_204.fetch_add(1, std::memory_order_relaxed);
            else if (res->status == 404)
                status_404.fetch_add(1, std::memory_order_relaxed);
            else
                unexpected.fetch_add(1, std::memory_order_relaxed);
        });
    }
    for (auto& t : threads)
        t.join();

    // The regression this guards: a race where one thread's own
    // delete_by_scim_id() call finds the mapping row already removed by
    // the other thread used to 500 (treated as a DB error). It must now be
    // idempotent success (204) — or, if a thread's OWN initial
    // get_by_scim_id already observed the row gone (a legitimately later,
    // fully-sequential DELETE), a plain 404 — but NEVER a spurious 500.
    CHECK(unexpected.load() == 0);
    CHECK(status_204.load() >= 1);
    CHECK(status_204.load() + status_404.load() == 2);
}

// ── Provenance guard (LOAD-BEARING) ────────────────────────────────────────

TEST_CASE("ScimRoutes: provenance guard — SCIM cannot touch a locally-created account",
         "[pg][scim][routes][provenance]") {
    Fixture f;
    // A local admin, created OUTSIDE the SCIM path (upsert_user directly —
    // mirrors first-run-setup / an operator-run `yuzu-server --add-user`).
    REQUIRE(f.auth_mgr.upsert_user("admin", "correct-horse-battery-staple", auth::Role::admin));
    REQUIRE(f.auth_db->get_provisioning_source("admin").value() == "local");

    // 1) POST /Users with a colliding userName — must 409, not silently
    //    take over the existing admin account.
    auto dup = f.post("/scim/v2/Users", {{"userName", "admin"}});
    REQUIRE(dup);
    CHECK(dup->status == 409);
    CHECK(f.auth_db->get_provisioning_source("admin").value() == "local");
    CHECK(f.auth_mgr.get_user_role("admin").value() == auth::Role::admin);

    // 2) Defense-in-depth: even if a scim_resource row somehow existed for
    //    this username (a bug, or an operator hand-editing scim_resources —
    //    ScimStore has no FK to the auth.db users table), the provenance
    //    re-check must refuse the mutation with 404 (never 403 — a 403
    //    would confirm the local account's existence to the IdP).
    auto mapped = f.scim_store->create_resource("admin");
    REQUIRE(mapped.has_value());

    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    auto patch_res = f.patch("/scim/v2/Users/" + mapped->scim_id, deactivate_body);
    REQUIRE(patch_res);
    CHECK(patch_res->status == 404);

    auto del_res = f.del("/scim/v2/Users/" + mapped->scim_id);
    REQUIRE(del_res);
    CHECK(del_res->status == 404);

    // The local admin account is COMPLETELY untouched throughout.
    CHECK(f.auth_db->get_provisioning_source("admin").value() == "local");
    CHECK(f.auth_mgr.get_user_role("admin").value() == auth::Role::admin);
    // The bogus scim_resource mapping itself is untouched too (refused, not
    // silently no-op'd/deleted).
    auto still_mapped = f.scim_store->get_by_scim_id(mapped->scim_id);
    REQUIRE(still_mapped.has_value());
    CHECK(still_mapped->active);
}

TEST_CASE("ScimRoutes: POST refuses to adopt a SOFT-DELETED local account (S-UNIQUE-DBREAD)",
         "[pg][scim][routes][provenance]") {
    Fixture f;
    // A local admin, soft-deleted via the ordinary human /api/settings/users
    // DELETE path (remove_user) — no longer visible via get_user_role, the
    // in-memory cache the OLD uniqueness check relied on.
    REQUIRE(f.auth_mgr.upsert_user("paul", "correct-horse-battery-staple", auth::Role::admin));
    REQUIRE(f.auth_mgr.remove_user("paul"));
    CHECK_FALSE(f.auth_mgr.get_user_role("paul").has_value());

    auto res = f.post("/scim/v2/Users", {{"userName", "paul"}});
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(json::parse(res->body)["scimType"] == "uniqueness");
    // Still local and still inactive — SCIM never adopted it.
    CHECK(f.auth_db->get_provisioning_source("paul").value() == "local");
    CHECK_FALSE(f.auth_mgr.get_user_role("paul").has_value());
}

// ── M-LIFECYCLE — revive-on-reprovision ─────────────────────────────────

TEST_CASE("ScimRoutes: DELETE then re-POST the same userName revives the account",
         "[pg][scim][routes][revive]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "olga"}})->body);
    auto old_id = created["id"].get<std::string>();

    auto del_res = f.del("/scim/v2/Users/" + old_id);
    REQUIRE(del_res);
    CHECK(del_res->status == 204);
    CHECK_FALSE(f.auth_mgr.get_user_role("olga").has_value());
    // The scim_resource mapping is hard-deleted...
    CHECK_FALSE(f.scim_store->get_by_scim_id(old_id).has_value());
    // ...but the underlying auth row survives as a soft-deleted SCIM
    // tombstone — the exact state a returning employee's account is in.
    auto tombstoned_source = f.auth_db->get_provisioning_source("olga");
    REQUIRE(tombstoned_source.has_value());
    CHECK(*tombstoned_source == "scim");

    // Revive: re-POST the same userName. Previously this deadlocked (UP-1/
    // 2/3): upsert_user's ON CONFLICT DO NOTHING made the write silently
    // no-op forever, and no path ever called reactivate_user for a POST.
    auto revived_res = f.post("/scim/v2/Users", {{"userName", "olga"}});
    REQUIRE(revived_res);
    CHECK(revived_res->status == 201);
    auto revived_body = json::parse(revived_res->body);
    CHECK(revived_body["userName"] == "olga");
    CHECK(revived_body["active"] == true);
    // Fresh scim_id — the old scim_resource row is gone for good.
    auto new_id = revived_body["id"].get<std::string>();
    CHECK(new_id != old_id);

    auto role = f.auth_mgr.get_user_role("olga");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
    CHECK(f.auth_db->get_provisioning_source("olga").value() == "scim");

    // The revived account is fully usable again through the ordinary
    // PATCH deprovision path.
    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    auto patch_res = f.patch("/scim/v2/Users/" + new_id, deactivate_body);
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("olga").has_value());
}

TEST_CASE("ScimRoutes: concurrent revive race — the create_resource-conflict rollback must not "
         "deactivate the winner (UP-N1)",
         "[pg][scim][routes][revive][race]") {
    Fixture f;
    // Leave "vic" as a tombstoned SCIM account: auth row soft-deleted,
    // provisioning_source == "scim", no scim_resource row — exactly the
    // state two concurrent re-POSTs for a returning employee would race
    // over (both pass Step 1's "no live mapping" check and enter the
    // REVIVE branch; they can only serialize on create_resource's
    // UNIQUE(username) constraint).
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "vic"}})->body);
    auto del_res = f.del("/scim/v2/Users/" + created["id"].get<std::string>());
    REQUIRE(del_res);
    REQUIRE(del_res->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("vic").has_value());

    std::atomic<int> created_count{0};
    std::atomic<int> conflicted_count{0};
    std::atomic<int> other{0};

    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&f, &created_count, &conflicted_count, &other] {
            auto res = f.post("/scim/v2/Users", {{"userName", "vic"}});
            if (!res) {
                other.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (res->status == 201)
                created_count.fetch_add(1, std::memory_order_relaxed);
            else if (res->status == 409)
                conflicted_count.fetch_add(1, std::memory_order_relaxed);
            else
                other.fetch_add(1, std::memory_order_relaxed);
        });
    }
    for (auto& t : threads)
        t.join();

    // Exactly one winner (201), one loser (409 uniqueness) — same shape as
    // the fresh-create race below, but this one exercises the REVIVE
    // branch's create_resource-failure handler.
    CHECK(created_count.load() == 1);
    CHECK(conflicted_count.load() == 1);
    CHECK(other.load() == 0);

    // UP-N1 (the actual regression): the loser's rollback must NEVER have
    // called remove_user() against the winner's freshly-revived account —
    // it must still resolve and still be active, not silently deactivated
    // behind a 201 no one retries.
    auto role = f.auth_mgr.get_user_role("vic");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);

    int total = -1;
    auto page = f.scim_store->list(1, 100, total);
    CHECK(total == 1);
    REQUIRE_FALSE(page.empty());
    CHECK(page.front().active);
}

TEST_CASE("ScimRoutes: concurrent duplicate POST for a brand-new userName — exactly one 201, "
         "one 409 (UP-9, store layer race)",
         "[pg][scim][routes][post][race]") {
    Fixture f;
    std::atomic<int> created{0};
    std::atomic<int> conflicted{0};
    std::atomic<int> other{0};

    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&f, &created, &conflicted, &other] {
            auto res = f.post("/scim/v2/Users", {{"userName", "race-user"}});
            if (!res) {
                other.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (res->status == 201)
                created.fetch_add(1, std::memory_order_relaxed);
            else if (res->status == 409)
                conflicted.fetch_add(1, std::memory_order_relaxed);
            else
                other.fetch_add(1, std::memory_order_relaxed);
        });
    }
    for (auto& t : threads)
        t.join();

    CHECK(created.load() == 1);
    CHECK(conflicted.load() == 1);
    CHECK(other.load() == 0);

    // Exactly one scim_resource / auth account for "race-user" survives.
    int total = -1;
    auto page = f.scim_store->list(1, 100, total);
    CHECK(total == 1);
    CHECK(f.auth_mgr.get_user_role("race-user").has_value());
}

// ── Groups: concurrency (safety-S2) ─────────────────────────────────────

TEST_CASE("ScimRoutes: concurrent Group PATCH-promote + User DELETE on the same SCIM user — no "
         "crash, no torn state",
         "[pg][scim][routes][groups][race]") {
    // Not a provenance-guard test (that's covered elsewhere — a group can
    // only ever elevate a SCIM-provenanced account in the first place) —
    // this purely proves the two mutations racing on the same user_scim_id
    // never crash and never leave a torn/inconsistent final state,
    // regardless of which one "wins" the race.
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "victor"}})->body);
    auto user_id = user["id"].get<std::string>();

    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}})->body);
    auto group_id = group["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};

    std::atomic<bool> saw_unexpected{false};
    std::vector<std::thread> threads;
    threads.emplace_back([&] {
        auto res = f.patch("/scim/v2/Groups/" + group_id, add_body);
        if (!res || (res->status != 200 && res->status != 404))
            saw_unexpected.store(true);
    });
    threads.emplace_back([&] {
        auto res = f.del("/scim/v2/Users/" + user_id);
        if (!res || (res->status != 204 && res->status != 404))
            saw_unexpected.store(true);
    });
    for (auto& t : threads)
        t.join();

    // Both requests completed with an expected status (the mere fact we
    // got here at all rules out a crash/deadlock/hang).
    CHECK_FALSE(saw_unexpected.load());

    // Consistent final state, whichever order the race resolved in: if the
    // user still exists (DELETE lost the race, or PATCH ran first and left
    // the account admin-elevated so DELETE 404'd via M-DEPROV-ROLE), its
    // AuthDB role must match what its CURRENT group membership resolves to
    // — never a stale/mismatched role.
    //
    // NOTE: if the user is gone instead, `scim_group_members` can still
    // carry a row referencing the now-deleted user_scim_id — DELETE /Users
    // (ScimStore::delete_by_scim_id) never cleans up group membership rows.
    // That's pre-existing behavior unrelated to this race (recompute_scim_
    // user_role's get_by_scim_id provenance check makes a ghost member
    // inert — it can never again drive a role change), so this test does
    // not assert on it; the orphaned row itself is a separate hygiene gap,
    // not a race-specific correctness bug.
    auto still_there = f.scim_store->get_by_scim_id(user_id);
    if (still_there.has_value()) {
        auto groups = f.scim_store->list_group_display_names_for_user(user_id).value();
        auto expected = auth::resolve_role_from_groups(groups, "Yuzu-Admins");
        auto actual = f.auth_mgr.get_user_role("victor");
        REQUIRE(actual.has_value());
        CHECK(*actual == expected);
    }
}

TEST_CASE("ScimRoutes: concurrent conflicting Group membership ops on the same user never leave "
         "the durable role out of sync with the final committed membership (TOCTOU role-drift "
         "fix, recompute_scim_user_role serialization)",
         "[pg][scim][routes][groups][race][role_drift]") {
    // Stress-based (not a fully deterministic repro — see NOTE at the end of
    // this file's Groups-concurrency section): fires an add-to-admin-group
    // PATCH and a remove-from-admin-group PATCH concurrently against the
    // SAME user, looped, so the two recompute_scim_user_role calls have a
    // real chance to interleave under the scheduler. Before the fix, the
    // call that lost the race could read a stale `current` role and take
    // the resolved==current no-op branch, stranding the durable role behind
    // whichever membership state actually committed last. After the fix
    // (recompute serialized end-to-end per call), the durable role must
    // match the CURRENT membership after every single pair of racing ops —
    // not just eventually after the whole loop.
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "wendy"}})->body);
    auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}})->body);
    auto group_id = group["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};

    for (int i = 0; i < 100; ++i) {
        std::atomic<bool> saw_unexpected{false};
        std::vector<std::thread> threads;
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, add_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, remove_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        for (auto& t : threads)
            t.join();
        CHECK_FALSE(saw_unexpected.load());

        auto groups = f.scim_store->list_group_display_names_for_user(user_id).value();
        auto expected = auth::resolve_role_from_groups(groups, "Yuzu-Admins");
        auto actual = f.auth_mgr.get_user_role("wendy");
        REQUIRE(actual.has_value());
        CHECK(*actual == expected);
    }
}

TEST_CASE("ScimRoutes: two concurrent identical Group-add PATCHes promoting the same user write "
         "exactly one scim.user.role_changed success row — no duplicate audit from a racing "
         "no-op recompute",
         "[pg][scim][routes][groups][race][role_drift]") {
    // Before the fix, both concurrent recomputes could observe current=user
    // (both reading before either had applied update_role) and both apply +
    // audit the user->admin transition, producing a duplicate success row.
    // Serializing recompute end-to-end means the second-running recompute
    // observes the first's already-applied 'admin' role and takes the
    // resolved==current no-op branch (no second audit row).
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "xena"}})->body);
    auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}})->body);
    auto group_id = group["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};

    std::atomic<bool> saw_unexpected{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < 2; ++i) {
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, add_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
    }
    for (auto& t : threads)
        t.join();
    CHECK_FALSE(saw_unexpected.load());

    REQUIRE(f.auth_mgr.get_user_role("xena").has_value());
    CHECK(f.auth_mgr.get_user_role("xena").value() == auth::Role::admin);

    AuditQuery q;
    q.action = "scim.user.role_changed";
    q.target_id = user_id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    int success_to_admin = 0;
    for (const auto& row : *rows) {
        if (row.result == "success" && row.detail.find("new_role=admin") != std::string::npos)
            ++success_to_admin;
    }
    CHECK(success_to_admin == 1);
}

TEST_CASE("ScimRoutes: concurrent Group PATCHes adding DIFFERENT members never lose one "
         "(read-modify-write lost-update fix, kGroupMutationMu serialization)",
         "[pg][scim][routes][groups][race][group-concurrency]") {
    // Regression coverage for the atomic-replace rework: PUT/PATCH compute
    // the final membership set by reading current members, folding ops, then
    // persisting the WHOLE set via replace_group_and_members. That
    // read->fold->persist is not atomic, so two concurrent PATCHes touching
    // DIFFERENT members of the SAME group could last-writer-wins overwrite
    // each other's read-based final set, losing one member's add entirely.
    // Looped so the two critical sections have a real chance to interleave
    // under the scheduler if the outer kGroupMutationMu lock were absent.
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/""};
    auto user_x = json::parse(f.post("/scim/v2/Users", {{"userName", "concurrency-member-x"}})->body);
    auto user_a = json::parse(f.post("/scim/v2/Users", {{"userName", "concurrency-member-a"}})->body);
    auto user_b = json::parse(f.post("/scim/v2/Users", {{"userName", "concurrency-member-b"}})->body);
    auto x_id = user_x["id"].get<std::string>();
    auto a_id = user_a["id"].get<std::string>();
    auto b_id = user_b["id"].get<std::string>();

    auto group =
        json::parse(f.post("/scim/v2/Groups", {{"displayName", "concurrency-add-group"}})->body);
    auto group_id = group["id"].get<std::string>();

    // Seed the group with member x.
    json seed_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", x_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, seed_body)->status == 200);

    json add_a_body{{"Operations",
                     json::array({{{"op", "add"},
                                   {"path", "members"},
                                   {"value", json::array({{{"value", a_id}}})}}})}};
    json add_b_body{{"Operations",
                     json::array({{{"op", "add"},
                                   {"path", "members"},
                                   {"value", json::array({{{"value", b_id}}})}}})}};
    // Reset a and b back out after each iteration so the NEXT iteration's
    // concurrent adds are not idempotent no-ops against already-present
    // members — leaves x untouched.
    json reset_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + a_id + "\"]"}},
                      {{"op", "remove"}, {"path", "members[value eq \"" + b_id + "\"]"}}})}};

    for (int i = 0; i < 75; ++i) {
        std::atomic<bool> saw_unexpected{false};
        std::vector<std::thread> threads;
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, add_a_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, add_b_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        for (auto& t : threads)
            t.join();
        CHECK_FALSE(saw_unexpected.load());

        auto members = f.scim_store->list_group_member_user_scim_ids(group_id).value();
        auto has = [&](const std::string& id) {
            return std::find(members.begin(), members.end(), id) != members.end();
        };
        CAPTURE(i);
        CHECK(has(x_id));
        CHECK(has(a_id));
        CHECK(has(b_id));

        REQUIRE(f.patch("/scim/v2/Groups/" + group_id, reset_body)->status == 200);
    }
}

TEST_CASE("ScimRoutes: concurrent Group PATCH remove + add on DIFFERENT members never leave the "
         "removal lost (read-modify-write lost-update fix, kGroupMutationMu serialization)",
         "[pg][scim][routes][groups][race][group-concurrency]") {
    // Same regression as above, but the racing pair is a REMOVE and an ADD
    // rather than two ADDs — this is the privilege-retention-shaped case
    // called out in the regression: a lost REMOVAL leaves a member who
    // should have been demoted/dropped still present. Because both critical
    // sections are fully serialized end-to-end by kGroupMutationMu, the
    // final membership is deterministic regardless of which PATCH's
    // critical section runs first: x removed, a present, either way.
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/""};
    auto group =
        json::parse(f.post("/scim/v2/Groups", {{"displayName", "concurrency-remove-group"}})->body);
    auto group_id = group["id"].get<std::string>();

    for (int i = 0; i < 15; ++i) {
        CAPTURE(i);
        auto user_x = json::parse(
            f.post("/scim/v2/Users", {{"userName", "concurrency-rm-x-" + std::to_string(i)}})
                ->body);
        auto user_a = json::parse(
            f.post("/scim/v2/Users", {{"userName", "concurrency-rm-a-" + std::to_string(i)}})
                ->body);
        auto x_id = user_x["id"].get<std::string>();
        auto a_id = user_a["id"].get<std::string>();

        json seed_body{{"Operations",
                       json::array({{{"op", "add"},
                                     {"path", "members"},
                                     {"value", json::array({{{"value", x_id}}})}}})}};
        REQUIRE(f.patch("/scim/v2/Groups/" + group_id, seed_body)->status == 200);

        json remove_x_body{
            {"Operations",
             json::array({{{"op", "remove"}, {"path", "members[value eq \"" + x_id + "\"]"}}})}};
        json add_a_body{{"Operations",
                         json::array({{{"op", "add"},
                                       {"path", "members"},
                                       {"value", json::array({{{"value", a_id}}})}}})}};

        std::atomic<bool> saw_unexpected{false};
        std::vector<std::thread> threads;
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, remove_x_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        threads.emplace_back([&] {
            auto res = f.patch("/scim/v2/Groups/" + group_id, add_a_body);
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        for (auto& t : threads)
            t.join();
        CHECK_FALSE(saw_unexpected.load());

        auto members = f.scim_store->list_group_member_user_scim_ids(group_id).value();
        auto has = [&](const std::string& id) {
            return std::find(members.begin(), members.end(), id) != members.end();
        };
        // Deterministic final state — x removed, a present — regardless of
        // which PATCH's critical section happened to run first.
        CHECK_FALSE(has(x_id));
        CHECK(has(a_id));

        // Reset a back out so the next iteration starts from an empty group
        // (fresh x/a users per iteration keep each pass independent).
        json remove_a_body{
            {"Operations",
             json::array({{{"op", "remove"}, {"path", "members[value eq \"" + a_id + "\"]"}}})}};
        REQUIRE(f.patch("/scim/v2/Groups/" + group_id, remove_a_body)->status == 200);
    }
}

// ── M-DEPROV-ROLE ────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: deprovision refused once an operator elevates the SCIM account to admin",
         "[pg][scim][routes][deprov_role]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "noah"}})->body);
    auto id = created["id"].get<std::string>();

    REQUIRE(f.auth_mgr.update_role("noah", auth::Role::admin));

    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    auto patch_res = f.patch("/scim/v2/Users/" + id, deactivate_body);
    REQUIRE(patch_res);
    CHECK(patch_res->status == 404);
    CHECK(f.auth_mgr.get_user_role("noah").value() == auth::Role::admin);

    auto del_res = f.del("/scim/v2/Users/" + id);
    REQUIRE(del_res);
    CHECK(del_res->status == 404);
    // Untouched — still admin, still active, still SCIM-provenanced (the
    // account itself was never SCIM's to begin with adopting; only its
    // lifecycle ownership is revoked by the role elevation).
    CHECK(f.auth_mgr.get_user_role("noah").value() == auth::Role::admin);
    CHECK(f.scim_store->get_by_scim_id(id).has_value());
}

TEST_CASE("ScimRoutes: deprovision refused for a DB-elevated admin even with a COLD "
         "AuthManager cache (H2, 2026-07-08 review — fail-closed, not fail-open)",
         "[pg][scim][routes][deprov_role][cold_cache]") {
    // H2 (2026-07-08 review): AuthManager::get_user_role ONLY EVER read the
    // in-memory `users_` cache at the time, which nothing preloads at
    // construction. A freshly-started process (modeled here by a SECOND
    // AuthManager wired to the SAME AuthDB, whose cache has never seen this
    // username) previously read back nullopt for a DB-elevated admin and
    // treated that as "no elevation on file" — deactivating an admin an
    // operator had promoted out of SCIM's ownership. THIS test's fix
    // (contemporaneous with H2) reads the role authoritatively from AuthDB
    // via a dedicated helper (db_authoritative_role_checked) at the specific
    // deprovision-role-check call site. (get_user_role() ITSELF stayed
    // cache-only until a much later, separate governance BLOCKING fix — see
    // the NOTE a few lines below — so as of THIS test's own authoring date
    // the description above was accurate; it is preserved for history, not
    // because it's still true of the function today.)
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "cora"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.update_role("cora", auth::Role::admin));

    // A user-role sibling, provisioned the same way, to prove the
    // cold-cache manager still deprovisions a genuinely SCIM-owned 'user'
    // account normally (not an across-the-board fail-closed regression).
    auto created_user = json::parse(f.post("/scim/v2/Users", {{"userName", "dana"}})->body);
    auto user_id = created_user["id"].get<std::string>();

    // A second AuthManager over the SAME AuthDB file/object, standing in
    // for a fresh process: its users_ cache has never been populated for
    // either username. (NOTE: get_user_role() is no longer a valid "cache is
    // cold" probe as of a later governance BLOCKING fix that made it itself
    // AuthDB-authoritative — see auth.cpp's doc on that method. This
    // incidentally closes PR #2018's own N1 follow-up, which flagged that
    // get_user_role()'s staleness class also reached two SCIM PUT/PATCH
    // desync branches beyond the H2 fix below; those now read live state
    // too, with no further change needed here.)
    auth::AuthManager cold_auth_mgr;
    cold_auth_mgr.set_auth_db(f.auth_db.get());
    cold_auth_mgr.set_rbac_store(f.rbac_guard.get());

    // Prime the cache for "dana" only, via `reactivate_user` — a legitimate,
    // idempotent AuthDB write (harmless on an already-active row; clears
    // lockout state, nothing else) that happens to be the ONLY mechanism
    // AuthManager exposes for loading an entry into a cold `users_` map.
    // This is NOT priming the thing H2 actually fixes (the role read below
    // still goes through `db_authoritative_role_checked`'s DB-authoritative path
    // regardless of cache state) — it works around a SEPARATE, pre-existing
    // quirk this test surfaced: `AuthManager::remove_user()`'s bool return
    // is `users_.erase(username) > 0`, so on a truly virgin cache it
    // returns false — and `deactivate()` treats that as a failed removal —
    // even though the underlying AuthDB write already succeeded. That is a
    // latent bug in the shared `remove_user()` primitive, well outside this
    // PR's scope (H2 only asked for a DB-authoritative ROLE read; the
    // review explicitly says not to touch `AuthManager::get_user_role`,
    // let alone `remove_user`), so it is deferred rather than fixed here —
    // flagged instead as a follow-up in the review response.
    REQUIRE(cold_auth_mgr.reactivate_user("dana"));

    test::TestRouteSink cold_sink;
    ScimRoutes cold_routes;
    cold_routes.register_routes(cold_sink, f.scim_store.get(), &cold_auth_mgr, f.audit_store.get(),
                                /*scim_admin_group=*/{}, /*engine_principal_store=*/nullptr,
                                f.token_store.get());

    auto del_admin =
        cold_sink.dispatch("DELETE", "/scim/v2/Users/" + id, {}, "application/scim+json",
                           f.auth_header());
    REQUIRE(del_admin);
    CHECK(del_admin->status == 404);
    CHECK(json::parse(del_admin->body)["detail"] == "resource not found");
    // Untouched — the admin is still active, despite the cold cache.
    CHECK(f.auth_mgr.get_user_role("cora").value() == auth::Role::admin);
    CHECK(f.scim_store->get_by_scim_id(id)->active);

    auto del_user =
        cold_sink.dispatch("DELETE", "/scim/v2/Users/" + user_id, {}, "application/scim+json",
                           f.auth_header());
    REQUIRE(del_user);
    CHECK(del_user->status == 204);
    // Checked via `cold_auth_mgr` (the manager that actually performed the
    // removal), not `f.auth_mgr` — the two AuthManager instances have
    // entirely independent in-memory caches over the SAME AuthDB, so
    // `f.auth_mgr`'s cache legitimately still holds dana's pre-removal
    // entry (it was never touched by cold_auth_mgr's write). The
    // DB-authoritative source of truth agrees with cold_auth_mgr here.
    CHECK_FALSE(cold_auth_mgr.get_user_role("dana").has_value());
    CHECK_FALSE(f.auth_db->get_user("dana").has_value());
}

namespace {

/// Durable session rows held by `username` (the surviving-row evidence for #4772).
int durable_session_rows(Fixture& f, const std::string& username) {
    auto lease = f.auth_db.pool().acquire();
    REQUIRE(lease);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
        lease.get(), "SELECT 1 FROM session_store.sessions WHERE username = $1",
        std::vector<std::string>{username});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    return PQntuples(r.get());
}

} // namespace

// ── ADR-2001 Task 3: deprovision credential revoke ──────────────────────────
//
// The principal-set resolver (`resolve_deprovision_principals`,
// deprovision_revoke.hpp) and the credentials-FIRST orchestrator
// (`revoke_deprovision_credentials`) tested directly against the fixture's
// real ScimStore/ApiTokenStore/AuthManager, then the four HTTP wiring seams
// (PATCH/PUT active:false via deactivate(), DELETE, create-with-
// active:false, and the dashboard delete in test_settings_routes_users.cpp).

TEST_CASE("resolve_deprovision_principals: returns {slug} when no links exist",
         "[pg][scim][adr2001][resolver]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("no-links-user");
    REQUIRE(resource.has_value());

    auto principals =
        resolve_deprovision_principals(*f.scim_store, resource->scim_id, "no-links-user");
    REQUIRE(principals.has_value());
    REQUIRE(principals->size() == 1);
    CHECK((*principals)[0] == "no-links-user");
}

TEST_CASE("resolve_deprovision_principals: returns {slug, oidc:<iss>#<sub>, ...} for every "
         "linked identity (MUTATION-CHECK target — see the comment below)",
         "[pg][scim][adr2001][resolver]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("multi-link-user");
    REQUIRE(resource.has_value());
    REQUIRE(f.scim_store->upsert_link("https://idp-a.example.com/", "sub-a", resource->scim_id));
    REQUIRE(f.scim_store->upsert_link("https://idp-b.example.com/", "sub-b", resource->scim_id));

    auto principals =
        resolve_deprovision_principals(*f.scim_store, resource->scim_id, "multi-link-user");
    REQUIRE(principals.has_value());
    // MUTATION-CHECK (ADR-2001 task spec, manually verified during
    // development): commenting out the `for (const auto& linked : *links)
    // principals.push_back(...)` loop in deprovision_revoke.cpp's
    // resolve_deprovision_principals collapses this to size()==1 and fails
    // this REQUIRE — confirming the test actually exercises the join
    // rather than passing vacuously with the linkage silently broken.
    REQUIRE(principals->size() == 3);
    CHECK(std::find(principals->begin(), principals->end(), "multi-link-user") !=
         principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    oidc::oidc_principal_id("https://idp-a.example.com/", "sub-a")) !=
         principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    oidc::oidc_principal_id("https://idp-b.example.com/", "sub-b")) !=
         principals->end());
}

TEST_CASE("resolve_deprovision_principals: fails closed (nullopt) when links_for_scim_id "
         "cannot answer — never silently read as \"no links to revoke\"",
         "[pg][scim][adr2001][resolver][failclosed]") {
    // Same unroutable-pool idiom the fixture's own broken_audit uses — the
    // store's migration fails, is_open() is false, and links_for_scim_id's
    // own `!open_` guard returns nullopt rather than an engaged-empty
    // vector.
    yuzu::server::pg::PgPool unroutable{
        {.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    ScimStore broken_store{unroutable};
    REQUIRE_FALSE(broken_store.is_open());

    auto principals = resolve_deprovision_principals(broken_store, "any-scim-id", "any-username");
    CHECK_FALSE(principals.has_value());
}

// ── ADR-2001 governance Gate 7 BLOCKING fix (UP-7) ───────────────────────────
//
// `resolve_deprovision_principals_for_username` (the dashboard-delete
// variant) used to call `ScimStore::get_by_username`, which collapses "no
// such resource" and "the store could not answer" into the same bare
// `nullopt` — so under a pool-exhaustion blip a KNOWN linked user's OIDC
// identities were silently dropped (degraded to the slug-only set, the same
// outcome as "never a SCIM user"). The fix routes through the tri-state
// `get_by_username_checked` instead.

TEST_CASE("resolve_deprovision_principals_for_username: degrades to {username} when the "
         "username genuinely has no SCIM resource",
         "[pg][scim][adr2001][resolver]") {
    Fixture f;
    // Nothing created for this username — a genuine (store-answered) miss.
    auto principals =
        resolve_deprovision_principals_for_username(f.scim_store.get(), "never-provisioned");
    REQUIRE(principals.has_value());
    REQUIRE(principals->size() == 1);
    CHECK((*principals)[0] == "never-provisioned");
}

TEST_CASE("resolve_deprovision_principals_for_username: resolves the full principal set for a "
         "KNOWN SCIM-linked username",
         "[pg][scim][adr2001][resolver]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("linked-dash-user");
    REQUIRE(resource.has_value());
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-dash", resource->scim_id));

    auto principals =
        resolve_deprovision_principals_for_username(f.scim_store.get(), "linked-dash-user");
    REQUIRE(principals.has_value());
    REQUIRE(principals->size() == 2);
    CHECK(std::find(principals->begin(), principals->end(), "linked-dash-user") !=
         principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    oidc::oidc_principal_id("https://idp.example.com/", "sub-dash")) !=
         principals->end());
}

TEST_CASE("resolve_deprovision_principals_for_username: FAILS CLOSED (nullopt) on a store "
         "blip for a KNOWN username — MUTATION-CHECK target, see the comment below",
         "[pg][scim][adr2001][resolver][failclosed]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("blip-user");
    REQUIRE(resource.has_value());

    // A second ScimStore handle over a DEDICATED size-1 pool to the SAME
    // database — the "hog the pool" idiom (test_api_token_store.cpp "an
    // EXHAUSTED connection pool is kUnavailable"; also used just above at
    // line ~1462 for the PATCH-fails-closed mutation-check) forces the
    // second store's runtime `try_acquire_for` calls to time out, without
    // touching `f`'s own healthy store/pool. Construct THEN hog — the
    // store's own migration lease must be taken and released first, or the
    // hog below would deadlock the constructor's blocking `acquire()`.
    yuzu::server::pg::PgPool starved{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ScimStore starved_store{starved};
    REQUIRE(starved_store.is_open());
    auto hog = starved.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog); // holds the pool's only connection

    auto principals =
        resolve_deprovision_principals_for_username(&starved_store, "blip-user");
    // MUTATION-CHECK (manually verified during development): reverting
    // `resolve_deprovision_principals_for_username` to call
    // `get_by_username` (which collapses "not found" and "store error" into
    // one bare nullopt, then unconditionally degrades to
    // `{username}`) turns this into an ENGAGED `{blip-user}` vector instead
    // of `nullopt` — confirming this REQUIRE actually exercises the tri-
    // state fail-closed path rather than passing vacuously.
    CHECK_FALSE(principals.has_value());
}

// ── ADR-2001 PR4a: the SAML pass ─────────────────────────────────────────
//
// `resolve_deprovision_principals` now also unions in every
// `saml::saml_principal_id(entity_id, name_id)` from
// `ScimStore::saml_links_for_scim_id(scim_id)`, fail-closed on ITS nullopt
// exactly like the pre-existing OIDC pass above.

TEST_CASE("resolve_deprovision_principals: returns {slug, saml:<entity>#<name>, ...} for "
         "every linked SAML identity (MUTATION-CHECK target — see the comment below)",
         "[pg][scim][adr2001][resolver][saml]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("multi-saml-link-user");
    REQUIRE(resource.has_value());
    REQUIRE(f.scim_store->upsert_saml_link("https://idp-a.example.com/saml/metadata",
                                           "a@example.com", resource->scim_id));
    REQUIRE(f.scim_store->upsert_saml_link("https://idp-b.example.com/saml/metadata",
                                           "b@example.com", resource->scim_id));

    auto principals = resolve_deprovision_principals(*f.scim_store, resource->scim_id,
                                                      "multi-saml-link-user");
    REQUIRE(principals.has_value());
    // MUTATION-CHECK (manually verified during development): commenting out
    // the `for (const auto& linked : *saml_links) principals.push_back(...)`
    // loop in deprovision_revoke.cpp's resolve_deprovision_principals
    // collapses this to size()==1 and fails this REQUIRE — confirming the
    // test actually exercises the SAML join rather than passing vacuously
    // with the linkage silently broken.
    REQUIRE(principals->size() == 3);
    CHECK(std::find(principals->begin(), principals->end(), "multi-saml-link-user") !=
         principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    saml::saml_principal_id("https://idp-a.example.com/saml/metadata",
                                            "a@example.com")) != principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    saml::saml_principal_id("https://idp-b.example.com/saml/metadata",
                                            "b@example.com")) != principals->end());
}

TEST_CASE("resolve_deprovision_principals: a slug with BOTH an OIDC and a SAML link resolves "
         "the union of both",
         "[pg][scim][adr2001][resolver][saml]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("dual-linked-user");
    REQUIRE(resource.has_value());
    REQUIRE(f.scim_store->upsert_link("https://oidc-idp.example.com/", "sub-dual",
                                      resource->scim_id));
    REQUIRE(f.scim_store->upsert_saml_link("https://saml-idp.example.com/saml/metadata",
                                           "dual@example.com", resource->scim_id));

    auto principals =
        resolve_deprovision_principals(*f.scim_store, resource->scim_id, "dual-linked-user");
    REQUIRE(principals.has_value());
    REQUIRE(principals->size() == 3);
    CHECK(std::find(principals->begin(), principals->end(),
                    oidc::oidc_principal_id("https://oidc-idp.example.com/", "sub-dual")) !=
         principals->end());
    CHECK(std::find(principals->begin(), principals->end(),
                    saml::saml_principal_id("https://saml-idp.example.com/saml/metadata",
                                            "dual@example.com")) != principals->end());
}

TEST_CASE("resolve_deprovision_principals: fails closed (nullopt) when "
         "saml_links_for_scim_id SPECIFICALLY cannot answer even though the OIDC links read "
         "succeeds cleanly — MUTATION-CHECK target, see the comment below",
         "[pg][scim][adr2001][resolver][saml][failclosed]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("saml-blip-user");
    REQUIRE(resource.has_value());

    // Break ONLY the saml_identity_links table so its query fails while
    // identity_links (OIDC, untouched) stays intact and would answer fine
    // (zero rows — an engaged-but-empty, non-failing answer).
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(f.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult drop{
            PQexec(conn.get(), "DROP TABLE scim_store.saml_identity_links")};
        REQUIRE(drop.ok());
    }

    auto principals =
        resolve_deprovision_principals(*f.scim_store, resource->scim_id, "saml-blip-user");
    // MUTATION-CHECK (manually verified during development): a
    // resolve_deprovision_principals that never calls (or never checks the
    // nullopt of) saml_links_for_scim_id would return an ENGAGED {slug}
    // vector here — the OIDC read alone succeeds cleanly with zero links —
    // instead of nullopt, confirming this test exercises the SAML-specific
    // fail-closed branch specifically (the OIDC-side fail-closed test
    // earlier in this file already covers a wholly-broken store, which
    // cannot tell the two branches apart).
    CHECK_FALSE(principals.has_value());
}

TEST_CASE("revoke_deprovision_credentials: revokes a SAML-linked user's SAML session (keyed "
         "on the stable principal) — MUTATION-CHECK target, see the comment below",
         "[pg][scim][adr2001][orchestrator][saml]") {
    Fixture f;
    auto resource = f.scim_store->create_resource("saml-yolanda");
    REQUIRE(resource.has_value());

    const std::string entity_id = "https://idp.example.com/saml/metadata";
    const std::string name_id   = "yolanda@example.com";
    REQUIRE(f.scim_store->upsert_saml_link(entity_id, name_id, resource->scim_id));

    auto saml_session = f.auth_mgr.create_saml_session(name_id, entity_id);
    REQUIRE_FALSE(saml_session.empty());
    REQUIRE(f.auth_mgr.validate_session(saml_session, SessionTouch::kSlide).has_value());

    auto principals =
        resolve_deprovision_principals(*f.scim_store, resource->scim_id, "saml-yolanda");
    REQUIRE(principals.has_value());
    REQUIRE(principals->size() == 2);

    auto result = revoke_deprovision_credentials(*f.token_store, f.auth_mgr, *principals);
    CHECK(result.sessions_revoked == 1);

    // MUTATION-CHECK (manually verified during development): reverting
    // `AuthManager::create_saml_session` to key the session's `username` on
    // the raw NameID (the pre-ADR-2001-PR4a behaviour) makes this CHECK
    // fail — the session SURVIVES, because `saml::saml_principal_id(
    // entity_id, name_id)` (what `resolve_deprovision_principals` resolved
    // above) no longer matches the session's actual key (bare
    // "yolanda@example.com") — confirming this test actually catches the
    // exact ADR-2001 silent-under-revocation failure mode ("reported
    // success, revoked nothing") for the SAML re-key specifically.
    CHECK_FALSE(f.auth_mgr.validate_session(saml_session, SessionTouch::kSlide).has_value());
}

TEST_CASE("revoke_deprovision_credentials: revokes tokens and sessions for EVERY principal in "
         "the resolved set",
         "[pg][scim][adr2001][orchestrator]") {
    Fixture f;
    // #4107 Gate 8 CI finding: create_local_session() now fails closed
    // (via post_mint_role_recheck) when the account has no AuthDB `users`
    // row at all - the same UserNotFound branch that denies a genuinely
    // removed account. In production every create_local_session() caller
    // reaches it only after a real local-auth verify_password() call,
    // which already guarantees the row exists; this test used to mint a
    // session for "yolanda" directly, with no such row, an unrealistic
    // precondition no real caller can produce. Seed it for real instead of
    // weakening the production fail-closed check.
    REQUIRE(f.auth_mgr.upsert_user("yolanda", "yolandapassword1", auth::Role::user));
    auto slug_token = f.token_store->create_token("t1", "yolanda");
    REQUIRE(slug_token.has_value());
    const std::string oidc_principal =
        oidc::oidc_principal_id("https://idp.example.com/", "sub-yolanda");
    auto oidc_token = f.token_store->create_token("t2", oidc_principal);
    REQUIRE(oidc_token.has_value());

    auto slug_session = f.auth_mgr.create_local_session_for_test("yolanda", auth::Role::user, true);
    auto oidc_session = f.auth_mgr.create_oidc_session("Yolanda", "y@example.com", "sub-yolanda",
                                                        "https://idp.example.com/");
    REQUIRE_FALSE(slug_session.empty());
    REQUIRE_FALSE(oidc_session.empty());
    REQUIRE(f.auth_mgr.validate_session(slug_session, SessionTouch::kSlide).has_value());
    REQUIRE(f.auth_mgr.validate_session(oidc_session, SessionTouch::kSlide).has_value());

    auto result = revoke_deprovision_credentials(*f.token_store, f.auth_mgr,
                                                  {"yolanda", oidc_principal});
    CHECK(result.api_tokens_persisted);
    CHECK(result.api_tokens_revoked == 2);
    CHECK(result.sessions_revoked == 2);

    CHECK_FALSE(f.token_store->validate_token(*slug_token).has_value());
    CHECK_FALSE(f.token_store->validate_token(*oidc_token).has_value());
    CHECK_FALSE(f.auth_mgr.validate_session(slug_session, SessionTouch::kSlide).has_value());
    CHECK_FALSE(f.auth_mgr.validate_session(oidc_session, SessionTouch::kSlide).has_value());
}

// #4772: `sessions_persisted` carries `invalidate_user_sessions(...).db_persisted` out of the
// orchestrator. Before the fix the flag was dropped, so a durable DELETE that failed was
// indistinguishable from a clean revoke.
TEST_CASE("revoke_deprovision_credentials: reports sessions_persisted from the durable session "
          "delete, and keeps revoking every principal after a failure (#4772)",
          "[pg][scim][adr2001][orchestrator][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    REQUIRE(f.auth_mgr.upsert_user("yolanda", "yolandapassword1", auth::Role::user));
    REQUIRE(f.auth_mgr.upsert_user("zed", "zedpassword12345", auth::Role::user));
    auto yolanda_token = f.token_store->create_token("t1", "yolanda");
    auto zed_token = f.token_store->create_token("t2", "zed");
    REQUIRE(yolanda_token.has_value());
    REQUIRE(zed_token.has_value());
    REQUIRE_FALSE(
        f.auth_mgr.create_local_session_for_test("yolanda", auth::Role::user, true).empty());
    REQUIRE_FALSE(f.auth_mgr.create_local_session_for_test("zed", auth::Role::user, true).empty());

    SECTION("healthy store: both legs persist") {
        auto result =
            revoke_deprovision_credentials(*f.token_store, f.auth_mgr, {"yolanda", "zed"});
        CHECK(result.api_tokens_persisted);
        CHECK(result.sessions_persisted);
        CHECK(result.api_tokens_revoked == 2);
        CHECK(result.sessions_revoked == 2);
        CHECK(durable_session_rows(f, "yolanda") == 0);
        CHECK(durable_session_rows(f, "zed") == 0);
    }

    SECTION("durable session delete fails: reported, tokens still revoked for every principal") {
        f.wipe_fault.arm();
        auto result =
            revoke_deprovision_credentials(*f.token_store, f.auth_mgr, {"yolanda", "zed"});
        f.wipe_fault.repair();
        CHECK_FALSE(result.sessions_persisted);
        // The local cache is wiped regardless: the count is this replica's, not the durable one.
        CHECK(result.sessions_revoked == 2);
        // The token leg is independent and unaffected; both principals were still processed.
        CHECK(result.api_tokens_persisted);
        CHECK(result.api_tokens_revoked == 2);
        CHECK_FALSE(f.token_store->validate_token(*yolanda_token).has_value());
        CHECK_FALSE(f.token_store->validate_token(*zed_token).has_value());
        // The evidence the flag exists for: the durable rows SURVIVED the "revoke".
        CHECK(durable_session_rows(f, "yolanda") == 1);
        CHECK(durable_session_rows(f, "zed") == 1);
    }

    // One principal's delete fails and the other's persists: the aggregate must be the AND of all
    // of them whichever comes first (a last-writer-wins fold passes only one of the two orders),
    // and the loop must keep going past the failure.
    SECTION("only the FIRST principal's delete fails") {
        auto fault = yuzu::test::SessionDeleteFault::ForUser(f.auth_db.pool(), "yolanda");
        fault.arm();
        auto result =
            revoke_deprovision_credentials(*f.token_store, f.auth_mgr, {"yolanda", "zed"});
        fault.repair();
        CHECK_FALSE(result.sessions_persisted);
        CHECK(result.api_tokens_persisted);
        CHECK(durable_session_rows(f, "yolanda") == 1); // survived
        CHECK(durable_session_rows(f, "zed") == 0);     // processed after the failure
    }
    SECTION("only the LAST principal's delete fails") {
        auto fault = yuzu::test::SessionDeleteFault::ForUser(f.auth_db.pool(), "zed");
        fault.arm();
        auto result =
            revoke_deprovision_credentials(*f.token_store, f.auth_mgr, {"yolanda", "zed"});
        fault.repair();
        CHECK_FALSE(result.sessions_persisted);
        CHECK(result.api_tokens_persisted);
        CHECK(durable_session_rows(f, "yolanda") == 0);
        CHECK(durable_session_rows(f, "zed") == 1); // survived
    }
}

// The shared wording/aggregate helpers every deprovision seam uses (one copy, so the SCIM and
// dashboard text cannot diverge, and a new credential leg has one place to be folded in).
TEST_CASE("DeprovisionRevokeResult: all_persisted and failed_legs_phrase cover every leg (#4772)",
          "[scim][adr2001][orchestrator][sessions-persisted]") {
    DeprovisionRevokeResult r;
    CHECK(r.all_persisted());
    CHECK(failed_legs_phrase(r).empty());
    r.sessions_persisted = false;
    CHECK_FALSE(r.all_persisted());
    CHECK(failed_legs_phrase(r) == "sessions");
    r.api_tokens_persisted = false;
    CHECK_FALSE(r.all_persisted());
    CHECK(failed_legs_phrase(r) == "API tokens and sessions");
    r.sessions_persisted = true;
    CHECK_FALSE(r.all_persisted());
    CHECK(failed_legs_phrase(r) == "API tokens");
}

TEST_CASE("ScimRoutes: PATCH active=false revokes API tokens AND sessions for BOTH the slug "
         "and every linked OIDC identity (credentials-FIRST, ADR-2001 §3)",
         "[pg][scim][routes][adr2001][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "trent"}})->body);
    auto id = created["id"].get<std::string>();

    const std::string iss = "https://idp.example.com/";
    const std::string sub = "sub-trent-1";
    REQUIRE(f.scim_store->upsert_link(iss, sub, id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, sub);

    auto slug_token = f.token_store->create_token("slug-token", "trent");
    REQUIRE(slug_token.has_value());
    auto oidc_token = f.token_store->create_token("oidc-token", oidc_principal);
    REQUIRE(oidc_token.has_value());

    auto slug_session = f.auth_mgr.create_local_session_for_test("trent", auth::Role::user, true);
    auto oidc_session =
        f.auth_mgr.create_oidc_session("Trent", "trent@example.com", sub, iss);
    REQUIRE(f.auth_mgr.validate_session(slug_session, SessionTouch::kSlide).has_value());
    REQUIRE(f.auth_mgr.validate_session(oidc_session, SessionTouch::kSlide).has_value());

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);

    // The whole point of the linkage: BOTH tokens revoked, BOTH sessions
    // gone — not just the slug's own. A test that stays green with the
    // oidc: principal untouched is the exact false-green ADR-2001 exists to
    // prevent (see the resolver mutation-check test above for the same
    // property pinned at the resolver layer directly).
    CHECK_FALSE(f.token_store->validate_token(*slug_token).has_value());
    CHECK_FALSE(f.token_store->validate_token(*oidc_token).has_value());
    CHECK_FALSE(f.auth_mgr.validate_session(slug_session, SessionTouch::kSlide).has_value());
    CHECK_FALSE(f.auth_mgr.validate_session(oidc_session, SessionTouch::kSlide).has_value());

    AuditQuery q;
    q.action = "scim.user.deactivated";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "success");
    CHECK((*rows)[0].detail.find("api_tokens_revoked=2") != std::string::npos);
    CHECK((*rows)[0].detail.find("sessions_revoked=2") != std::string::npos);
}

TEST_CASE("ScimRoutes: credentials-first ordering — the revoke happens BEFORE the account is "
         "marked inactive",
         "[pg][scim][routes][adr2001][deprovision]") {
    // Ordering assertion via the audit trail: `deactivate()`'s credential
    // revoke runs, and only on success does remove_user()/set_active(false)
    // follow — so a persisted "api_tokens_revoked=" detail on the SAME
    // "scim.user.deactivated" success row that marks the account inactive
    // is only reachable if the revoke ran first (a revoke error aborts
    // before remove_user ever runs — see the fail-closed test below).
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ursula"}})->body);
    auto id = created["id"].get<std::string>();
    auto token = f.token_store->create_token("t", "ursula");
    REQUIRE(token.has_value());

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(f.token_store->validate_token(*token).has_value());
    CHECK_FALSE(f.auth_mgr.get_user_role("ursula").has_value()); // account inactive
}

TEST_CASE("ScimRoutes: DELETE revokes API tokens for BOTH the slug and every linked OIDC "
         "identity",
         "[pg][scim][routes][adr2001][delete]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "victor"}})->body);
    auto id = created["id"].get<std::string>();

    const std::string iss = "https://idp.example.com/";
    const std::string sub = "sub-victor-1";
    REQUIRE(f.scim_store->upsert_link(iss, sub, id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, sub);

    auto slug_token = f.token_store->create_token("slug-token", "victor");
    REQUIRE(slug_token.has_value());
    auto oidc_token = f.token_store->create_token("oidc-token", oidc_principal);
    REQUIRE(oidc_token.has_value());

    auto res = f.del("/scim/v2/Users/" + id);
    REQUIRE(res);
    CHECK(res->status == 204);

    CHECK_FALSE(f.token_store->validate_token(*slug_token).has_value());
    CHECK_FALSE(f.token_store->validate_token(*oidc_token).has_value());
}

TEST_CASE("ScimRoutes: create-with-active:false revokes a pre-existing slug-keyed token before "
         "the account goes inactive",
         "[pg][scim][routes][adr2001][create]") {
    // A slug-keyed API token minted against a username BEFORE that username
    // is provisioned via SCIM is unusual (SCIM users are normally SSO-only,
    // ADR-2001 context) but not impossible (ApiTokenStore does not require
    // the principal to already exist) — this pins that the create-with-
    // active:false seam still revokes it, matching the other three
    // deprovision seams rather than silently skipping the slug's own
    // credentials because the account is brand new.
    Fixture f;
    auto pre_token = f.token_store->create_token("pre-existing", "walter");
    REQUIRE(pre_token.has_value());

    auto res = f.post("/scim/v2/Users", {{"userName", "walter"}, {"active", false}});
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(json::parse(res->body)["active"] == false);

    CHECK_FALSE(f.token_store->validate_token(*pre_token).has_value());
    CHECK_FALSE(f.auth_mgr.get_user_role("walter").has_value());
}

TEST_CASE("ScimRoutes: PATCH active=false fails closed when a token revoke does not persist — "
         "never reports a clean deprovision (ADR-2001 §3 fail-closed mutation-check)",
         "[pg][scim][routes][adr2001][deprovision][failclosed]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "uma"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("uma").has_value());

    // A dedicated size-1 pool for a SECOND ApiTokenStore over the SAME
    // database, registered on a fresh sink alongside the fixture's healthy
    // ScimStore/AuthDB — the "hog the pool" idiom
    // (test_api_token_store.cpp "an EXHAUSTED connection pool is
    // kUnavailable") forces revoke_for_principal's try_acquire_for to time
    // out and return std::unexpected, without degrading AuthDB/ScimStore's
    // own health (so provenance/role checks still pass cleanly).
    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());

    test::TestRouteSink starved_sink;
    ScimRoutes starved_routes;
    starved_routes.register_routes(starved_sink, f.scim_store.get(), &f.auth_mgr,
                                   f.audit_store.get(), /*scim_admin_group=*/{},
                                   /*engine_principal_store=*/nullptr, &starved_token_store);

    auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog); // holds the pool's only connection

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = starved_sink.dispatch("PATCH", "/scim/v2/Users/" + id, patch_body.dump(),
                                     "application/scim+json", f.auth_header());
    REQUIRE(res);
    CHECK(res->status == 500);
    hog.reset(); // release before touching the DB again below

    // NOT a clean success: the account is still active/live — never marked
    // inactive on top of a credential revoke that never persisted.
    // MUTATION-CHECK (ADR-2001 task spec, manually verified during
    // development): removing `revoke_linked_credentials_or_fail`'s early
    // `return false` in deactivate() (letting a non-persisted revoke fall
    // through to remove_user/set_active/the 200 success response) makes
    // this same request report 200 and get_user_role() come back empty —
    // failing both CHECKs below.
    CHECK(f.auth_mgr.get_user_role("uma").has_value());
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK(stored->active);

    AuditQuery q;
    q.action = "scim.user.deactivated";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "partial");
    CHECK((*rows)[0].detail.find("api_tokens_db_error=true") != std::string::npos);
}

// ── UP-3: the second credential sweep, after the account removal ─────────────
//
// The issuance gate reads the SCIM mirror, which a deprovision writes LAST (after the credentials-
// first revoke and the account removal). A session still cached on another replica can therefore
// mint an API token in that window, and without a later sweep that token would outlive the
// deprovision. The window is made deterministic here: a row lock on the SCIM resource, held from a
// connection of the test's own, parks the route at its mirror write (the UPDATE / DELETE of the
// scim_resources row), which runs after the first revoke and after the account removal.

namespace {

/// A held `SELECT ... FOR UPDATE` on one SCIM resource row from a connection of its own.
class ResourceRowLock {
public:
    ResourceRowLock(const std::string& dsn, const std::string& scim_id) : conn_{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn_.get()) == CONNECTION_OK);
        REQUIRE(yuzu::server::pg::PgResult{PQexec(conn_.get(), "BEGIN")}.ok());
        const std::string sql = "SELECT 1 FROM scim_store.scim_resources WHERE scim_id = '" + scim_id +
                                "' FOR UPDATE";
        yuzu::server::pg::PgResult r{PQexec(conn_.get(), sql.c_str())};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(r.get()) == 1);
        held_ = true;
    }
    ~ResourceRowLock() { release(); }
    ResourceRowLock(const ResourceRowLock&) = delete;
    ResourceRowLock& operator=(const ResourceRowLock&) = delete;

    void release() {
        if (!held_)
            return;
        held_ = false;
        yuzu::server::pg::PgResult r{PQexec(conn_.get(), "ROLLBACK")}; // nothing was changed
    }

private:
    yuzu::server::pg::PgConn conn_;
    bool held_{false};
};

/// Declared AFTER the std::async that the lock parks: it is then destroyed BEFORE the future, so a
/// failed REQUIRE releases the lock and lets the route finish instead of the future's destructor
/// waiting forever on a route that is waiting for the lock.
struct LockReleaseGuard {
    ResourceRowLock& lock;
    ~LockReleaseGuard() { lock.release(); }
};

/// True once some other backend of THIS database is waiting on a lock in a statement that names
/// scim_resources (the parked route). Polled against a deadline, never a fixed sleep.
bool wait_until_route_parked(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
    while (std::chrono::steady_clock::now() < deadline) {
        yuzu::server::pg::PgResult r{PQexec(
            conn.get(),
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND pid <> pg_backend_pid() AND wait_event_type = 'Lock' "
            "AND query ILIKE '%scim_resources%'")};
        if (r.ok() && PQntuples(r.get()) == 1 && std::string(PQgetvalue(r.get(), 0, 0)) != "0")
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
    return false;
}

json deactivate_patch_body() {
    return {{"Operations", json::array({{{"op", "replace"}, {"value", {{"active", false}}}}})}};
}

/// Parks the NEXT deactivating mirror write (an UPDATE of a scim_resources row from active to
/// inactive) from a connection of the test's own, WITHOUT needing the scim_id in advance: a
/// BEFORE UPDATE trigger of the test database blocks on an advisory lock this class holds. The
/// route is then parked after the first revoke and the account removal, exactly like
/// `ResourceRowLock`, but a case that does not yet know the resource id (a POST that creates it)
/// and a case that must write to the resource's child tables while the route waits (a link row;
/// `identity_links` carries no foreign key to the resource, so its rows also survive the
/// resource's deletion) can use it too. DDL against the test's own cloned database.
class MirrorWriteParkLock {
public:
    explicit MirrorWriteParkLock(const std::string& dsn) : conn_{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn_.get()) == CONNECTION_OK);
        run("CREATE FUNCTION scim_store.yuzu_test_park_mirror() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN IF OLD.active AND NOT NEW.active THEN PERFORM "
            "pg_advisory_xact_lock(7316001); END IF; RETURN NEW; END $$");
        run("CREATE TRIGGER yuzu_test_park_mirror BEFORE UPDATE ON scim_store.scim_resources FOR "
            "EACH ROW EXECUTE FUNCTION scim_store.yuzu_test_park_mirror()");
        run("SELECT pg_advisory_lock(7316001)");
        held_ = true;
    }
    ~MirrorWriteParkLock() { release(); }
    MirrorWriteParkLock(const MirrorWriteParkLock&) = delete;
    MirrorWriteParkLock& operator=(const MirrorWriteParkLock&) = delete;

    void release() {
        if (!held_)
            return;
        held_ = false;
        yuzu::server::pg::PgResult r{PQexec(conn_.get(), "SELECT pg_advisory_unlock(7316001)")};
    }

private:
    void run(const char* sql) {
        yuzu::server::pg::PgResult r{PQexec(conn_.get(), sql)};
        REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
    }

    yuzu::server::pg::PgConn conn_;
    bool held_{false};
};

/// Same release-before-the-future ordering contract as `LockReleaseGuard`.
struct MirrorParkReleaseGuard {
    MirrorWriteParkLock& lock;
    ~MirrorParkReleaseGuard() { lock.release(); }
};

/// One statement on a connection of the test's own, committed before it returns.
void commit_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    REQUIRE(r.ok());
}

/// `scim_store.saml_identity_links` moved aside: every link read (which always reads this table
/// after the OIDC one) fails, while the OIDC links, the resources and the audit store keep
/// working. RAII: restored on destruction, also when a REQUIRE unwinds.
class SamlLinksFault : public yuzu::test::SqlFault {
public:
    explicit SamlLinksFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "ALTER TABLE scim_store.saml_identity_links RENAME TO saml_identity_links_fault",
                   "ALTER TABLE scim_store.saml_identity_links_fault RENAME TO "
                   "saml_identity_links") {}
};

/// A ONE-SHOT fault on the SAML link read: the real table is renamed aside and a view of the old
/// name reads it through a function that raises on exactly the `nth` read since `arm()` and
/// answers every other read from the real rows. Lets a case fail ONE specific link read of a
/// request (a SET-RETURNING function in a FROM clause runs once per query, so one read is one
/// call). RAII, like `SamlLinksFault`. A PUT/PATCH replay of an already-deactivated user reads the
/// link set three times: the converge read, the second sweep's re-resolution, and the erasure
/// seam's own read. `on_nth` is the plpgsql statement run on that read in place of the raise
/// (e.g. an INSERT of an OIDC link, which lands after the OIDC half of that read has already
/// answered, so the NEXT read is the first to see it).
class SamlLinkNthReadFault : public yuzu::test::SqlFault {
public:
    SamlLinkNthReadFault(yuzu::server::pg::PgPool& pool, int nth,
                         const std::string& on_nth = "RAISE EXCEPTION 'yuzu_test_saml_read';")
        : SqlFault(
              pool,
              "DO $do$ BEGIN "
              "ALTER TABLE scim_store.saml_identity_links RENAME TO saml_identity_links_real; "
              "DROP SEQUENCE IF EXISTS public.yuzu_test_saml_read_seq; "
              "CREATE SEQUENCE public.yuzu_test_saml_read_seq; "
              "EXECUTE $f$CREATE FUNCTION public.yuzu_test_saml_links() "
              "RETURNS SETOF scim_store.saml_identity_links_real LANGUAGE plpgsql AS $b$ BEGIN "
              "IF nextval('public.yuzu_test_saml_read_seq') = " + std::to_string(nth) + " THEN " +
              on_nth + " END IF; "
              "RETURN QUERY SELECT * FROM scim_store.saml_identity_links_real; END $b$$f$; "
              "EXECUTE $f$CREATE VIEW scim_store.saml_identity_links AS "
              "SELECT * FROM public.yuzu_test_saml_links()$f$; "
              "END $do$",
              "DO $do$ BEGIN "
              "DROP VIEW IF EXISTS scim_store.saml_identity_links; "
              "DROP FUNCTION IF EXISTS public.yuzu_test_saml_links(); "
              "DROP SEQUENCE IF EXISTS public.yuzu_test_saml_read_seq; "
              "IF to_regclass('scim_store.saml_identity_links_real') IS NOT NULL THEN "
              "ALTER TABLE scim_store.saml_identity_links_real RENAME TO saml_identity_links; "
              "END IF; END $do$") {}
};

/// A second `ApiTokenStore` over a ONE-connection pool of the fixture's database. A route wired
/// to it revokes normally until the test takes the pool's only connection (`pool.try_acquire_for`)
/// while the route is parked: the second sweep then cannot lease one and does not persist.
struct StarvedTokenStore {
    explicit StarvedTokenStore(const std::string& dsn)
        : pool{{.conninfo = dsn, .size = 1}}, store{pool} {
        REQUIRE(store.is_open());
    }
    yuzu::server::pg::PgPool pool;
    ApiTokenStore store;
};

/// The audit rows of one action for one resource, oldest first.
std::vector<AuditEvent> audit_rows(Fixture& f, const std::string& action, const std::string& target_id) {
    AuditQuery q;
    q.action = action;
    q.target_id = target_id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    return *rows;
}

} // namespace

TEST_CASE("ScimRoutes: a token minted by a still-cached session between the first revoke and the "
          "mirror write is revoked by the post-removal sweep (UP-3)",
          "[pg][scim][routes][adr2001][deprovision][issuance]") {
    Fixture f;
    // The production gate: it admits while the SCIM mirror still reads active, which is exactly
    // the window under test.
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });

    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "paula"}})->body);
    const auto id = created["id"].get<std::string>();
    const std::string iss = "https://idp.example.com/";
    const std::string sub = "sub-paula-1";
    REQUIRE(f.scim_store->upsert_link(iss, sub, id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, sub);
    auto early = f.token_store->create_token("early", oidc_principal);
    REQUIRE(early.has_value());

    SECTION("PATCH active=false") {
        ResourceRowLock lock{f.auth_db.dsn(), id};
        auto route = std::async(std::launch::async, [&] {
            return f.patch("/scim/v2/Users/" + id, deactivate_patch_body());
        });
        LockReleaseGuard guard{lock};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));

        // The first revoke has run (the pre-existing token is gone) and the mirror still reads
        // active, so a cached session's issuance is admitted: the permanent-survivor case.
        auto rows = f.token_store->list_tokens(oidc_principal);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        REQUIRE((*rows)[0].revoked);
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                    oidc_principal, 0);
        REQUIRE(late.has_value());
        CHECK(f.token_store->validate_token(*late).has_value());

        lock.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK_FALSE(f.token_store->validate_token(*late).has_value()); // the second sweep got it
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
        // And the gate is closed now.
        CHECK_FALSE(f.token_store
                        ->create_token_for(IssuanceCaller::interactive(), "later", oidc_principal, 0)
                        .has_value());

        AuditQuery q;
        q.action = "scim.user.deactivated";
        q.target_id = id;
        auto audit = f.audit_store->query(q);
        REQUIRE(audit.has_value());
        REQUIRE(audit->size() == 1);
        CHECK((*audit)[0].result == "success");
        CHECK((*audit)[0].detail.find("post_removal_tokens_revoked=1") != std::string::npos);
    }
    SECTION("DELETE of an active user") {
        ResourceRowLock lock{f.auth_db.dsn(), id};
        auto route = std::async(std::launch::async, [&] { return f.del("/scim/v2/Users/" + id); });
        LockReleaseGuard guard{lock};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));

        auto rows = f.token_store->list_tokens(oidc_principal);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        REQUIRE((*rows)[0].revoked);
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                    oidc_principal, 0);
        REQUIRE(late.has_value());

        lock.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 204);
        CHECK_FALSE(f.token_store->validate_token(*late).has_value());
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
    }
}

TEST_CASE("ScimRoutes: a post-removal sweep that does not persist answers 500 and audits partial; "
          "the account is already deactivated (UP-3)",
          "[pg][scim][routes][adr2001][deprovision][issuance][failclosed]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "quentin"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("quentin").has_value());

    // A route whose ApiTokenStore has a one-connection pool: the first revoke leases it and gives
    // it back; the test then takes it while the route is parked at the mirror write, so the second
    // sweep cannot lease a connection and does not persist.
    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());
    test::TestRouteSink starved_sink;
    ScimRoutes starved_routes;
    starved_routes.register_routes(starved_sink, f.scim_store.get(), &f.auth_mgr,
                                   f.audit_store.get(), /*scim_admin_group=*/{},
                                   /*engine_principal_store=*/nullptr, &starved_token_store);

    ResourceRowLock lock{f.auth_db.dsn(), id};
    auto route = std::async(std::launch::async, [&] {
        return starved_sink.dispatch("PATCH", "/scim/v2/Users/" + id,
                                     deactivate_patch_body().dump(), "application/scim+json",
                                     f.auth_header());
    });
    LockReleaseGuard guard{lock};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
    auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    lock.release();
    auto res = route.get();
    hog.reset();
    REQUIRE(res);
    CHECK(res->status == 500);

    // Past the point of no return: the account is down and the mirror reads inactive.
    CHECK_FALSE(f.auth_mgr.get_user_role("quentin").has_value());
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK_FALSE(stored->active);

    AuditQuery q;
    q.action = "scim.user.deactivated";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "partial");
    CHECK((*rows)[0].detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
}

// A retry of a deprovision whose second sweep did not persist CONVERGES: the IdP retries the
// 500, the already-inactive branch of the replay runs the same idempotent sweep again, and the
// token minted in the window is revoked. The fault is the starved pool of the UP-3 case above (a
// second ApiTokenStore over a one-connection pool, hogged while the route is parked), never a
// mock; the replays go through the fixture's healthy routes over the same database.
TEST_CASE("ScimRoutes: a retry after a non-persisted post-removal sweep CONVERGES - PATCH, PUT and "
          "DELETE of the now-inactive resource revoke the token minted in the window (G8-ADB-1)",
          "[pg][scim][routes][adr2001][deprovision][issuance][failclosed][retry]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rhea"}})->body);
    const auto id = created["id"].get<std::string>();
    const std::string iss = "https://idp.example.com/";
    REQUIRE(f.scim_store->upsert_link(iss, "sub-rhea-1", id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-rhea-1");

    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());
    test::TestRouteSink starved_sink;
    ScimRoutes starved_routes;
    starved_routes.register_routes(starved_sink, f.scim_store.get(), &f.auth_mgr,
                                   f.audit_store.get(), /*scim_admin_group=*/{},
                                   /*engine_principal_store=*/nullptr, &starved_token_store);

    // The first deprovision: parked at the mirror write, a cached session mints in the window,
    // and the second sweep cannot lease a connection.
    std::string late;
    {
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return starved_sink.dispatch("PATCH", "/scim/v2/Users/" + id,
                                         deactivate_patch_body().dump(), "application/scim+json",
                                         f.auth_header());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        auto minted = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                      oidc_principal, 0);
        REQUIRE(minted.has_value());
        late = *minted;
        auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        park.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
    }
    // Not converged: the account is down, the token is still live, one `partial` row says so.
    CHECK_FALSE(f.auth_mgr.get_user_role("rhea").has_value());
    CHECK(f.token_store->list_active_for_principal(oidc_principal).size() == 1);
    {
        const auto rows = audit_rows(f, "scim.user.deactivated", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "partial");
        CHECK(rows[0].detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
    }

    // The retry, with the fault removed.
    auto success_row = [&](const std::string& action) -> std::optional<AuditEvent> {
        for (const auto& r : audit_rows(f, action, id))
            if (r.result == "success")
                return r;
        return std::nullopt;
    };
    SECTION("PATCH active=false replay") {
        auto res = f.patch("/scim/v2/Users/" + id, deactivate_patch_body());
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
        CHECK_FALSE(f.token_store->validate_token(late).has_value());
        const auto row = success_row("scim.user.deactivated");
        REQUIRE(row.has_value());
        CHECK(row->detail.find("inactive_replay_sweep=true") != std::string::npos);
        CHECK(row->detail.find("post_removal_tokens_revoked=1") != std::string::npos);
        // Converged: a further replay is a quiet no-op (no new audit row).
        const auto before = audit_rows(f, "scim.user.deactivated", id).size();
        CHECK(f.patch("/scim/v2/Users/" + id, deactivate_patch_body())->status == 200);
        CHECK(audit_rows(f, "scim.user.deactivated", id).size() == before);
    }
    SECTION("PUT active=false replay") {
        auto res = f.put("/scim/v2/Users/" + id, {{"userName", "rhea"}, {"active", false}});
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
        CHECK_FALSE(f.token_store->validate_token(late).has_value());
        const auto row = success_row("scim.user.deactivated");
        REQUIRE(row.has_value());
        CHECK(row->detail.find("inactive_replay_sweep=true") != std::string::npos);
        CHECK(row->detail.find("post_removal_tokens_revoked=1") != std::string::npos);
    }
    SECTION("DELETE of the already-inactive resource") {
        auto res = f.del("/scim/v2/Users/" + id);
        REQUIRE(res);
        CHECK(res->status == 204);
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
        CHECK_FALSE(f.token_store->validate_token(late).has_value());
        const auto row = success_row("scim.user.deleted");
        REQUIRE(row.has_value()); // the sweep row; the delete's own success row carries no count
        bool swept_row = false;
        for (const auto& r : audit_rows(f, "scim.user.deleted", id))
            if (r.result == "success" &&
                r.detail.find("inactive_replay_sweep=true") != std::string::npos &&
                r.detail.find("post_removal_tokens_revoked=1") != std::string::npos)
                swept_row = true;
        CHECK(swept_row);
        CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value()); // mapping gone only now
    }
}

TEST_CASE("ScimRoutes: create-with-active:false sweeps a token minted by a cached session before the "
          "mirror write (G8-QE-1), and a sweep that does not persist answers 500 + partial",
          "[pg][scim][routes][adr2001][create][issuance]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });

    SECTION("the late token is revoked and the 201 audit row counts it") {
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return f.post("/scim/v2/Users", {{"userName", "selene"}, {"active", false}});
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        // Past the first revoke and the account removal; the mirror still reads active.
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                    "selene", 0);
        REQUIRE(late.has_value());
        CHECK(f.token_store->validate_token(*late).has_value());
        park.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 201);
        const auto id = json::parse(res->body)["id"].get<std::string>();
        CHECK_FALSE(f.token_store->validate_token(*late).has_value());
        CHECK(f.token_store->list_active_for_principal("selene").empty());
        const auto rows = audit_rows(f, "scim.user.provisioned", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "success");
        CHECK(rows[0].detail.find("post_removal_tokens_revoked=1") != std::string::npos);
    }
    SECTION("a sweep that cannot persist answers 500, audits partial, and leaves the account down") {
        yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
        ApiTokenStore starved_token_store{starved_pool};
        REQUIRE(starved_token_store.is_open());
        test::TestRouteSink starved_sink;
        ScimRoutes starved_routes;
        starved_routes.register_routes(starved_sink, f.scim_store.get(), &f.auth_mgr,
                                       f.audit_store.get(), /*scim_admin_group=*/{},
                                       /*engine_principal_store=*/nullptr, &starved_token_store);
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return starved_sink.dispatch("POST", "/scim/v2/Users",
                                         json{{"userName", "tiber"}, {"active", false}}.dump(),
                                         "application/scim+json", f.auth_header());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late", "tiber", 0);
        REQUIRE(late.has_value());
        auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        park.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK_FALSE(f.auth_mgr.get_user_role("tiber").has_value()); // already deactivated
        CHECK(f.token_store->list_active_for_principal("tiber").size() == 1);
        AuditQuery q;
        q.action = "scim.user.provisioned";
        auto rows = f.audit_store->query(q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].result == "partial");
        CHECK((*rows)[0].detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
    }
}

namespace {
/// A second ScimRoutes over the fixture's stores whose hook records every call (or throws).
struct HookedScim {
    test::TestRouteSink sink;
    ScimRoutes routes;
    std::vector<std::vector<std::string>> calls;
    std::vector<std::string> degraded; // R2-1: erasure-degrade reports, in order
    explicit HookedScim(Fixture& f, bool throws = false, ApiTokenStore* token_store = nullptr,
                        EnginePrincipalStore* engine_store = nullptr) {
        routes.set_on_deprovisioned([this, throws](const std::vector<std::string>& principals) {
            calls.push_back(principals);
            if (throws)
                throw std::runtime_error("erasure exploded");
        });
        routes.set_on_erasure_degraded(
            [this](std::string_view reason) { degraded.emplace_back(reason); });
        routes.register_routes(sink, f.scim_store.get(), &f.auth_mgr, f.audit_store.get(),
                               /*scim_admin_group=*/{}, engine_store,
                               token_store ? token_store : f.token_store.get(),
                               f.analytics_store.get());
    }
    auto send(Fixture& f, const std::string& method, const std::string& path,
              const std::string& body = {}) {
        return sink.dispatch(method, path, body, "application/scim+json", f.auth_header());
    }
};
const json kDeactivate{{"Operations", json::array({{{"op", "replace"},
                                                    {"value", {{"active", false}}}}})}};
} // namespace

TEST_CASE("ScimRoutes: an identity linked for the first time inside the window is swept by the second "
          "sweep (C4), reaches the erasure hook, and an unreadable link set is not 'nothing new'",
          "[pg][scim][routes][adr2001][deprovision][issuance]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    HookedScim h{f};
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "olga"}})->body);
    const auto id = created["id"].get<std::string>(); // no identity link yet
    const std::string iss = "https://idp.example.com/";
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-olga-1");

    MirrorWriteParkLock park{f.auth_db.dsn()};
    auto route = std::async(std::launch::async,
                            [&] { return h.send(f, "PATCH", "/scim/v2/Users/" + id,
                                                deactivate_patch_body().dump()); });
    MirrorParkReleaseGuard guard{park};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));

    SECTION("a first-ever login links and mints; the second sweep revokes it and the erasure hook "
            "receives the new identity") {
        // The link forms while the mirror still reads active, after the first resolution.
        REQUIRE(f.scim_store->upsert_link(iss, "sub-olga-1", id));
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                    oidc_principal, 0);
        REQUIRE(late.has_value());
        park.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK_FALSE(f.token_store->validate_token(*late).has_value());
        CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
        const auto rows = audit_rows(f, "scim.user.deactivated", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "success");
        CHECK(rows[0].detail.find("post_removal_new_principals=1") != std::string::npos);
        CHECK(rows[0].detail.find("post_removal_tokens_revoked=1") != std::string::npos);
        // A first-ever login's identity is erased too, not only the pre-removal set.
        REQUIRE(h.calls.size() == 1);
        CHECK(std::ranges::find(h.calls[0], std::string("olga")) != h.calls[0].end());
        CHECK(std::ranges::find(h.calls[0], oidc_principal) != h.calls[0].end());
    }
    SECTION("a link read that fails at the second resolution answers 500 + partial; the retry "
            "converges once the read recovers") {
        SamlLinksFault fault{f.auth_db.pool()};
        fault.arm();
        park.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto partial = audit_rows(f, "scim.user.deactivated", id);
        REQUIRE(partial.size() == 1);
        CHECK(partial[0].result == "partial");
        CHECK(partial[0].detail.find("post_removal_link_resolution_failed=true") !=
              std::string::npos);
        CHECK(partial[0].detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
        CHECK(partial[0].detail.find("post_removal_new_principals") == std::string::npos);
        // The account is down, so the erasure still ran over the set the sweep knew.
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] == std::vector<std::string>{"olga"});

        fault.repair();
        auto retry = h.send(f, "PATCH", "/scim/v2/Users/" + id, deactivate_patch_body().dump());
        REQUIRE(retry);
        CHECK(retry->status == 200);
    }
}

TEST_CASE("ScimRoutes: DELETE of an active user sweeps an identity linked for the first time inside "
          "the window and the erasure hook receives it (C4)",
          "[pg][scim][routes][adr2001][deprovision][issuance]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    HookedScim h{f};
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "pavel"}})->body)["id"]
                        .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-pavel-1");

    ResourceRowLock lock{f.auth_db.dsn(), id};
    auto route = std::async(std::launch::async,
                            [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
    LockReleaseGuard guard{lock};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
    REQUIRE(f.scim_store->upsert_link(iss, "sub-pavel-1", id));
    auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                oidc_principal, 0);
    REQUIRE(late.has_value());
    lock.release();
    auto res = route.get();
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK_FALSE(f.token_store->validate_token(*late).has_value());
    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "success");
    CHECK(rows[0].detail.find("post_removal_new_principals=1") != std::string::npos);
    CHECK(rows[0].detail.find("post_removal_tokens_revoked=1") != std::string::npos);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], std::string("pavel")) != h.calls[0].end());
    CHECK(std::ranges::find(h.calls[0], oidc_principal) != h.calls[0].end());
}

// ── The post-commit follow-ups on every Refused arm of the second sweep (G8B-QE-1) ──
//
// A second sweep that does not persist answers 500 + `partial`, but the account IS already down,
// so the erasure hook (over the UNION: the pre-removal set plus an identity a first-ever login
// linked inside the window) and, where the route has it, the engine-owner flag still run. The
// fault is the starved pool of the UP-3 cases (never a mock), and the engine-principal store is a
// real one whose owner is the deprovisioned user.

namespace {
const std::string kWindowIssuer = "https://idp.example.com/";

/// An active engine principal owned by `owner`, so `flag_owner_deprovisioned` has something to flag.
void own_an_engine_principal(EnginePrincipalStore& engines, const std::string& owner) {
    auto r = engines.create("Owned by " + owner, owner, "second-sweep follow-up test", "internal",
                            "admin", "engine:" + owner + "-svc");
    REQUIRE(r.has_value());
}

std::size_t owner_flag_rows(Fixture& f, const std::string& owner) {
    return audit_rows(f, "engine_principal.owner_deprovisioned", owner).size();
}
} // namespace

TEST_CASE("ScimRoutes: a second sweep that does not persist still runs the erasure hook over the "
          "union and flags an engine-principal owner (deactivate, create-inactive, DELETE-active)",
          "[pg][scim][routes][adr2001][deprovision][issuance][failclosed][erasure]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    StarvedTokenStore starved{f.auth_db.dsn()};
    HookedScim h{f, /*throws=*/false, &starved.store, &engines};

    SECTION("PATCH active=false (deactivate)") {
        own_an_engine_principal(engines, "hedda");
        const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "hedda"}})->body)["id"]
                            .get<std::string>();
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return h.send(f, "PATCH", "/scim/v2/Users/" + id, deactivate_patch_body().dump());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-hedda", id)); // first-ever login
        auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        park.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto rows = audit_rows(f, "scim.user.deactivated", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "partial");
        CHECK(rows[0].detail.find("post_removal_new_principals=1") != std::string::npos);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] ==
              std::vector<std::string>{"hedda", oidc::oidc_principal_id(kWindowIssuer, "sub-hedda")});
        CHECK(owner_flag_rows(f, "hedda") == 1);
    }
    SECTION("PUT active=false (deactivate)") {
        own_an_engine_principal(engines, "ines");
        const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "ines"}})->body)["id"]
                            .get<std::string>();
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return h.send(f, "PUT", "/scim/v2/Users/" + id,
                          json{{"userName", "ines"}, {"active", false}}.dump());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-ines", id));
        auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        park.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] ==
              std::vector<std::string>{"ines", oidc::oidc_principal_id(kWindowIssuer, "sub-ines")});
        CHECK(owner_flag_rows(f, "ines") == 1);
    }
    SECTION("POST active:false (create-inactive): the hook runs, the route has no owner flag") {
        own_an_engine_principal(engines, "jorn");
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return h.send(f, "POST", "/scim/v2/Users",
                          json{{"userName", "jorn"}, {"active", false}}.dump());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        const auto resource = f.scim_store->get_by_username("jorn"); // the row exists, still active
        REQUIRE(resource.has_value());
        REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-jorn", resource->scim_id));
        auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        park.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto rows = audit_rows(f, "scim.user.provisioned", resource->scim_id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "partial");
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] ==
              std::vector<std::string>{"jorn", oidc::oidc_principal_id(kWindowIssuer, "sub-jorn")});
        CHECK(owner_flag_rows(f, "jorn") == 0); // POST never carried the engine-principal store
    }
    SECTION("DELETE of an active user") {
        own_an_engine_principal(engines, "kara");
        const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "kara"}})->body)["id"]
                            .get<std::string>();
        ResourceRowLock lock{f.auth_db.dsn(), id};
        auto route = std::async(std::launch::async,
                                [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
        LockReleaseGuard guard{lock};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-kara", id));
        auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        lock.release();
        auto res = route.get();
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        const auto rows = audit_rows(f, "scim.user.deleted", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "partial");
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] ==
              std::vector<std::string>{"kara", oidc::oidc_principal_id(kWindowIssuer, "sub-kara")});
        CHECK(owner_flag_rows(f, "kara") == 1);
    }
}

// ── A sessions-only replay is on the record (G8B-SEC-1) ──────────────────────
//
// The first pass leaves a session the second sweep could not delete (the sessions leg fails, no
// token was ever minted); the retry removes it. That retry revoked a credential, so it writes a
// `success` row carrying `inactive_replay_sweep=true` and the session count; a replay that fails
// again writes a `partial` row with the same marker, distinguishable from the first attempt's.

TEST_CASE("ScimRoutes: a replay whose sweep revokes only a durable SESSION writes a success row "
          "that counts it; a failing replay's partial row carries the replay marker",
          "[pg][scim][routes][adr2001][deprovision][issuance][failclosed][retry][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    const std::string user = "lena";
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", user}})->body)["id"]
                        .get<std::string>();

    // The first deprovision: parked at the mirror write, a session of the (already removed)
    // account lands in the window, and the second sweep cannot delete it.
    {
        MirrorWriteParkLock park{f.auth_db.dsn()};
        auto route = std::async(std::launch::async, [&] {
            return f.patch("/scim/v2/Users/" + id, deactivate_patch_body());
        });
        MirrorParkReleaseGuard guard{park};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        // The durable row a login on another replica would have written (an account that is
        // already removed cannot mint through this replica).
        commit_sql(f.auth_db.dsn(),
                   "INSERT INTO session_store.sessions (token_hash, username, role, created_at_ms, "
                   "expires_at_ms, last_activity_ms) VALUES ('yuzu_test_window_session', '" + user +
                       "', 'user', 1, 99999999999999, 1)");
        REQUIRE(durable_session_rows(f, user) == 1);
        auto fault = yuzu::test::SessionDeleteFault::ForUser(f.auth_db.pool(), user);
        fault.arm();
        park.release();
        auto res = route.get();
        REQUIRE(res);
        CHECK(res->status == 500);
        // Left armed on purpose: the first replay below must fail the same way.
        SECTION("the faulted first pass and a failing replay") {
            const auto first = audit_rows(f, "scim.user.deactivated", id);
            REQUIRE(first.size() == 1);
            CHECK(first[0].result == "partial");
            CHECK(first[0].detail.find("account deactivated; post_removal_sweep_not_persisted=true; ") !=
                  std::string::npos);
            CHECK(first[0].detail.find("post_removal_tokens_revoked=0") != std::string::npos);
            CHECK(first[0].detail.find("post_removal_sessions_revoked=") != std::string::npos);
            CHECK(first[0].detail.find("inactive_replay_sweep") == std::string::npos);
            CHECK(durable_session_rows(f, user) == 1); // the durable row survived

            auto replay = f.patch("/scim/v2/Users/" + id, deactivate_patch_body());
            REQUIRE(replay);
            CHECK(replay->status == 500);
            const auto after = audit_rows(f, "scim.user.deactivated", id);
            REQUIRE(after.size() == 2);
            std::size_t replay_rows = 0;
            for (const auto& r : after) {
                if (r.detail.find("inactive_replay_sweep=true") == std::string::npos)
                    continue;
                ++replay_rows;
                CHECK(r.result == "partial");
                CHECK(r.detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
                CHECK(r.detail.find("post_removal_tokens_revoked=0") != std::string::npos);
            }
            CHECK(replay_rows == 1); // only the replay's row carries the marker
        }
        SECTION("the retry with the fault removed (PATCH, PUT, DELETE of the inactive resource)") {
            fault.repair();
            const std::string action = "scim.user.deactivated";
            std::unique_ptr<httplib::Response> retry;
            std::string audit_action = action;
            SECTION("PATCH replay") { retry = f.patch("/scim/v2/Users/" + id, deactivate_patch_body()); }
            SECTION("PUT replay") {
                retry = f.put("/scim/v2/Users/" + id, {{"userName", user}, {"active", false}});
            }
            SECTION("DELETE of the already-inactive resource") {
                audit_action = "scim.user.deleted";
                retry = f.del("/scim/v2/Users/" + id);
            }
            REQUIRE(retry);
            CHECK((retry->status == 200 || retry->status == 204));
            CHECK(durable_session_rows(f, user) == 0);
            bool swept_row = false;
            for (const auto& r : audit_rows(f, audit_action, id))
                if (r.result == "success" &&
                    r.detail.find("inactive_replay_sweep=true") != std::string::npos &&
                    r.detail.find("post_removal_tokens_revoked=0") != std::string::npos &&
                    r.detail.find("post_removal_sessions_revoked=1") != std::string::npos)
                    swept_row = true;
            CHECK(swept_row); // a sessions-only replay is on the record
        }
    }
}

// ── DELETE of an ACTIVE user whose mapping-row delete fails (G8C-COMP-1) ─────────────────────────

namespace {
/// A BEFORE DELETE trigger on `scim_store.scim_resources` that raises, so `delete_by_scim_id`
/// fails at query time while every earlier step of the DELETE (revoke, account removal) and the
/// audit store keep working. RAII: removed on destruction, also when a REQUIRE unwinds.
class ScimResourceDeleteFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceDeleteFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_delete_fail() RETURNS trigger "
                   "LANGUAGE plpgsql AS $b$ BEGIN "
                   "RAISE EXCEPTION 'yuzu_test_scim_delete'; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_delete_fail BEFORE DELETE ON "
                   "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_scim_delete_fail()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_delete_fail ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_delete_fail(); "
                   "END $do$") {}
};
} // namespace

TEST_CASE("ScimRoutes: DELETE of an active user whose mapping-row delete fails answers 500 and "
          "audits that the account is already removed",
          "[pg][scim][routes][delete][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "mabel"}})->body);
    const auto id = created["id"].get<std::string>();

    ScimResourceDeleteFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = f.del("/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to remove the SCIM resource mapping") != std::string::npos);

    // The account is already removed and the mapping row is still there.
    CHECK_FALSE(f.auth_mgr.get_user_role("mabel").has_value());
    CHECK(f.scim_store->get_by_scim_id(id).has_value());

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    const std::string prefix = "account_removed=true mapping_delete_failed=true";
    REQUIRE(rows[0].detail.rfind(prefix, 0) == 0);
    // The first revoke's detail follows, space separated (same grammar as every other row).
    CHECK(rows[0].detail.find(" api_tokens_revoked=") != std::string::npos);
    CHECK(rows[0].detail.find(" sessions_revoked=") != std::string::npos);

    // The mirror was written inactive BEFORE the mapping delete, so the retry takes the
    // already-inactive branch and converges (it does not meet the 404 of a still-active mirror).
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value());
    CHECK_FALSE(mirror->active);
    auto retry = f.del("/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 204);
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
}

// ── DELETE of an ACTIVE user whose second sweep does not persist converges on retry ──────────────

TEST_CASE("ScimRoutes: DELETE of an active user whose second sweep does not persist keeps the "
          "mapping row with the mirror inactive; the retry sweeps the token and removes the row",
          "[pg][scim][routes][adr2001][deprovision][issuance][failclosed][retry]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    StarvedTokenStore starved{f.auth_db.dsn()};
    HookedScim h{f, /*throws=*/false, &starved.store};
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "rosalind"}})->body)["id"]
                        .get<std::string>();
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-rosalind");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-rosalind", id));

    ResourceRowLock lock{f.auth_db.dsn(), id};
    auto route = std::async(std::launch::async,
                            [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
    LockReleaseGuard guard{lock};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
    // A cached session mints while the mirror still reads active.
    auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                oidc_principal, 0);
    REQUIRE(late.has_value());
    auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    lock.release();
    auto res = route.get();
    hog.reset();
    REQUIRE(res);
    CHECK(res->status == 500);

    // The mirror is inactive and the mapping row is still there, the gate is closed, and the
    // token the second sweep could not revoke is still live.
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value());
    CHECK_FALSE(mirror->active);
    CHECK_FALSE(f.token_store
                    ->create_token_for(IssuanceCaller::interactive(), "later", oidc_principal, 0)
                    .has_value());
    CHECK(f.token_store->list_active_for_principal(oidc_principal).size() == 1);
    const auto partial = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(partial.size() == 1);
    CHECK(partial[0].result == "partial");

    // The retry (fault removed) takes the already-inactive branch: sweep, then the row goes.
    auto retry = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 204);
    CHECK_FALSE(f.token_store->validate_token(*late).has_value());
    CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
}

// ── create with active:false whose mirror write fails (G8C-COMP-3) ───────────────────────────────

namespace {
/// A BEFORE UPDATE trigger on `scim_store.scim_resources` that raises, so `set_active` fails at
/// query time while the INSERT of the mapping, the account removal and the audit store keep
/// working. RAII: removed on destruction, also when a REQUIRE unwinds.
class ScimResourceUpdateFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceUpdateFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_update_fail() RETURNS trigger "
                   "LANGUAGE plpgsql AS $b$ BEGIN "
                   "RAISE EXCEPTION 'yuzu_test_scim_update'; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_update_fail BEFORE UPDATE ON "
                   "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_scim_update_fail()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_update_fail ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_update_fail(); "
                   "END $do$") {}
};
} // namespace

TEST_CASE("ScimRoutes: create with active:false whose mirror write fails answers 500 and audits "
          "the same mirror-failure detail as a deactivating DELETE",
          "[pg][scim][routes][create][deprovision]") {
    Fixture f;
    ScimResourceUpdateFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = f.post("/scim/v2/Users", {{"userName", "ottoline"}, {"active", false}});
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to persist the deactivated state") != std::string::npos);

    // The account is already deactivated: only the SCIM mirror write failed.
    CHECK_FALSE(f.auth_mgr.get_user_role("ottoline").has_value());

    const auto rows = audit_rows(f, "scim.user.provisioned", "ottoline");
    REQUIRE_FALSE(rows.empty());
    const auto& row = rows.back();
    CHECK(row.result == "failure");
    const std::string prefix = "auth account deactivated but scim_resource mirror write failed; ";
    REQUIRE(row.detail.rfind(prefix, 0) == 0);
    // The first revoke's detail follows (same grammar as the deactivate/delete arm).
    CHECK(row.detail.find(" api_tokens_revoked=") != std::string::npos);
    CHECK(row.detail.find(" sessions_revoked=") != std::string::npos);
}

namespace {
/// A BEFORE UPDATE trigger on `scim_store.scim_resources` that deletes the very row being updated
/// and skips the update: the mapping row vanishes between the account removal and the DELETE's
/// mirror write, exactly what a concurrent duplicate DELETE finishing first does.
class ScimResourceUpdateDeletesRowFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceUpdateDeletesRowFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_update_gone() RETURNS trigger "
                   "LANGUAGE plpgsql AS $b$ BEGIN "
                   "DELETE FROM scim_store.scim_resources WHERE scim_id = OLD.scim_id; "
                   "RETURN NULL; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_update_gone BEFORE UPDATE ON "
                   "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_scim_update_gone()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_update_gone ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_update_gone(); "
                   "END $do$") {}
};

/// A BEFORE UPDATE trigger that forces `active` back to true: a concurrent PUT/PATCH
/// `active:true` landing right after the DELETE's own mirror write.
class ScimResourceUpdateReactivatesFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceUpdateReactivatesFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_update_revive() RETURNS "
                   "trigger LANGUAGE plpgsql AS $b$ BEGIN "
                   "NEW.active := true; RETURN NEW; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_update_revive BEFORE UPDATE ON "
                   "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_scim_update_revive()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_update_revive ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_update_revive(); "
                   "END $do$") {}
};

/// A BEFORE UPDATE trigger that runs the update itself in a nested statement and then skips the
/// outer one: the write COMMITS (and bumps `etag_version`) but the statement's RETURNING yields no
/// row, so `set_active` reports failure exactly as a lost commit acknowledgement does. With
/// `reactivated` the nested write also leaves the row active with one further version bump: a
/// concurrent reactivation that landed before the DELETE's re-read.
class ScimResourceUpdateLostAckFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceUpdateLostAckFault(yuzu::server::pg::PgPool& pool,
                                            bool reactivated = false)
        : SqlFault(pool, arm_sql(reactivated),
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_update_lostack ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_update_lostack(); "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_lostack_seq; "
                   "END $do$"),
          pool_(pool) {}

    /// True once the trigger's outer-level branch ran (it bumps a sequence, which a rollback does
    /// not undo). Read it BEFORE `repair()`; a test that never sees it fired proved nothing.
    bool fired() {
        auto lease = pool_.acquire();
        if (!lease)
            return false;
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT is_called FROM public.yuzu_test_lostack_seq",
            std::vector<std::string>{});
        return r.status() == PGRES_TUPLES_OK && PQntuples(r.get()) == 1 &&
               std::string(PQgetvalue(r.get(), 0, 0)) == "t";
    }

private:
    static std::string arm_sql(bool reactivated) {
        const std::string set = reactivated
                                    ? "active = TRUE, etag_version = OLD.etag_version + 2 "
                                    : "active = NEW.active, etag_version = OLD.etag_version + 1 ";
        return "DO $do$ BEGIN "
               "CREATE SEQUENCE public.yuzu_test_lostack_seq; "
               "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_update_lostack() RETURNS "
               "trigger LANGUAGE plpgsql AS $b$ BEGIN "
               "IF pg_trigger_depth() = 1 THEN "
               "PERFORM nextval('public.yuzu_test_lostack_seq'); "
               "UPDATE scim_store.scim_resources SET " + set +
               "WHERE scim_id = OLD.scim_id; RETURN NULL; END IF; "
               "RETURN NEW; END $b$$f$; "
               "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_update_lostack BEFORE UPDATE ON "
               "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
               "public.yuzu_test_scim_update_lostack()$f$; "
               "END $do$";
    }

    yuzu::server::pg::PgPool& pool_;
};

/// A BEFORE DELETE trigger that skips the delete: the conditional mapping delete matches no row
/// although the row is still there, the shape of a reactivation and a second deactivation
/// interleaving around it.
class ScimResourceDeleteSkippedFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourceDeleteSkippedFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_scim_delete_skip() RETURNS "
                   "trigger LANGUAGE plpgsql AS $b$ BEGIN RETURN NULL; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_scim_delete_skip BEFORE DELETE ON "
                   "scim_store.scim_resources FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_scim_delete_skip()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_scim_delete_skip ON "
                   "scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_scim_delete_skip(); "
                   "END $do$") {}
};

/// What the first UPDATE of the resource row does in `ScimUpdateThenSelectFault`.
enum class UpdateEffect {
    Fail,       ///< raises: `set_active` reports failure, nothing is written
    Reactivate, ///< lands, but the row reads active again (a concurrent PUT/PATCH active:true)
};

/// An UPDATE fault of the resource row followed by a ONE-SHOT failure of the NEXT read of that
/// row. `scim_resources` is renamed aside and an auto-updatable view of the old name takes its
/// place, filtered by a STABLE function that Postgres evaluates once per statement BEFORE the
/// scan (a one-time filter), so it also fires when the row is gone. The function raises once, on
/// the first SELECT after an UPDATE reached the trigger (the trigger bumps a sequence, which a
/// rollback does not undo); other statements pass, and every write still lands on the real
/// table. RAII: restored on destruction, also when a REQUIRE unwinds.
class ScimUpdateThenSelectFault : public yuzu::test::SqlFault {
public:
    /// `reads_before_fault` reads after the UPDATE answer normally; the next one fails.
    ScimUpdateThenSelectFault(yuzu::server::pg::PgPool& pool, UpdateEffect effect,
                              int reads_before_fault = 0)
        : SqlFault(pool, arm_sql(effect, reads_before_fault),
                   "DO $do$ BEGIN "
                   "DROP VIEW IF EXISTS scim_store.scim_resources; "
                   "IF to_regclass('scim_store.scim_resources_real') IS NOT NULL THEN "
                   "DROP TRIGGER IF EXISTS yuzu_test_sel_trip ON scim_store.scim_resources_real; "
                   "ALTER TABLE scim_store.scim_resources_real RENAME TO scim_resources; "
                   "END IF; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_sel_trip(); "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_sel_gate(); "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_sel_seq; "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_sel_skip; "
                   "END $do$") {}

private:
    static std::string arm_sql(UpdateEffect effect, int reads_before_fault) {
        const std::string body = effect == UpdateEffect::Reactivate
                                     ? "NEW.active := TRUE; RETURN NEW; "
                                     : "RAISE EXCEPTION 'yuzu_test_scim_update'; ";
        return "DO $do$ BEGIN "
               "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_real; "
               "CREATE SEQUENCE public.yuzu_test_sel_seq; "
               "CREATE SEQUENCE public.yuzu_test_sel_skip; "
               "EXECUTE $f$CREATE FUNCTION public.yuzu_test_sel_gate() RETURNS boolean STABLE "
               "LANGUAGE plpgsql AS $b$ BEGIN "
               "IF current_query() ~* '^\\s*select' AND "
               "(SELECT s.is_called FROM public.yuzu_test_sel_seq AS s) THEN "
               "IF nextval('public.yuzu_test_sel_skip') > " + std::to_string(reads_before_fault) +
               " THEN PERFORM setval('public.yuzu_test_sel_seq', 1, false); "
               "RAISE EXCEPTION 'yuzu_test_scim_select'; END IF; END IF; "
               "RETURN true; END $b$$f$; "
               "EXECUTE $f$CREATE FUNCTION public.yuzu_test_sel_trip() RETURNS trigger "
               "LANGUAGE plpgsql AS $b$ BEGIN "
               "PERFORM nextval('public.yuzu_test_sel_seq'); " + body +
               "END $b$$f$; "
               "EXECUTE $f$CREATE TRIGGER yuzu_test_sel_trip BEFORE UPDATE ON "
               "scim_store.scim_resources_real FOR EACH ROW EXECUTE FUNCTION "
               "public.yuzu_test_sel_trip()$f$; "
               "EXECUTE $f$CREATE VIEW scim_store.scim_resources AS SELECT * FROM "
               "scim_store.scim_resources_real WHERE public.yuzu_test_sel_gate()$f$; "
               "END $do$";
    }
};
} // namespace

// ── DELETE of an ACTIVE user whose mirror write fails (G9-CPPX-1, G9-COMP-1) ─────────────────────
//
// The account is already removed when the DELETE writes the mirror inactive. A failed write
// removes the mapping row itself (an orphaned link also refuses the issuance gate) and sweeps; the
// owner flag and the erasure hook run on every arm after the account is down.

TEST_CASE("ScimRoutes: DELETE of an active user whose mirror write fails still removes the "
          "mapping and sweeps (204), then runs the owner flag and the erasure hook",
          "[pg][scim][routes][delete][deprovision][failclosed][erasure]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "tamsin");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "tamsin"}})->body)["id"]
                        .get<std::string>();
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-tamsin");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-tamsin", id));
    auto minted = f.token_store->create_token_for(IssuanceCaller::interactive(), "t",
                                                  oidc_principal, 0);
    REQUIRE(minted.has_value());

    ScimResourceUpdateFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK_FALSE(f.auth_mgr.get_user_role("tamsin").has_value());
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value()); // the mapping was removed
    CHECK_FALSE(f.token_store->validate_token(*minted).has_value());
    CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
    // The orphaned link (no resource row) keeps the issuance gate closed.
    CHECK_FALSE(f.token_store
                    ->create_token_for(IssuanceCaller::interactive(), "later", oidc_principal, 0)
                    .has_value());

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "success");
    // The row says the mirror write failed and the mapping was removed in its place.
    CHECK(rows[0].detail.rfind("mirror_write_failed=true mapping_removed_instead=true ", 0) == 0);
    CHECK(rows[0].detail.find(" post_removal_tokens_revoked=") != std::string::npos);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], std::string("tamsin")) != h.calls[0].end());
    CHECK(owner_flag_rows(f, "tamsin") == 1);

    // A retry meets the removed resource.
    auto retry = f.del("/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 404);
}

TEST_CASE("ScimRoutes: DELETE of an active user whose mirror write AND mapping removal fail "
          "answers 500 with the mirror-failure detail and still runs the owner flag and the hook",
          "[pg][scim][routes][delete][deprovision][failclosed][erasure]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "tamsin");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "tamsin"}})->body)["id"]
                        .get<std::string>();
    ScimResourceUpdateFault update_fault{f.auth_db.pool()};
    ScimResourceDeleteFault delete_fault{f.auth_db.pool()};
    update_fault.arm();
    delete_fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    delete_fault.repair();
    update_fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to persist the deactivated state") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("tamsin").has_value());
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value());
    CHECK(mirror->active); // neither write landed, so it still reads active

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    const std::string prefix = "auth account deactivated but scim_resource mirror write failed; ";
    CHECK(rows[0].detail.rfind(prefix, 0) == 0);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], std::string("tamsin")) != h.calls[0].end());
    CHECK(owner_flag_rows(f, "tamsin") == 1);

    // The retry meets the removed account (the failed-write shape that still does not converge).
    auto retry = f.del("/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 404);
}

TEST_CASE("ScimRoutes: PATCH and create-inactive whose mirror write fails still run the erasure "
          "hook, and the PATCH also flags an engine-principal owner",
          "[pg][scim][routes][deprovision][failclosed][erasure]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    SECTION("PATCH active=false (deactivate)") {
        own_an_engine_principal(engines, "wilhelmina");
        const auto id =
            json::parse(f.post("/scim/v2/Users", {{"userName", "wilhelmina"}})->body)["id"]
                .get<std::string>();
        ScimResourceUpdateFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, deactivate_patch_body().dump());
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("failed to persist the deactivated state") != std::string::npos);
        REQUIRE(h.calls.size() == 1);
        CHECK(std::ranges::find(h.calls[0], std::string("wilhelmina")) != h.calls[0].end());
        CHECK(owner_flag_rows(f, "wilhelmina") == 1);
    }
    SECTION("POST active=false (create-inactive)") {
        ScimResourceUpdateFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = h.send(f, "POST", "/scim/v2/Users",
                          json{{"userName", "xanthe"}, {"active", false}}.dump());
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 500);
        REQUIRE(h.calls.size() == 1);
        CHECK(std::ranges::find(h.calls[0], std::string("xanthe")) != h.calls[0].end());
    }
}

TEST_CASE("ScimRoutes: a duplicate DELETE that finishes between the account removal and the "
          "mirror write answers 204, not 500, writes one success row and still sweeps a token "
          "minted in the window",
          "[pg][scim][routes][delete][deprovision][retry]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    HookedScim h{f};
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "ursula"}})->body)["id"]
                        .get<std::string>();
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-ursula");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-ursula", id));
    ScimResourceUpdateDeletesRowFault fault{f.auth_db.pool()};
    fault.arm();
    ResourceRowLock lock{f.auth_db.dsn(), id};
    auto route = std::async(std::launch::async,
                            [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
    LockReleaseGuard guard{lock};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
    // A cached session mints while the route is parked at the mirror write.
    auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                oidc_principal, 0);
    REQUIRE(late.has_value());
    lock.release();
    auto res = route.get();
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK_FALSE(f.auth_mgr.get_user_role("ursula").has_value());
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
    // The idempotent tail still ran the second sweep over the window's token.
    CHECK_FALSE(f.token_store->validate_token(*late).has_value());
    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    for (const auto& r : rows) {
        CHECK(r.result == "success");
        CHECK(r.detail.find("mapping_removed_instead") == std::string::npos);
    }
    CHECK(rows[0].detail.find("post_removal_tokens_revoked=1") != std::string::npos);
    CHECK(h.calls.size() == 1);
}

TEST_CASE("ScimRoutes: DELETE refuses to remove a mapping that a concurrent reactivation made "
          "active again: 409, the mapping stays, a failure row says so, no erasure runs",
          "[pg][scim][routes][delete][deprovision][failclosed]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "viola");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "viola"}})->body)["id"]
                        .get<std::string>();
    ScimResourceUpdateReactivatesFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("resource was reactivated during the delete") != std::string::npos);
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value()); // the live mapping was not removed
    CHECK(mirror->active);

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.rfind("reactivated_during_delete=true", 0) == 0);
    CHECK(rows[0].detail.find("api_tokens_revoked=") != std::string::npos);
    CHECK(h.calls.empty());
    CHECK(owner_flag_rows(f, "viola") == 0);
}

// ── DELETE of an ACTIVE user: the conditional mapping delete, a lost acknowledgement, and the arms
//    after the mapping was removed (round 8) ─────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: a DELETE whose mirror write committed but was reported failed keeps the "
          "mapping and converges: 204 with no removed-instead marker, and a refused second sweep "
          "keeps the mapping so the retry finishes it",
          "[pg][scim][routes][delete][deprovision][failclosed][retry]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    SECTION("the second sweep persists: 204, the mapping goes through the conditional delete") {
        HookedScim h{f, /*throws=*/false, nullptr, &engines};
        own_an_engine_principal(engines, "perdita");
        const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "perdita"}})->body)["id"]
                            .get<std::string>();
        ScimResourceUpdateLostAckFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
        const bool fired = fault.fired();
        fault.repair();
        CHECK(fired); // the seam ran: an inert trigger would leave this test proving nothing
        REQUIRE(res);
        CHECK(res->status == 204);
        CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
        const auto rows = audit_rows(f, "scim.user.deleted", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "success");
        CHECK(rows[0].detail.find("mapping_removed_instead") == std::string::npos);
        CHECK(rows[0].detail.find("post_removal_tokens_revoked=") != std::string::npos);
        CHECK(h.calls.size() == 1);
        CHECK(owner_flag_rows(f, "perdita") == 1);
    }
    SECTION("the second sweep is refused: 500 partial, the mapping stays, the retry converges") {
        StarvedTokenStore starved{f.auth_db.dsn()};
        HookedScim h{f, /*throws=*/false, &starved.store, &engines};
        own_an_engine_principal(engines, "oriel");
        const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "oriel"}})->body)["id"]
                            .get<std::string>();
        const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-oriel");
        REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-oriel", id));
        ScimResourceUpdateLostAckFault fault{f.auth_db.pool()};
        fault.arm();
        ResourceRowLock lock{f.auth_db.dsn(), id};
        auto route = std::async(std::launch::async,
                                [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
        LockReleaseGuard guard{lock};
        REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
        auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                    oidc_principal, 0);
        REQUIRE(late.has_value());
        auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        lock.release();
        auto res = route.get();
        hog.reset();
        const bool fired = fault.fired();
        fault.repair();
        CHECK(fired); // the seam ran: an inert trigger would leave this test proving nothing
        REQUIRE(res);
        CHECK(res->status == 500);
        // The write landed: the mirror reads inactive and the mapping row was NOT removed.
        const auto mirror = f.scim_store->get_by_scim_id(id);
        REQUIRE(mirror.has_value());
        CHECK_FALSE(mirror->active);
        const auto rows = audit_rows(f, "scim.user.deleted", id);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "partial");
        CHECK(rows[0].detail.find("post_removal_sweep_not_persisted=true") != std::string::npos);
        CHECK(rows[0].detail.find("mapping_removed=true") == std::string::npos);
        CHECK(h.calls.size() == 1);
        CHECK(owner_flag_rows(f, "oriel") == 1);
        CHECK(f.token_store->validate_token(*late).has_value()); // the refused sweep left it

        auto retry = f.del("/scim/v2/Users/" + id); // healthy routes: the inactive branch
        REQUIRE(retry);
        CHECK(retry->status == 204);
        CHECK_FALSE(f.token_store->validate_token(*late).has_value());
        CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
    }
}

TEST_CASE("ScimRoutes: a DELETE whose mirror write committed with a lost acknowledgement and "
          "was reactivated before the re-read answers 409 and keeps the live mapping",
          "[pg][scim][routes][delete][deprovision][failclosed][retry]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "linnea");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "linnea"}})->body)["id"]
                        .get<std::string>();
    ScimResourceUpdateLostAckFault fault{f.auth_db.pool(), /*reactivated=*/true};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    const bool fired = fault.fired();
    fault.repair();
    CHECK(fired); // the seam ran: an inert trigger would leave this test proving nothing
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("resource was reactivated during the delete") != std::string::npos);
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value()); // the live mapping was not removed
    CHECK(mirror->active);
    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.rfind("reactivated_during_delete=true", 0) == 0);
    CHECK(rows[0].detail.find("mapping_removed_instead") == std::string::npos);
    CHECK(h.calls.empty());
    CHECK(owner_flag_rows(f, "linnea") == 0);
}

TEST_CASE("ScimRoutes: a DELETE whose mirror write failed, whose mapping was removed instead and "
          "whose second sweep is then refused answers 500 partial with mapping_removed=true, runs "
          "the owner flag and the hook, and its retry meets a 404 (the documented residual)",
          "[pg][scim][routes][delete][deprovision][failclosed][erasure]") {
    Fixture f;
    f.token_store->set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(f.scim_store.get(), p); });
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    StarvedTokenStore starved{f.auth_db.dsn()};
    HookedScim h{f, /*throws=*/false, &starved.store, &engines};
    own_an_engine_principal(engines, "sabine");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "sabine"}})->body)["id"]
                        .get<std::string>();
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-sabine");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-sabine", id));
    ScimResourceUpdateFault fault{f.auth_db.pool()};
    fault.arm();
    ResourceRowLock lock{f.auth_db.dsn(), id};
    auto route = std::async(std::launch::async,
                            [&] { return h.send(f, "DELETE", "/scim/v2/Users/" + id); });
    LockReleaseGuard guard{lock};
    REQUIRE(wait_until_route_parked(f.auth_db.dsn()));
    auto late = f.token_store->create_token_for(IssuanceCaller::interactive(), "late",
                                                oidc_principal, 0);
    REQUIRE(late.has_value());
    auto hog = starved.pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    lock.release();
    auto res = route.get();
    hog.reset();
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value()); // the mapping was removed instead

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "partial");
    // The leading tokens the runbook matches are unchanged; the marker follows them.
    CHECK(rows[0].detail.rfind("account deactivated; post_removal_sweep_not_persisted=true; "
                               "mapping_removed=true; ", 0) == 0);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], std::string("sabine")) != h.calls[0].end());
    CHECK(owner_flag_rows(f, "sabine") == 1);

    // No retry converges: the resource is gone. The window's token is still live.
    auto retry = f.del("/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 404);
    const auto live = f.token_store->list_active_for_principal(oidc_principal);
    REQUIRE(live.size() == 1);
    CHECK(f.token_store->validate_token(*late).has_value());
    // The documented remedy: the administrator deletes the leftover token by id.
    const auto revoked = f.token_store->revoke_token(live.front().token_id);
    REQUIRE(revoked.has_value());
    CHECK(*revoked);
    CHECK_FALSE(f.token_store->validate_token(*late).has_value());
    CHECK(f.token_store->list_active_for_principal(oidc_principal).empty());
}

TEST_CASE("ScimRoutes: a DELETE whose mirror write failed and whose mapping re-read is "
          "unreadable answers 500 without claiming a mapping delete, and still runs the owner "
          "flag and the hook",
          "[pg][scim][routes][delete][deprovision][failclosed][erasure]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "cosima");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "cosima"}})->body)["id"]
                        .get<std::string>();
    ScimUpdateThenSelectFault fault{f.auth_db.pool(), UpdateEffect::Fail};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to persist the deactivated state") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("cosima").has_value());
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value());
    CHECK(mirror->active); // neither the write nor a removal landed

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.rfind("auth account deactivated but scim_resource mirror write failed; ",
                               0) == 0);
    CHECK(rows[0].detail.find("mapping_delete_failed") == std::string::npos);
    CHECK(rows[0].detail.find("mapping_removed") == std::string::npos);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], std::string("cosima")) != h.calls[0].end());
    CHECK(owner_flag_rows(f, "cosima") == 1);
}

TEST_CASE("ScimRoutes: a DELETE whose mapping was removed after the failed mirror write does not "
          "re-read the mapping again: the tail goes straight to the success answer",
          "[pg][scim][routes][delete][deprovision][failclosed]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "phoebe");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "phoebe"}})->body)["id"]
                        .get<std::string>();
    // The failed-write arm's own re-read answers; any further read of the row fails.
    ScimUpdateThenSelectFault fault{f.auth_db.pool(), UpdateEffect::Fail,
                                    /*reads_before_fault=*/1};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "success");
    CHECK(rows[0].detail.rfind("mirror_write_failed=true mapping_removed_instead=true ", 0) == 0);
    CHECK(h.calls.size() == 1);
    CHECK(owner_flag_rows(f, "phoebe") == 1);
}

TEST_CASE("ScimRoutes: a DELETE whose conditional mapping delete matched no row and whose "
          "re-read is unreadable answers 500 mirror_reread_failed=true and runs no hook",
          "[pg][scim][routes][delete][deprovision][failclosed][erasure]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "dorcas");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "dorcas"}})->body)["id"]
                        .get<std::string>();
    // The mirror write lands but the row reads active again (a concurrent reactivation), so the
    // conditional delete matches nothing, and the re-read that would classify it fails.
    ScimUpdateThenSelectFault fault{f.auth_db.pool(), UpdateEffect::Reactivate};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to remove the SCIM resource mapping") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("dorcas").has_value());

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.rfind("mirror_reread_failed=true", 0) == 0);
    CHECK(rows[0].detail.find(" api_tokens_revoked=") != std::string::npos);
    CHECK(rows[0].detail.find("mapping_delete_failed") == std::string::npos);
    CHECK(h.calls.empty());
    CHECK(owner_flag_rows(f, "dorcas") == 0);
    const auto row = f.scim_store->get_by_scim_id(id);
    REQUIRE(row.has_value()); // nothing was removed
    CHECK(row->active);
}

TEST_CASE("ScimRoutes: a DELETE whose conditional mapping delete matched no row while the mirror "
          "reads inactive answers 500 mapping_delete_raced=true, runs no hook, and the retry "
          "converges",
          "[pg][scim][routes][delete][deprovision][failclosed][retry]") {
    Fixture f;
    EnginePrincipalStore engines{f.auth_db.pool()};
    REQUIRE(engines.is_open());
    HookedScim h{f, /*throws=*/false, nullptr, &engines};
    own_an_engine_principal(engines, "ferdinand");
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "ferdinand"}})->body)["id"]
                        .get<std::string>();
    ScimResourceDeleteSkippedFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to remove the SCIM resource mapping") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("ferdinand").has_value());

    const auto rows = audit_rows(f, "scim.user.deleted", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.rfind("account_removed=true mapping_delete_raced=true", 0) == 0);
    CHECK(rows[0].detail.find(" api_tokens_revoked=") != std::string::npos);
    CHECK(rows[0].detail.find("mapping_delete_failed") == std::string::npos);
    CHECK(h.calls.empty());
    CHECK(owner_flag_rows(f, "ferdinand") == 0);
    const auto row = f.scim_store->get_by_scim_id(id);
    REQUIRE(row.has_value()); // nothing was removed, and the mirror stays inactive
    CHECK_FALSE(row->active);

    auto retry = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    REQUIRE(retry);
    CHECK(retry->status == 204);
    CHECK_FALSE(f.scim_store->get_by_scim_id(id).has_value());
    CHECK(h.calls.size() == 1);
}

namespace {
/// An AFTER UPDATE trigger on the API-token table that marks every SCIM resource active again
/// when a token is revoked: a concurrent `PUT`/`PATCH` `active:true` landing while the
/// already-inactive branch of a DELETE runs its credential sweep (the sweep revokes the token).
class TokenRevokeRevivesResourceFault : public yuzu::test::SqlFault {
public:
    explicit TokenRevokeRevivesResourceFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_revoke_revive() RETURNS trigger "
                   "LANGUAGE plpgsql AS $b$ BEGIN "
                   "UPDATE scim_store.scim_resources SET active = TRUE; RETURN NEW; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_revoke_revive AFTER UPDATE ON "
                   "api_token_store.api_tokens FOR EACH ROW "
                   "WHEN (NEW.revoked AND NOT OLD.revoked) "
                   "EXECUTE FUNCTION public.yuzu_test_revoke_revive()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_revoke_revive ON "
                   "api_token_store.api_tokens; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_revoke_revive(); "
                   "END $do$") {}
};
} // namespace

TEST_CASE("ScimRoutes: DELETE of an already-inactive user whose resource a reactivation makes "
          "active again during the sweep answers 409 and keeps the live mapping",
          "[pg][scim][routes][delete][deprovision][failclosed]") {
    Fixture f;
    HookedScim h{f};
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "evander"}})->body)["id"]
                        .get<std::string>();
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-evander");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-evander", id));
    REQUIRE(f.patch("/scim/v2/Users/" + id, deactivate_patch_body())->status == 200);
    // A live token for the sweep to revoke (no issuance gate is installed on this store).
    REQUIRE(f.token_store->create_token("leftover", oidc_principal).has_value());

    TokenRevokeRevivesResourceFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(res->body.find("resource was reactivated during the delete") != std::string::npos);
    const auto mirror = f.scim_store->get_by_scim_id(id);
    REQUIRE(mirror.has_value()); // the live mapping was not removed
    CHECK(mirror->active);
    bool failure_row = false;
    for (const auto& r : audit_rows(f, "scim.user.deleted", id))
        if (r.result == "failure" && r.detail.rfind("reactivated_during_delete=true", 0) == 0)
            failure_row = true;
    CHECK(failure_row);
    CHECK(h.calls.empty());
}

// ── A replay of a mirror-inactive resource never sweeps a non-SCIM account (G9-QE-1) ─────────────

TEST_CASE("ScimRoutes: PUT/PATCH active=false replay of a mirror-inactive resource mapped to a "
          "locally provisioned account is refused (404, provenance_denied) and sweeps nothing",
          "[pg][scim][routes][provenance][adr2001][retry]") {
    Fixture f;
    REQUIRE(f.auth_mgr.upsert_user("locke", "correct-horse-battery-staple", auth::Role::user));
    REQUIRE(f.auth_db->get_provisioning_source("locke").value() == "local");
    auto mapped = f.scim_store->create_resource("locke");
    REQUIRE(mapped.has_value());
    const auto id = mapped->scim_id;
    const std::string oidc_principal = oidc::oidc_principal_id(kWindowIssuer, "sub-locke");
    REQUIRE(f.scim_store->upsert_link(kWindowIssuer, "sub-locke", id));
    auto minted = f.token_store->create_token_for(IssuanceCaller::interactive(), "t",
                                                  oidc_principal, 0);
    REQUIRE(minted.has_value());
    // Locally deactivated, and the mirror reads inactive: only the replay branch is reachable.
    REQUIRE(f.scim_store->set_active(id, false));
    REQUIRE(f.auth_mgr.remove_user("locke"));

    SECTION("PATCH") {
        auto res = f.patch("/scim/v2/Users/" + id, deactivate_patch_body());
        REQUIRE(res);
        CHECK(res->status == 404);
    }
    SECTION("PUT") {
        auto res = f.put("/scim/v2/Users/" + id, {{"userName", "locke"}, {"active", false}});
        REQUIRE(res);
        CHECK(res->status == 404);
    }
    const auto denied = audit_rows(f, "scim.user.provenance_denied", id);
    REQUIRE_FALSE(denied.empty());
    CHECK(denied.front().result == "denied");
    CHECK(f.token_store->validate_token(*minted).has_value()); // nothing was swept
    CHECK(f.token_store->list_active_for_principal(oidc_principal).size() == 1);
    CHECK(f.auth_db->get_provisioning_source("locke").value() == "local");
}

// ── Post-deprovision erasure hook (ADR-0071, deprovision_erasure.hpp) ───────
//
// The hook erases per-operator rows (the /crypto dashboard layout) AFTER a deprovision commits,
// for every principal that could key a session. It is outside the ADR-2001 chokepoint: it runs
// only on a committed deprovision and can never change the answer.

TEST_CASE("ScimRoutes: erasure hook - PATCH active=false and PUT active=false pass the slug and "
          "every linked principal, once, after the commit",
          "[pg][scim][routes][deprovision][erasure]") {
    Fixture f;
    HookedScim h{f};
    auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "xena"}})->body)["id"]
                  .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    REQUIRE(f.scim_store->upsert_link(iss, "sub-xena", id));
    auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump());
    REQUIRE(res);
    CHECK(res->status == 200);
    REQUIRE(h.calls.size() == 1);
    const auto got = h.calls[0]; // a copy: the replay below appends to h.calls
    CHECK(std::ranges::find(got, std::string("xena")) != got.end());
    CHECK(std::ranges::find(got, oidc::oidc_principal_id(iss, "sub-xena")) != got.end());
    // M1: a replay that finds the account already inactive runs no deprovision, but still runs
    // the (idempotent) erasure over the slug AND the linked identities, and answers as before.
    CHECK(h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump())->status == 200);
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[1] == got);
    h.calls.pop_back();

    auto id2 = json::parse(f.post("/scim/v2/Users", {{"userName", "yara"}})->body)["id"]
                   .get<std::string>();
    auto put = h.send(f, "PUT", "/scim/v2/Users/" + id2,
                      json{{"userName", "yara"}, {"active", false}}.dump());
    REQUIRE(put);
    CHECK(put->status == 200);
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[1] == std::vector<std::string>{"yara"});
    // M1: the PUT replay on the now-inactive account erases again (idempotent), same answer.
    auto replay = h.send(f, "PUT", "/scim/v2/Users/" + id2,
                         json{{"userName", "yara"}, {"active", false}}.dump());
    REQUIRE(replay);
    CHECK(replay->status == 200);
    REQUIRE(h.calls.size() == 3);
    CHECK(h.calls[2] == std::vector<std::string>{"yara"});
}

TEST_CASE("ScimRoutes: erasure hook - DELETE of an active and of an already-inactive user, and "
          "create-with-active:false",
          "[pg][scim][routes][deprovision][erasure]") {
    Fixture f;
    HookedScim h{f};
    auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "zane"}})->body)["id"]
                  .get<std::string>();
    CHECK(h.send(f, "DELETE", "/scim/v2/Users/" + id)->status == 204);
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0] == std::vector<std::string>{"zane"});

    // M1: already inactive - no revoke runs, but the erasure resolves the linked identities
    // too (read-only), so an inactive user's oidc:/saml: rows are erased with the slug's.
    auto id2 = json::parse(f.post("/scim/v2/Users", {{"userName", "abel"}})->body)["id"]
                   .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    REQUIRE(f.scim_store->upsert_link(iss, "sub-abel", id2));
    REQUIRE(f.patch("/scim/v2/Users/" + id2, kDeactivate)->status == 200); // un-hooked routes
    CHECK(h.send(f, "DELETE", "/scim/v2/Users/" + id2)->status == 204);
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[1] ==
          std::vector<std::string>{"abel", oidc::oidc_principal_id(iss, "sub-abel")});

    auto created = h.send(f, "POST", "/scim/v2/Users",
                          json{{"userName", "bree"}, {"active", false}}.dump());
    REQUIRE(created);
    CHECK(created->status == 201);
    REQUIRE(h.calls.size() == 3);
    CHECK(h.calls[2] == std::vector<std::string>{"bree"});
    // A plain create deprovisions nothing.
    CHECK(h.send(f, "POST", "/scim/v2/Users", json{{"userName", "cato"}}.dump())->status == 201);
    CHECK(h.calls.size() == 3);
}

TEST_CASE("ScimRoutes: erasure hook - an already-inactive user whose linked identities cannot be "
          "read answers 500 and erases nothing; the retry after the read recovers converges and "
          "then erases the slug and every linked identity",
          "[pg][scim][routes][deprovision][erasure]") {
    // R2-1 + ADR-2001 §1: the link population of an already-inactive user is read BEFORE the
    // idempotent credential sweep, and an unreadable population fails closed (500, audited
    // `identity_link_resolution_failed`), exactly like the first deprovision: it is never "no
    // links". No sweep ran, so no erasure runs either; the DELETE keeps the mapping row. Once the
    // read recovers, the same requests succeed and the hook runs over the slug AND the linked
    // identities - it is not skipped, and not reduced to the slug, when the link read is fine.
    Fixture f;
    HookedScim h{f};
    auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "faye"}})->body)["id"]
                  .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    REQUIRE(f.scim_store->upsert_link(iss, "sub-faye", id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-faye");
    const std::vector<std::string> expected{"faye", oidc_principal};
    REQUIRE(f.patch("/scim/v2/Users/" + id, kDeactivate)->status == 200); // un-hooked routes
    SamlLinksFault fault{f.auth_db.pool()};
    fault.arm();
    for (const char* method : {"PATCH", "PUT"}) {
        INFO(method);
        auto res = h.send(f, method, "/scim/v2/Users/" + id,
                          std::string(method) == "PATCH"
                              ? kDeactivate.dump()
                              : json{{"userName", "faye"}, {"active", false}}.dump());
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("failed to resolve linked identities") != std::string::npos);
    }
    auto del = h.send(f, "DELETE", "/scim/v2/Users/" + id);
    REQUIRE(del);
    CHECK(del->status == 500);
    CHECK(f.scim_store->get_by_scim_id(id).has_value()); // the mapping row stays for the retry
    CHECK(h.calls.empty());
    CHECK(h.degraded.empty());
    {
        const auto failed = audit_rows(f, "scim.user.deactivated", id);
        bool saw = false;
        for (const auto& r : failed)
            saw = saw || (r.result == "failure" && r.detail == "identity_link_resolution_failed");
        CHECK(saw);
    }

    fault.repair();
    CHECK(h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump())->status == 200);
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0] == expected);
    CHECK(h.send(f, "PUT", "/scim/v2/Users/" + id,
                 json{{"userName", "faye"}, {"active", false}}.dump())
              ->status == 200);
    REQUIRE(h.calls.size() == 2);
    CHECK(h.calls[1] == expected);
    CHECK(h.send(f, "DELETE", "/scim/v2/Users/" + id)->status == 204);
    REQUIRE(h.calls.size() == 3);
    CHECK(h.calls[2] == expected);
    CHECK(h.degraded.empty()); // the read was fine: nothing degraded
}

TEST_CASE("ScimRoutes: erasure hook - a link read that fails only at the erasure seam of a PUT/PATCH "
          "replay degrades the erasure (link_read_failed) over the set the sweep resolved, and the "
          "answer stays 200",
          "[pg][scim][routes][deprovision][erasure]") {
    // A replay reads the link set three times: the converge read and the second sweep's
    // re-resolution both succeed here, so the credential sweep persists and the request is a 200;
    // only the erasure seam's own read fails (a one-shot fault on the third SAML link read). The
    // erasure must then run over the set the sweep resolved (the slug AND the linked identity,
    // never the slug alone) and report `kErasureLinkReadFailed` once.
    Fixture f;
    HookedScim h{f};
    auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "gale"}})->body)["id"]
                  .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    REQUIRE(f.scim_store->upsert_link(iss, "sub-gale", id));
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-gale");
    REQUIRE(f.patch("/scim/v2/Users/" + id, kDeactivate)->status == 200); // un-hooked routes

    SECTION("PATCH replay") {
        SamlLinkNthReadFault fault{f.auth_db.pool(), 3};
        fault.arm();
        auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump());
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 200);
    }
    SECTION("PUT replay") {
        SamlLinkNthReadFault fault{f.auth_db.pool(), 3};
        fault.arm();
        auto res = h.send(f, "PUT", "/scim/v2/Users/" + id,
                          json{{"userName", "gale"}, {"active", false}}.dump());
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 200);
    }
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0] == std::vector<std::string>{"gale", oidc_principal});
    CHECK(h.degraded == std::vector<std::string>{std::string(kErasureLinkReadFailed)});
}

TEST_CASE("ScimRoutes: a replay whose second link read finds a new identity but revokes nothing "
          "still writes its success row and erases the new identity (G8C-QE-1)",
          "[pg][scim][routes][adr2001][deprovision][issuance]") {
    // The user is already deactivated with nothing left to revoke. An OIDC link forms between the
    // replay's first link read (the converge read) and its second (the sweep's re-resolution):
    // zero tokens, zero sessions, one new principal. The row must still be written (the union
    // grew) and carry no revoked-count other than zero.
    Fixture f;
    HookedScim h{f};
    const auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "hana"}})->body)["id"]
                        .get<std::string>();
    const std::string iss = "https://idp.example.com/";
    const std::string oidc_principal = oidc::oidc_principal_id(iss, "sub-hana-1");
    REQUIRE(f.patch("/scim/v2/Users/" + id, kDeactivate)->status == 200); // un-hooked routes
    const std::string insert_link =
        "INSERT INTO scim_store.identity_links (iss, sub, scim_id, linked_at) VALUES ('" + iss +
        "', 'sub-hana-1', '" + id + "', 1);";

    std::string action = "scim.user.deactivated";
    std::string method = "PATCH";
    std::string body = kDeactivate.dump();
    int expected_status = 200;
    SECTION("PATCH replay") {}
    SECTION("PUT replay") {
        method = "PUT";
        body = json{{"userName", "hana"}, {"active", false}}.dump();
    }
    SECTION("DELETE of the already-inactive user") {
        method = "DELETE";
        body.clear();
        action = "scim.user.deleted";
        expected_status = 204;
    }
    SamlLinkNthReadFault fault{f.auth_db.pool(), 1, insert_link};
    fault.arm();
    auto res = h.send(f, method, "/scim/v2/Users/" + id, body);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == expected_status);
    const auto rows = audit_rows(f, action, id);
    bool replay_row = false; // the first deactivation's row carries no `inactive_replay_sweep`
    for (const auto& row : rows) {
        const auto& d = row.detail;
        if (d.find("inactive_replay_sweep=true") != std::string::npos &&
            d.find("post_removal_new_principals=1") != std::string::npos &&
            d.find("post_removal_tokens_revoked=0") != std::string::npos &&
            d.find("post_removal_sessions_revoked=0") != std::string::npos) {
            replay_row = true;
            CHECK(row.result == "success");
        }
    }
    CHECK(replay_row);
    REQUIRE(h.calls.size() == 1);
    CHECK(std::ranges::find(h.calls[0], oidc_principal) != h.calls[0].end());
}

TEST_CASE("ScimRoutes: erasure hook - a throwing hook never changes the deprovision's answer, and "
          "a deprovision that fails closed never runs it",
          "[pg][scim][routes][deprovision][erasure]") {
    Fixture f;
    {
        HookedScim h{f, /*throws=*/true};
        auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "dina"}})->body)["id"]
                      .get<std::string>();
        auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump());
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.calls.size() == 1);
        CHECK_FALSE(f.auth_mgr.get_user_role("dina").has_value());
    }
    {
        // A token revoke that cannot persist fails the deprovision closed (500): no erasure.
        yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
        ApiTokenStore starved{starved_pool};
        REQUIRE(starved.is_open());
        HookedScim h{f, /*throws=*/false, &starved};
        auto id = json::parse(f.post("/scim/v2/Users", {{"userName", "egon"}})->body)["id"]
                      .get<std::string>();
        auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
        REQUIRE(hog);
        auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, kDeactivate.dump());
        hog.reset();
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(h.calls.empty());
    }
}

TEST_CASE("ScimRoutes: D1 — role-refused deprovision WITH an active linked identity is a "
         "LOUD signal: a proper-result audit row + the role-refused metric + a "
         "Severity::kCritical analytics event",
         "[pg][scim][routes][adr2001][d1]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "xena"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-xena", id));
    REQUIRE(f.auth_mgr.update_role("xena", auth::Role::admin));

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    // #2021 behavior UNCHANGED: still refused.
    CHECK(res->status == 404);
    CHECK(f.auth_mgr.get_user_role("xena").value() == auth::Role::admin);

    // AuditEvent has no severity field — its `result` column carries a
    // REAL outcome value, never a severity string. The termination did NOT
    // complete, so "failure" (not "kCritical", which corrupted this column
    // and defeated any consumer keying off a real result value).
    AuditQuery q;
    q.action = "scim.user.deprovision_role_refused_with_link";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "failure");
    CHECK(f.metrics.counter("yuzu_scim_deprovision_role_refused_with_active_link_total").value() ==
         1.0);

    // The actual severity channel: an AnalyticsEvent recorded at
    // Severity::kCritical (the same mechanism AuthRoutes::emit_event uses
    // for break-glass logins) — asserted directly against the store, not
    // inferred from a magic string in an unrelated column.
    auto events = f.analytics_store->query_recent(10);
    REQUIRE(events.has_value()); // degrade-distinguishable seam: not nullopt
    bool found_critical = false;
    for (const auto& e : *events) {
        if (e.event_type == "scim.user.deprovision_role_refused_with_link") {
            CHECK(e.severity == Severity::kCritical);
            CHECK(e.attributes.value("scim_id", "") == id);
            found_critical = true;
        }
    }
    CHECK(found_critical);
}

TEST_CASE("ScimRoutes: D1 — role-refused deprovision WITHOUT a link is a plain 404, no new "
         "audit row, metric, or critical analytics event",
         "[pg][scim][routes][adr2001][d1]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "yara"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.update_role("yara", auth::Role::admin));

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 404);

    AuditQuery q;
    q.action = "scim.user.deprovision_role_refused_with_link";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
    CHECK(f.metrics.counter("yuzu_scim_deprovision_role_refused_with_active_link_total").value() ==
         0.0);

    auto events = f.analytics_store->query_recent(10);
    REQUIRE(events.has_value()); // degrade-distinguishable seam: not nullopt
    for (const auto& e : *events)
        CHECK(e.event_type != "scim.user.deprovision_role_refused_with_link");
}

TEST_CASE("ScimRoutes: D2 — a deprovision with a login observation but no formed link bumps "
         "the unlinked-signal metric (CC6.8 false-green tripwire)",
         "[pg][scim][routes][adr2001][d2]") {
    Fixture f;
    auto created =
        json::parse(f.post("/scim/v2/Users", {{"userName", "zack"}, {"externalId", "ext-zack"}})
                        ->body);
    auto id = created["id"].get<std::string>();
    // A login occurred whose claim value matches this slug's externalId,
    // but under a DIFFERENT claim than the one configured as the SCIM link
    // claim, so upsert_link never ran — the D2 scenario exactly.
    REQUIRE(f.scim_store->record_login_observation("https://idp.example.com/", "sub-zack", "oid",
                                                    "ext-zack"));

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.metrics.counter("yuzu_scim_deprovision_unlinked_total").value() == 1.0);
}

TEST_CASE("ScimRoutes: D2 — a deprovision with neither a link nor a matching observation does "
         "NOT bump the unlinked-signal metric",
         "[pg][scim][routes][adr2001][d2]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "amos"}, {"externalId", "ext-amos"}})->body);
    auto id = created["id"].get<std::string>();

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.metrics.counter("yuzu_scim_deprovision_unlinked_total").value() == 0.0);
}

// ── Governance PR4a follow-up (C1/C2): D1/D2 must not be OIDC-only ────────
//
// PR4a joined SAML principals into the shared deprovision paths but left D1
// gated on `links_for_scim_id` (OIDC only) and D2 gated on
// `principals.size() != 1` (which SAML links now also inflate) — both
// silently stopped firing for a SAML-only or SAML+unformed-OIDC user. These
// four cases are the closure evidence for that fix.

TEST_CASE("ScimRoutes: D1 — role-refused deprovision WITH an active linked SAML identity "
         "(ZERO OIDC links) is still a LOUD signal — PATCH deactivate",
         "[pg][scim][routes][adr2001][d1][saml]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "priya"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->upsert_saml_link("https://idp.example.com/saml/metadata",
                                           "priya@example.com", id));
    REQUIRE(f.auth_mgr.update_role("priya", auth::Role::admin));

    // Confirm this is genuinely SAML-ONLY — zero OIDC identity_links rows.
    auto oidc_links = f.scim_store->links_for_scim_id(id);
    REQUIRE(oidc_links.has_value());
    CHECK(oidc_links->empty());

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 404); // #2021 refusal unchanged
    CHECK(f.auth_mgr.get_user_role("priya").value() == auth::Role::admin);

    AuditQuery q;
    q.action = "scim.user.deprovision_role_refused_with_link";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "failure");
    CHECK((*rows)[0].detail.find("SAML") != std::string::npos);
    // MUTATION-CHECK (governance C1, manually verified during development):
    // reverting the D1 branches to a bare
    // `scim_store->links_for_scim_id(...)` (OIDC only) makes this metric
    // read 0.0 and this audit row not exist — a SAML-only-linked
    // role-refusal fires NOTHING, exactly the gap this test closes.
    CHECK(f.metrics.counter("yuzu_scim_deprovision_role_refused_with_active_link_total").value() ==
         1.0);
}

TEST_CASE("ScimRoutes: D1 — role-refused deprovision WITH an active linked SAML identity "
         "(ZERO OIDC links) is still a LOUD signal — DELETE",
         "[pg][scim][routes][adr2001][d1][saml]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "quinn"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->upsert_saml_link("https://idp.example.com/saml/metadata",
                                           "quinn@example.com", id));
    REQUIRE(f.auth_mgr.update_role("quinn", auth::Role::admin));

    auto res = f.del("/scim/v2/Users/" + id);
    REQUIRE(res);
    CHECK(res->status == 404); // #2021 refusal unchanged
    CHECK(f.auth_mgr.get_user_role("quinn").value() == auth::Role::admin);

    AuditQuery q;
    q.action = "scim.user.deprovision_role_refused_with_link";
    q.target_id = id;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].result == "failure");
    CHECK(f.metrics.counter("yuzu_scim_deprovision_role_refused_with_active_link_total").value() ==
         1.0);
}

TEST_CASE("ScimRoutes: D2 — a resource with ONE SAML link and ZERO OIDC links still bumps the "
         "unlinked-OIDC tripwire on a matching login observation (previously masked by the "
         "coexisting SAML link inflating principals.size())",
         "[pg][scim][routes][adr2001][d2][saml]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "rowan"}, {"externalId", "ext-rowan"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->upsert_saml_link("https://idp.example.com/saml/metadata",
                                           "rowan@example.com", id));
    // A login occurred whose claim value matches this slug's externalId,
    // under a DIFFERENT OIDC claim than the configured link claim, so
    // upsert_link (OIDC) never ran — the D2 scenario, now coexisting with a
    // formed SAML link on the same scim_id.
    REQUIRE(f.scim_store->record_login_observation("https://idp.example.com/", "sub-rowan", "oid",
                                                    "ext-rowan"));

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    // MUTATION-CHECK (governance C2, manually verified during development):
    // reverting maybe_flag_d2_unlinked to gate on `principals.size() != 1`
    // sees size()==2 here (slug + the SAML principal) and returns early —
    // this metric reads 0.0 instead of 1.0, exactly the masking this test
    // closes.
    CHECK(f.metrics.counter("yuzu_scim_deprovision_unlinked_total").value() == 1.0);
}

// ── ADR-2001 #3072 — SAML D2 (maybe_flag_saml_d2_unlinked) ──────────────────
//
// SAML analogue of the OIDC D2 section above. Mirrors those three cases,
// plus the C1/C2-style coexisting-other-protocol-link regression guard.

TEST_CASE("ScimRoutes: SAML D2 — a deprovision with a SAML login observation but no formed "
         "SAML link bumps the unlinked-SAML-signal metric",
         "[pg][scim][routes][adr2001][d2][saml]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "sybil"}, {"externalId", "sybil@example.com"}})
            ->body);
    auto id = created["id"].get<std::string>();
    // A SAML login occurred with a NameID matching this slug's externalId,
    // but under an unstable Format, so link_saml_login_to_scim never formed
    // a link — the SAML D2 scenario.
    REQUIRE(f.scim_store->record_saml_login_observation(
        "https://idp.example.com/saml/metadata", "sybil@example.com",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"));

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.metrics.counter("yuzu_scim_deprovision_saml_unlinked_total").value() == 1.0);
}

TEST_CASE("ScimRoutes: SAML D2 — a deprovision with neither a SAML link nor a matching SAML "
         "observation does NOT bump the unlinked-SAML-signal metric",
         "[pg][scim][routes][adr2001][d2][saml]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "tara"}, {"externalId", "tara@example.com"}})
            ->body);
    auto id = created["id"].get<std::string>();

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.metrics.counter("yuzu_scim_deprovision_saml_unlinked_total").value() == 0.0);
}

TEST_CASE("ScimRoutes: SAML D2 — a resource with ONE OIDC link and ZERO SAML links still bumps "
         "the unlinked-SAML tripwire on a matching SAML login observation (must not be masked "
         "by a coexisting OIDC link, mutation-checked)",
         "[pg][scim][routes][adr2001][d2][saml]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "ulric"}, {"externalId", "ulric@example.com"}})
            ->body);
    auto id = created["id"].get<std::string>();
    // A formed OIDC link on the SAME scim_id — this must NOT mask the
    // missing SAML link below (the PR4a C1/C2 lesson, SAML side).
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-ulric", id));
    // A SAML login occurred whose NameID matches this slug's externalId
    // under an unstable Format, so no SAML link ever formed — the SAML D2
    // scenario, now coexisting with a formed OIDC link on the same scim_id.
    REQUIRE(f.scim_store->record_saml_login_observation(
        "https://idp.example.com/saml/metadata", "ulric@example.com",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"));

    // Confirm this is genuinely OIDC-linked / SAML-unlinked before deprovisioning.
    auto oidc_links = f.scim_store->links_for_scim_id(id);
    REQUIRE(oidc_links.has_value());
    CHECK(oidc_links->size() == 1);
    auto saml_links = f.scim_store->saml_links_for_scim_id(id);
    REQUIRE(saml_links.has_value());
    CHECK(saml_links->empty());

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    // MUTATION-CHECK (task spec): reverting maybe_flag_saml_d2_unlinked to
    // gate on links_for_scim_id (OIDC) or a principals.size() proxy instead
    // of saml_links_for_scim_id SPECIFICALLY would see the OIDC link (or
    // the inflated principal set) and return early — this metric would read
    // 0.0 instead of 1.0, exactly the masking this test closes.
    CHECK(f.metrics.counter("yuzu_scim_deprovision_saml_unlinked_total").value() == 1.0);
}

TEST_CASE("ScimRoutes: SAML D2 — a broken saml_identity_links table (saml_links_for_scim_id "
         "cannot answer) makes maybe_flag_saml_d2_unlinked SKIP rather than risk a false "
         "positive, mutation-checked",
         "[pg][scim][routes][adr2001][d2][saml][failclosed]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "victor"}, {"externalId", "victor@example.com"}})
            ->body);
    auto id = created["id"].get<std::string>();

    // Break ONLY saml_identity_links (the table maybe_flag_saml_d2_unlinked's
    // saml_links_for_scim_id read targets). saml_login_observations stays
    // intact, so if the code under test skipped the link read and jumped
    // straight to the observation check it would find a match and (wrongly)
    // fire the tripwire — a mutation this test is designed to catch.
    //
    // Note: `resolve_deprovision_principals` (deprovision_revoke.cpp) reads
    // this SAME table via `saml_links_for_scim_id` and is itself fail-closed
    // on its own nullopt — it 500s BEFORE `revoke_linked_credentials_or_fail`
    // ever reaches `maybe_flag_saml_d2_unlinked` below it. There is no way
    // to reach the D2 detector's own nullopt branch in isolation while this
    // table is down; asserting the 500 (rather than the 200 the sibling D2
    // tests above assert) is the correct, and only reachable, observation
    // here — the counter must still never fire, in a total-degrade scenario
    // exactly as it must in the isolated one.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(f.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult drop{
            PQexec(conn.get(), "DROP TABLE scim_store.saml_identity_links")};
        REQUIRE(drop.ok());
    }

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 500); // resolve_deprovision_principals fails closed on the same table
    // MUTATION-CHECK (task spec, adapted to the reachable path above): the
    // SAML D2 counter must stay 0.0 whether the store degrade is caught by
    // the earlier fail-closed resolver check or (were that check ever
    // weakened/removed) by `maybe_flag_saml_d2_unlinked`'s own
    // `!saml_links.has_value()` early-return — this test pins the observable
    // outcome (never a spurious fire) regardless of which guard catches it.
    CHECK(f.metrics.counter("yuzu_scim_deprovision_saml_unlinked_total").value() == 0.0);
}

TEST_CASE("ScimRoutes: SAML D2 — a broken saml_login_observations table "
         "(saml_observation_matches cannot answer) makes maybe_flag_saml_d2_unlinked SKIP "
         "rather than risk a false positive, mutation-checked",
         "[pg][scim][routes][adr2001][d2][saml][failclosed]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "wendy"}, {"externalId", "wendy@example.com"}})
            ->body);
    auto id = created["id"].get<std::string>();
    // Record the observation FIRST (the table must exist for this write to
    // succeed) so that, absent the drop below, this scenario would
    // otherwise be the ordinary D2-fires case — isolating this test to the
    // observation-read failure specifically, not "no observation exists".
    REQUIRE(f.scim_store->record_saml_login_observation(
        "https://idp.example.com/saml/metadata", "wendy@example.com",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"));

    // Break ONLY saml_login_observations (the table
    // maybe_flag_saml_d2_unlinked's saml_observation_matches read targets).
    // saml_identity_links stays intact — the link read above still
    // succeeds engaged-empty, so the code under test reaches the
    // observation check specifically.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(f.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult drop{
            PQexec(conn.get(), "DROP TABLE scim_store.saml_login_observations")};
        REQUIRE(drop.ok());
    }

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(res);
    CHECK(res->status == 200);
    // MUTATION-CHECK (task spec): changing
    // `if (!observed.has_value() || !*observed) return;` to
    // `if (!*observed) return;` dereferences the disengaged `optional`
    // here (the store-error nullopt from the dropped table) — UB/crash
    // under this exact scenario instead of the correct skip (0.0).
    CHECK(f.metrics.counter("yuzu_scim_deprovision_saml_unlinked_total").value() == 0.0);
}

TEST_CASE("ScimRoutes: revive-on-reprovision refuses an operator-elevated account — 404, and "
         "the tombstone stays INACTIVE (UP-N5/FIX-5; since #4966 refused BEFORE reactivation)",
         "[pg][scim][routes][revive][role_refusal]") {
    // The revive path (POST re-provisioning a tombstoned SCIM account) used to reactivate the
    // underlying auth row FIRST, then refuse if the role was not 'user' and undo the
    // reactivation. #4966 reads the tombstone's role (inactive rows included) BEFORE the
    // reactivation, so an elevated tombstone is refused without ever coming back active; the
    // post-reactivation check and its GUARDED undo remain only as the residual for a role that
    // changes in the window between the two (compensate_created_account, covered by the
    // compensation cases further down). Dedicated pre-check assertions: the "revive refuses an
    // elevated TOMBSTONE" case.
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "frank"}})->body);
    auto old_id = created["id"].get<std::string>();

    // An operator elevates the account while it is still active...
    REQUIRE(f.auth_mgr.update_role("frank", auth::Role::admin));
    // ...then it is torn down through a path OTHER than SCIM's own DELETE
    // (which would itself have refused via deprovision_role_ok — see the
    // M-DEPROV-ROLE test above, e.g. an admin-console deactivation).
    // remove_user() never touches the role column, so this reproduces
    // exactly the state the revive-refusal guard defends against: a
    // tombstoned SCIM account whose role is still 'admin'.
    REQUIRE(f.auth_mgr.remove_user("frank"));
    auto mapping_deleted = f.scim_store->delete_by_scim_id(old_id);
    REQUIRE(mapping_deleted.has_value());
    CHECK(*mapping_deleted);
    REQUIRE(f.auth_db->get_provisioning_source("frank").value() == "scim");

    // Re-POST: hits the REVIVE branch; the pre-check sees 'admin' != 'user' and refuses.
    auto revive_res = f.post("/scim/v2/Users", {{"userName", "frank"}});
    REQUIRE(revive_res);
    CHECK(revive_res->status == 404);

    // The account must be left INACTIVE — not reactivated-at-elevated-role
    // behind the 404. get_user_role() misses an inactive account's
    // in-memory cache entry the same way the other deactivation assertions
    // in this file do (see e.g. the revive/deprovision tests above).
    CHECK_FALSE(f.auth_mgr.get_user_role("frank").has_value());
}

// ── M-OPTDEREF ───────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: PATCH after DELETE on the same id — 404, no crash",
         "[pg][scim][routes][optderef]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rex"}})->body);
    auto id = created["id"].get<std::string>();

    auto del_res = f.del("/scim/v2/Users/" + id);
    REQUIRE(del_res);
    CHECK(del_res->status == 204);

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    auto patch_res = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(patch_res);
    CHECK(patch_res->status == 404);

    auto put_res = f.put("/scim/v2/Users/" + id, {{"userName", "rex"}});
    REQUIRE(put_res);
    CHECK(put_res->status == 404);
}

// ── Set-and-proceed audit posture (UP-N2) ───────────────────────────────
//
// A lost audit write NEVER fails the request on this surface — including
// the termination actions (deactivate/delete/reactivate). Fail-closed here
// used to 500 the IdP's request, but the mutation had already committed and
// the IdP's retry would observe post-state and never re-attempt the lost
// audit write anyway — the evidence gap was permanent either way, at the
// cost of a spurious 500. CC6.8 evidence integrity is instead enforced by
// alerting on yuzu_scim_audit_write_failures_total (bumped inside audit()
// on every failure, independent of the caller's response).

TEST_CASE("ScimRoutes: audit write failure on a non-termination action — set-and-proceed (201)",
         "[pg][scim][routes][audit]") {
    Fixture f{/*broken_audit=*/true};
    auto res = f.post("/scim/v2/Users", {{"userName", "sam"}});
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(f.auth_mgr.get_user_role("sam").has_value());
}

TEST_CASE("ScimRoutes: audit write failure on a termination action — set-and-proceed (200)",
         "[pg][scim][routes][audit]") {
    Fixture f{/*broken_audit=*/true};
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "tara"}})->body);
    auto id = created["id"].get<std::string>();

    json deactivate_body{{"Operations", json::array({{{"op", "replace"},
                                                      {"value", {{"active", false}}}}})}};
    auto res = f.patch("/scim/v2/Users/" + id, deactivate_body);
    REQUIRE(res);
    // The mutation committed AND is reported — a lost audit row no longer
    // costs the caller a spurious 500 (see the file comment above).
    CHECK(res->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("tara").has_value());
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK_FALSE(stored->active);
}

TEST_CASE("ScimRoutes: audit write failure on DELETE — set-and-proceed (204)",
         "[pg][scim][routes][audit]") {
    Fixture f{/*broken_audit=*/true};
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "uri"}})->body);
    auto id = created["id"].get<std::string>();

    auto res = f.del("/scim/v2/Users/" + id);
    REQUIRE(res);
    CHECK(res->status == 204);
    CHECK_FALSE(f.auth_mgr.get_user_role("uri").has_value());
}

// ── PUT /scim/v2/Users/{id} — full replace ──────────────────────────────

TEST_CASE("ScimRoutes: PUT identity replace — 200, externalId updated", "[pg][scim][routes][put]") {
    Fixture f;
    auto created =
        json::parse(f.post("/scim/v2/Users", {{"userName", "ivy"}, {"externalId", "ext-old"}})
                        ->body);
    auto id = created["id"].get<std::string>();

    auto res = f.put("/scim/v2/Users/" + id, {{"userName", "ivy"}, {"externalId", "ext-new"}});
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body);
    CHECK(body["userName"] == "ivy");
    CHECK(body["externalId"] == "ext-new");
    CHECK(body["active"] == true);
}

TEST_CASE("ScimRoutes: PUT userName change — 400 mutability, account untouched",
         "[pg][scim][routes][put]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "jack"}})->body);
    auto id = created["id"].get<std::string>();

    auto res = f.put("/scim/v2/Users/" + id, {{"userName", "jack2"}});
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(json::parse(res->body)["scimType"] == "mutability");
    CHECK(f.auth_mgr.get_user_role("jack").has_value());
}

TEST_CASE("ScimRoutes: PUT unknown id — 404", "[pg][scim][routes][put]") {
    Fixture f;
    auto res = f.put("/scim/v2/Users/deadbeefdeadbeefdeadbeefdeadbeef", {{"userName", "nobody"}});
    REQUIRE(res);
    CHECK(res->status == 404);
}

TEST_CASE("ScimRoutes: PUT active=false then active=true round-trips the auth account",
         "[pg][scim][routes][put]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "kate"}})->body);
    auto id = created["id"].get<std::string>();

    auto deactivate_res =
        f.put("/scim/v2/Users/" + id, {{"userName", "kate"}, {"active", false}});
    REQUIRE(deactivate_res);
    CHECK(deactivate_res->status == 200);
    CHECK(json::parse(deactivate_res->body)["active"] == false);
    CHECK_FALSE(f.auth_mgr.get_user_role("kate").has_value());

    auto reactivate_res = f.put("/scim/v2/Users/" + id, {{"userName", "kate"}, {"active", true}});
    REQUIRE(reactivate_res);
    CHECK(reactivate_res->status == 200);
    CHECK(json::parse(reactivate_res->body)["active"] == true);
    CHECK(f.auth_mgr.get_user_role("kate").has_value());
}

// FIX-2 (MEDIUM-1, CC6.8 deprovision desync) — PUT counterpart of the PATCH
// test above.
TEST_CASE("ScimRoutes: PUT active=false re-runs deactivation when the mirror is desynced "
         "from a still-live auth account",
         "[pg][scim][routes][put]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "laura"}})->body);
    auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("laura").has_value());

    REQUIRE(f.scim_store->set_active(id, false));
    REQUIRE(f.auth_mgr.get_user_role("laura").has_value()); // still live

    auto res = f.put("/scim/v2/Users/" + id, {{"userName", "laura"}, {"active", false}});
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(json::parse(res->body)["active"] == false);
    CHECK_FALSE(f.auth_mgr.get_user_role("laura").has_value());
}

// ── Malformed body handling ──────────────────────────────────────────────

TEST_CASE("ScimRoutes: malformed JSON body — 400 on POST/PATCH", "[pg][scim][routes][malformed]") {
    Fixture f;
    auto post_res = f.sink.dispatch("POST", "/scim/v2/Users", "{not json",
                                    "application/scim+json", f.auth_header());
    REQUIRE(post_res);
    CHECK(post_res->status == 400);

    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "leo"}})->body);
    auto id = created["id"].get<std::string>();
    auto patch_res = f.sink.dispatch("PATCH", "/scim/v2/Users/" + id, "{not json",
                                     "application/scim+json", f.auth_header());
    REQUIRE(patch_res);
    CHECK(patch_res->status == 400);
}

TEST_CASE("ScimRoutes: POST with a non-string userName/externalId — 400, not 500 (FIX-3)",
         "[pg][scim][routes][malformed]") {
    // Confirms the route path that calls scim::parse_user() propagates its
    // std::expected 400 cleanly rather than an nlohmann::json::type_error
    // unwinding to an unhandled 500.
    Fixture f;
    auto res1 = f.post("/scim/v2/Users", {{"userName", 123}});
    REQUIRE(res1);
    CHECK(res1->status == 400);
    auto body1 = json::parse(res1->body);
    CHECK(body1["scimType"] == "invalidValue");

    auto res2 = f.post("/scim/v2/Users", {{"userName", "vic"}, {"externalId", json::array()}});
    REQUIRE(res2);
    CHECK(res2->status == 400);
    auto body2 = json::parse(res2->body);
    CHECK(body2["scimType"] == "invalidValue");
}

TEST_CASE("ScimRoutes: oversized body — 413 on POST/PATCH", "[pg][scim][routes][malformed]") {
    Fixture f;
    std::string huge_body = R"({"userName":")" + std::string(70 * 1024, 'x') + R"("})";
    auto post_res = f.sink.dispatch("POST", "/scim/v2/Users", huge_body, "application/scim+json",
                                    f.auth_header());
    REQUIRE(post_res);
    CHECK(post_res->status == 413);

    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "mia"}})->body);
    auto id = created["id"].get<std::string>();
    auto patch_res = f.sink.dispatch("PATCH", "/scim/v2/Users/" + id, huge_body,
                                     "application/scim+json", f.auth_header());
    REQUIRE(patch_res);
    CHECK(patch_res->status == 413);
}

// ── S-POST-REFETCH ───────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: POST active:false — 201 body's ETag matches a following GET",
         "[pg][scim][routes][post]") {
    Fixture f;
    auto res = f.post("/scim/v2/Users", {{"userName", "uma"}, {"active", false}});
    REQUIRE(res);
    CHECK(res->status == 201);
    auto body = json::parse(res->body);
    CHECK(body["active"] == false);
    auto id = body["id"].get<std::string>();
    auto post_etag = res->get_header_value("ETag");
    CHECK_FALSE(post_etag.empty());
    CHECK(body["meta"]["version"] == post_etag);

    auto get_res = f.get("/scim/v2/Users/" + id);
    REQUIRE(get_res);
    auto get_body = json::parse(get_res->body);
    CHECK(get_body["meta"]["version"] == post_etag);
    CHECK(get_body["active"] == false);
}

TEST_CASE("ScimRoutes: POST active:false — the underlying account is ACTUALLY deactivated "
         "(FIX-1)",
         "[pg][scim][routes][post]") {
    // Hermes MEDIUM (fail-open): honouring active:false on create previously
    // only LOGGED a remove_user() failure and fell through to set_active(),
    // so a failed deactivation could ship a 201 with active:false while the
    // auth account stayed LIVE. This asserts the success path end-to-end —
    // not just the SCIM resource flag (covered by the ETag test above) but
    // that the auth account itself is actually deactivated, the way
    // deactivate()'s own tests assert for PATCH/DELETE.
    Fixture f;
    auto res = f.post("/scim/v2/Users", {{"userName", "uma2"}, {"active", false}});
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(f.auth_mgr.get_user_role("uma2").has_value());

    // NOTE (injection gap): forcing remove_user()'s own DB write to fail at
    // exactly this point — without also failing the preceding
    // upsert_user()/reactivate_user() call on the same connection — needs
    // either a multi-second SQLITE_BUSY wait on AuthDB's fixed 5s
    // busy_timeout or corrupting the shared auth.db file mid-request,
    // neither of which is a clean/fast unit-test injection (same gap
    // documented on the revive-refusal undo test above). The fail-closed
    // branch itself (remove_user() failure -> 500 + audit "failure" +
    // return, never falling through to set_active()) is exercised by
    // inspection and mirrors deactivate()'s identical, already-tested
    // contract.
}

// ── S-CLAMP-COUNT ────────────────────────────────────────────────────────

TEST_CASE("ScimRoutes: GET list clamps count to maxResults", "[pg][scim][routes][list]") {
    Fixture f;
    // Seed scim_resource rows directly at the store layer (cheap — no
    // PBKDF2/AuthDB write per row) so this test can exceed maxResults
    // without the cost of 200+ real HTTP provisions.
    for (int i = 0; i < scim::kMaxScimListResults + 5; ++i) {
        REQUIRE(f.scim_store->create_resource("clampuser" + std::to_string(i)).has_value());
    }

    auto res = f.get("/scim/v2/Users?count=99999");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body);
    CHECK(body["itemsPerPage"] == scim::kMaxScimListResults);
    CHECK(body["Resources"].size() == static_cast<std::size_t>(scim::kMaxScimListResults));
}

// FIX-1 (MEDIUM-2, S-BOUND-INTPARAM): a malformed startIndex/count must
// fail cleanly with a SCIM 400 `invalidValue`, never an unhandled
// std::stoi exception escaping to a 500.
TEST_CASE("ScimRoutes: GET list — non-numeric startIndex is a 400, not a 500",
         "[pg][scim][routes][list]") {
    Fixture f;
    auto res = f.get("/scim/v2/Users?startIndex=abc");
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = json::parse(res->body);
    CHECK(body["scimType"] == "invalidValue");
}

TEST_CASE("ScimRoutes: GET list — an absurdly long startIndex is a 400, not a 500",
         "[pg][scim][routes][list]") {
    Fixture f;
    auto res = f.get("/scim/v2/Users?startIndex=" + std::string(40, '9'));
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = json::parse(res->body);
    CHECK(body["scimType"] == "invalidValue");
}

TEST_CASE("ScimRoutes: GET list — a malformed count is a 400, not a 500",
         "[pg][scim][routes][list]") {
    Fixture f;
    auto res = f.get("/scim/v2/Users?count=" + std::string(40, '9'));
    REQUIRE(res);
    CHECK(res->status == 400);
    auto body = json::parse(res->body);
    CHECK(body["scimType"] == "invalidValue");
}

TEST_CASE("ScimRoutes: GET list — a negative startIndex is clamped to 1, not a 400",
         "[pg][scim][routes][list]") {
    Fixture f;
    REQUIRE(f.scim_store->create_resource("negidxuser").has_value());

    auto res = f.get("/scim/v2/Users?startIndex=-5");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body);
    CHECK(body["startIndex"] == 1);
}

TEST_CASE("ScimRoutes: GET list — a valid startIndex/count still works", "[pg][scim][routes][list]") {
    Fixture f;
    for (int i = 0; i < 10; ++i)
        REQUIRE(f.scim_store->create_resource("pageuser" + std::to_string(i)).has_value());

    auto res = f.get("/scim/v2/Users?startIndex=2&count=5");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body);
    CHECK(body["startIndex"] == 2);
    CHECK(body["itemsPerPage"] == 5);
    CHECK(body["Resources"].size() == 5);
}

// ── scim_boot_guard_ok (S-BOOTGUARD-TEST) ───────────────────────────────

TEST_CASE("scim_boot_guard_ok: disabled — always ok", "[scim][bootguard]") {
    Config cfg;
    cfg.scim_enable = false;
    std::string err;
    CHECK(scim_boot_guard_ok(cfg, err));
    CHECK(err.empty());
}

TEST_CASE("scim_boot_guard_ok: enabled without a token — fails", "[scim][bootguard]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token.clear();
    std::string err;
    CHECK_FALSE(scim_boot_guard_ok(cfg, err));
    CHECK_FALSE(err.empty());
}

TEST_CASE("scim_boot_guard_ok: enabled without HTTPS — fails", "[scim][bootguard]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = false;
    // Long enough to clear the M1 length floor, so this test exercises the
    // HTTPS branch specifically, not the length one.
    cfg.scim_token = "a-plenty-long-enough-token-0123456789";
    std::string err;
    CHECK_FALSE(scim_boot_guard_ok(cfg, err));
    CHECK_FALSE(err.empty());
}

TEST_CASE("scim_boot_guard_ok: enabled with token AND https — ok", "[scim][bootguard]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token = "a-plenty-long-enough-token-0123456789";
    std::string err;
    CHECK(scim_boot_guard_ok(cfg, err));
    CHECK(err.empty());
}

// ── M1 — token length/entropy floor ─────────────────────────────────────

TEST_CASE("scim_boot_guard_ok: enabled with a short token — fails (M1)",
         "[scim][bootguard][m1]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token = "short-token"; // < 24 chars
    std::string err;
    CHECK_FALSE(scim_boot_guard_ok(cfg, err));
    CHECK_FALSE(err.empty());
}

TEST_CASE("scim_boot_guard_ok: a 32-hex-char token passes the length floor (M1)",
         "[scim][bootguard][m1]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token = "0123456789abcdef0123456789abcdef"; // 32 hex chars
    std::string err;
    CHECK(scim_boot_guard_ok(cfg, err));
    CHECK(err.empty());
}

TEST_CASE("scim_boot_guard_ok: exactly 24 chars is the accepted floor (M1)",
         "[scim][bootguard][m1]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token = std::string(24, 'a');
    std::string err;
    CHECK(scim_boot_guard_ok(cfg, err));
}

TEST_CASE("scim_boot_guard_ok: 23 chars fails the floor by one (M1)",
         "[scim][bootguard][m1]") {
    Config cfg;
    cfg.scim_enable = true;
    cfg.https_enabled = true;
    cfg.scim_token = std::string(23, 'a');
    std::string err;
    CHECK_FALSE(scim_boot_guard_ok(cfg, err));
}

// ── H1 integration: real httplib::Server + Client (2026-07-08 review) ──────
//
// The TestRouteSink-based tests above dispatch directly into ScimRoutes'
// registered handlers — they can never reproduce H1 (every /scim/v2/* call
// 302-redirected to /login before ScimRoutes ever ran) because the sink has
// no pre-routing middleware at all (#438's whole reason for existing). This
// section spins up a REAL httplib::Server with a pre-routing handler that
// mirrors server.cpp's production wiring (the ADR-1005 on-behalf-of guard
// FIRST, then the rate limiter, THEN `is_login_exempt_path`, THEN a
// no-session-cookie 401/redirect fallback for everything else), registers
// ScimRoutes against it, and drives it over the wire with httplib::Client —
// the only way to prove the exemption + ordering holds on a real request.
//
// UPDATE (post PR #2018 review, dev merge landed the ADR-1005 guard on this
// branch): the on-behalf-of guard shipped in server.cpp (~line 4781, guarded
// by `on_behalf_guard.hpp`'s `onbehalf::find_reserved_key`) since the note
// below was written. This harness now wires the SAME production helper —
// not a re-implementation — into the mock pre-routing handler, positioned
// exactly where server.cpp runs it: before the rate limiter and before
// `is_login_exempt_path`. That proves the SCIM login-exemption (H1's whole
// point) does NOT also exempt /scim/v2/* from ADR-1005 — a reserved
// on-behalf-of header still 403s even with an otherwise-valid SCIM bearer
// token, and even though the request never reaches the login-redirect
// fallback this exemption softened.
//
// SKIPPED UNDER ThreadSanitizer (#438) — same rationale as
// test_security_headers.cpp's integration block: httplib::Server's threaded
// acceptor crashes under TSan's interceptors with no usable report. The
// TestRouteSink coverage above still exercises ScimRoutes' own logic under
// TSan; only the on-the-wire pre-routing-handler wiring is gated here.
#if defined(__has_feature)
#  if __has_feature(thread_sanitizer)
#    define YUZU_SCIM_TSAN_BUILD 1
#  endif
#endif
#if defined(__SANITIZE_THREAD__)
#  define YUZU_SCIM_TSAN_BUILD 1
#endif

#ifndef YUZU_SCIM_TSAN_BUILD

namespace {

/// Wires ScimRoutes against a REAL httplib::Server whose pre-routing
/// handler mirrors server.cpp's `set_pre_routing_handler` lambda closely
/// enough to reproduce H1: the ADR-1005 on-behalf-of guard runs FIRST
/// (production helper, `onbehalf::find_reserved_key` — not a
/// re-implementation), then a configurable RateLimiter, then
/// `is_login_exempt_path` gates the login-redirect fallback (same ordering
/// as production) — see the "Do NOT" warning in the review against wiring
/// the SCIM exemption into an earlier early-return that skips the limiter
/// (and, now, against wiring it before the on-behalf-of guard either).
struct ScimIntegrationServer {
    httplib::Server svr;
    // Declared after `svr`, so it is destroyed BEFORE `svr` (reverse declaration order);
    // production registers its routes behind a post-read stage and the sink refuses a server
    // without one. A pass-through stage keeps this fixture about SCIM, not the cap.
    yuzu::test::PostReadStageScope stage_scope{
        svr, [](const httplib::Request&, httplib::Response&) {
            return httplib::Server::HandlerResponse::Unhandled;
        }};
    std::thread server_thread;
    int port{0};
    // PG-gated (yuzu::test::AuthDbPg): SKIPs the current TEST_CASE at
    // construction time (before start() runs) when YUZU_TEST_POSTGRES_DSN
    // is unset — every call site constructs `ScimIntegrationServer ts;`
    // immediately followed by `ts.start();`, so folding AuthDB construction
    // into this struct's own member-init (rather than deferring it inside
    // start(), as the old SQLite AuthDB did) changes nothing observable.
    yuzu::test::AuthDbPg auth_db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    // #4966: the last-Administrator guard AuthManager::remove_user/update_role now require (fail
    // closed without it), built on the same pool: the production composition.
    std::unique_ptr<yuzu::server::RbacStore> rbac_guard;
    auth::AuthManager auth_mgr;
    std::unique_ptr<ScimStore> scim_store;
    // ADR-2001 §§1,3: shares auth_db's PgPool, same "one PgPool" pattern as
    // scim_store/audit_store — wired into the deprovision seams'
    // credentials-FIRST revoke.
    std::unique_ptr<ApiTokenStore> token_store;
    // AuditStore ported to Postgres (ADR-0006): shares auth_db's PgPool/
    // database (same "one PgPool" pattern as ScimStore above).
    std::unique_ptr<AuditStore> audit_store;
    std::unique_ptr<ScimRoutes> routes;
    RateLimiter rate_limiter;
    yuzu::MetricsRegistry metrics;
    const std::string token{"integration-test-scim-bearer-0123456789"};
    std::string scim_admin_group;
    // Rejection witness (#2757): incremented exactly where the pre-routing
    // handler below rejects a reserved on-behalf-of header, so a Windows
    // connection-reset fallback (test_loopback_http.hpp) can prove the
    // rejection actually ran for a given request rather than accepting any
    // lost response.
    std::atomic<int> onbehalf_rejections{0};

    explicit ScimIntegrationServer(int rate_per_second = 100, std::string admin_group = {})
        : rate_limiter(rate_per_second), scim_admin_group(std::move(admin_group)) {}

    void start() {
        auth_mgr.set_auth_db(auth_db.get());
        rbac_guard = std::make_unique<yuzu::server::RbacStore>(auth_db.pool());
        REQUIRE(rbac_guard->is_open());
        rbac_guard->use_no_session_store_for_test(); // no session_store schema in this fixture
        auth_mgr.set_rbac_store(rbac_guard.get());
        // A second active admin: cases that demote/remove an admin test the write path, not the
        // last-Administrator refusal (that has its own cases).
        REQUIRE(auth_db->upsert_user("spare_admin", "hash", "salt", auth::Role::admin).has_value());

        scim_store = std::make_unique<ScimStore>(auth_db.pool());
        REQUIRE(scim_store->is_open());
        REQUIRE(scim_store->set_token(token, "test"));

        token_store = std::make_unique<ApiTokenStore>(auth_db.pool());
        REQUIRE(token_store->is_open());

        audit_store = std::make_unique<AuditStore>(auth_db.pool());
        REQUIRE(audit_store->is_open());

        // Mirrors server.cpp's pre-routing lambda ordering (server.cpp
        // ~4743-4830): the ADR-1005 on-behalf-of guard FIRST (using the
        // real production helper, not a reimplementation — the whole point
        // is exercising the shipped reserved-key detection), then the rate
        // limiter, then the login-exempt-path decision, then a 401
        // (API-shaped path) or a redirect (page-shaped path) for anything
        // unauthenticated that falls through. There is no session cookie
        // anywhere in this harness — every non-exempt path is always
        // "unauthenticated".
        svr.set_pre_routing_handler(
            [this](const httplib::Request& req, httplib::Response& res)
                -> httplib::Server::HandlerResponse {
                if (auto reserved = onbehalf::find_reserved_key(req.headers)) {
                    (void)onbehalf::note_rejection(metrics, "http");
                    res.status = 403;
                    res.set_content(
                        R"({"error":{"code":403,"message":"on-behalf-of assertion rejected per ADR-1005"}})",
                        "application/json");
                    (void)reserved;
                    onbehalf_rejections.fetch_add(1);
                    return httplib::Server::HandlerResponse::Handled;
                }
                if (!rate_limiter.allow(req.remote_addr)) {
                    res.status = 429;
                    return httplib::Server::HandlerResponse::Handled;
                }
                if (is_login_exempt_path(req.path))
                    return httplib::Server::HandlerResponse::Unhandled;
                if (req.path.starts_with("/api/") || req.path.starts_with("/scim/v2/")) {
                    res.status = 401;
                    res.set_content(R"({"error":{"code":401,"message":"unauthorized"}})",
                                    "application/json");
                } else {
                    res.set_redirect("/login");
                }
                return httplib::Server::HandlerResponse::Handled;
            });

        routes = std::make_unique<ScimRoutes>();
        routes->register_routes(svr, scim_store.get(), &auth_mgr, audit_store.get(),
                                scim_admin_group, /*engine_principal_store=*/nullptr,
                                token_store.get());

        port = svr.bind_to_any_port("127.0.0.1");
        REQUIRE(port > 0);
        server_thread = std::thread([this]() { svr.listen_after_bind(); });
        for (int i = 0; i < 100; ++i) {
            if (svr.is_running())
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        REQUIRE(svr.is_running());
    }

    ~ScimIntegrationServer() {
        svr.stop();
        if (server_thread.joinable())
            server_thread.join();
        routes.reset();
        audit_store.reset();
        token_store.reset();
        scim_store.reset();
    }
};

/// Provision a SCIM user over real HTTP and return its `id`. Fails the test
/// (via REQUIRE) rather than returning an error — every caller needs a
/// live scim_id to proceed.
std::string create_scim_user_over_wire(httplib::Client& cli, const std::string& token,
                                       const std::string& username) {
    httplib::Headers hdr{{"Authorization", "Bearer " + token}};
    auto r = cli.Post("/scim/v2/Users", hdr, json{{"userName", username}}.dump(),
                      "application/scim+json");
    REQUIRE(r);
    REQUIRE(r->status == 201);
    return json::parse(r->body)["id"].get<std::string>();
}

} // namespace

TEST_CASE("H1 integration: /scim/v2/Users with a valid bearer provisions over real HTTP — "
         "201, not a login redirect",
         "[pg][scim][routes][integration][h1]") {
    ScimIntegrationServer ts;
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    httplib::Headers auth_hdr{{"Authorization", "Bearer " + ts.token}};
    auto r = cli.Post("/scim/v2/Users", auth_hdr, R"({"userName":"wire-user"})",
                      "application/scim+json");
    REQUIRE(r);
    CHECK(r->status == 201);
    CHECK(r->has_header("Location"));
}

TEST_CASE("H1 integration: a bogus bearer against /scim/v2/Users is 401, NEVER a 302 to /login",
         "[pg][scim][routes][integration][h1]") {
    ScimIntegrationServer ts;
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    httplib::Headers bogus{{"Authorization", "Bearer totally-wrong-token"}};
    auto r = cli.Post("/scim/v2/Users", bogus, R"({"userName":"nope"})", "application/scim+json");
    REQUIRE(r);
    // Pre-fix, this exact request 302-redirected to /login (H1): the
    // pre-routing handler's unauthenticated fallback only 401'd paths
    // starting with "/api/"; /scim/v2/* does not, so it fell into the
    // page-shaped redirect branch instead. Assert the negative explicitly
    // so a regression back to that behavior is caught even if some future
    // refactor produces a different non-401 status.
    CHECK(r->status != 302);
    CHECK(r->status == 401);
    CHECK(r->get_header_value("WWW-Authenticate") == "Bearer");
}

TEST_CASE("H1 integration: a missing bearer against /scim/v2/Users is 401, not a redirect",
         "[pg][scim][routes][integration][h1]") {
    ScimIntegrationServer ts;
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    auto r = cli.Post("/scim/v2/Users", R"({"userName":"nope"})", "application/scim+json");
    REQUIRE(r);
    CHECK(r->status != 302);
    CHECK(r->status == 401);
}

TEST_CASE("H1 integration: a non-exempt API path with no session still gets the ordinary "
         "unauthenticated-API 401 (control — the SCIM exemption did not broaden beyond "
         "/scim/v2/*)",
         "[pg][scim][routes][integration][h1]") {
    ScimIntegrationServer ts;
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    auto r = cli.Get("/api/v1/foo");
    REQUIRE(r);
    CHECK(r->status == 401);
}

TEST_CASE("H1 integration: rate limiting is RETAINED for /scim/v2/* despite the login "
         "exemption (ordering: the limiter runs before the exempt-path check)",
         "[pg][scim][routes][integration][h1][ratelimit]") {
    ScimIntegrationServer ts(/*rate_per_second=*/1);
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    httplib::Headers auth_hdr{{"Authorization", "Bearer " + ts.token}};
    auto r1 = cli.Get("/scim/v2/ServiceProviderConfig", auth_hdr);
    REQUIRE(r1);
    CHECK(r1->status == 200);

    // Same client IP, immediately after — rate=1 leaves the bucket at 0
    // tokens, so this MUST be rejected before it ever reaches ScimRoutes,
    // proving the login exemption is not ALSO a rate-limit bypass.
    auto r2 = cli.Get("/scim/v2/ServiceProviderConfig", auth_hdr);
    REQUIRE(r2);
    CHECK(r2->status == 429);
}

TEST_CASE("H1 integration: a reserved on-behalf-of header against /scim/v2/* is 403 per "
         "ADR-1005, even with an otherwise-valid SCIM bearer token (the SCIM login-exemption "
         "does not strip the on-behalf-of guard)",
         "[pg][scim][routes][integration][h1][adr1005][onbehalf]") {
    ScimIntegrationServer ts;
    ts.start();

    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    // A real reserved key from on_behalf_guard.hpp's kReservedKeys, alongside
    // an otherwise-valid bearer token — proving the 403 fires on the
    // presence of the reserved header, not on the absence of auth.
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token},
                         {"X-Yuzu-On-Behalf-Of", "alice@example.com"}};
    yuzu::test::expect_pre_routing_rejection(
        [&] {
            return cli.Post("/scim/v2/Users", hdr, R"({"userName":"onbehalf-user"})",
                            "application/scim+json");
        },
        403, ts.onbehalf_rejections);

    // Control: the same request MINUS the reserved header provisions
    // normally (201) — isolates the 403 to the on-behalf-of guard, not some
    // other rejection of this payload/token pair.
    httplib::Headers clean{{"Authorization", "Bearer " + ts.token}};
    auto r2 = cli.Post("/scim/v2/Users", clean, R"({"userName":"onbehalf-user-clean"})",
                       "application/scim+json");
    REQUIRE(r2);
    CHECK(r2->status == 201);
}

// ── SCIM v2 Groups (#2021, slice 2) — real httplib::Server + Client ─────────
//
// Same rationale as the H1 section above (PR #2018's HIGH bugs slipped
// because tests bypassed the `pre_routing_handler`) — every Group-route
// test in this section drives the surface over the wire, never through
// TestRouteSink.

TEST_CASE("Groups integration: POST creates a group — 201, GET finds it, unknown id is 404 not "
         "403",
         "[pg][scim][routes][integration][groups]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto post_res = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Engineering"})",
                             "application/scim+json");
    REQUIRE(post_res);
    CHECK(post_res->status == 201);
    CHECK(post_res->has_header("Location"));
    auto body = json::parse(post_res->body);
    CHECK(body["displayName"] == "Engineering");
    auto id = body["id"].get<std::string>();

    auto get_res = cli.Get(("/scim/v2/Groups/" + id).c_str(), hdr);
    REQUIRE(get_res);
    CHECK(get_res->status == 200);
    CHECK(json::parse(get_res->body)["displayName"] == "Engineering");

    // Unknown id: 404, never 403 (no existence oracle — mirrors the Users
    // surface's posture).
    auto missing_get = cli.Get("/scim/v2/Groups/deadbeefdeadbeefdeadbeefdeadbeef", hdr);
    REQUIRE(missing_get);
    CHECK(missing_get->status == 404);

    auto missing_del = cli.Delete("/scim/v2/Groups/deadbeefdeadbeefdeadbeefdeadbeef", hdr);
    REQUIRE(missing_del);
    CHECK(missing_del->status == 404);
}

TEST_CASE("Groups integration: bogus bearer against /scim/v2/Groups is 401, missing bearer is "
         "401",
         "[pg][scim][routes][integration][groups][auth]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);

    httplib::Headers bogus{{"Authorization", "Bearer totally-wrong-token"}};
    auto r1 = cli.Post("/scim/v2/Groups", bogus, R"({"displayName":"X"})",
                       "application/scim+json");
    REQUIRE(r1);
    CHECK(r1->status == 401);

    auto r2 = cli.Get("/scim/v2/Groups");
    REQUIRE(r2);
    CHECK(r2->status == 401);
}

TEST_CASE("Groups integration: promotion — PATCH-adding a SCIM user to the admin group promotes "
         "them, removing demotes them back",
         "[pg][scim][routes][integration][groups][promotion]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "grace");
    REQUIRE(ts.auth_mgr.get_user_role("grace").value() == auth::Role::user);

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);
    // The group role-application core ran synchronously inside the PATCH
    // handler (see recompute_scim_user_role) — no polling/eventual
    // consistency needed.
    CHECK(ts.auth_mgr.get_user_role("grace").value() == auth::Role::admin);

    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    auto patch_res2 = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, remove_body.dump(),
                                "application/scim+json");
    REQUIRE(patch_res2);
    CHECK(patch_res2->status == 200);
    CHECK(ts.auth_mgr.get_user_role("grace").value() == auth::Role::user);
}

TEST_CASE("Groups integration: PROVENANCE — a group member value mapping to a local (non-SCIM) "
         "admin never changes that account's role, and never audits scim.user.role_changed for "
         "it",
         "[pg][scim][routes][integration][groups][provenance]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    // A local admin, created OUTSIDE the SCIM path — mirrors first-run-setup
    // / an operator-run `yuzu-server --add-user`.
    REQUIRE(ts.auth_mgr.upsert_user("root-admin", "correct-horse-battery-staple",
                                    auth::Role::admin));
    REQUIRE(ts.auth_db->get_provisioning_source("root-admin").value() == "local");
    // Craft a scim_resource mapping pointing at the local account (the
    // defense-in-depth scenario the Users provenance guard already covers —
    // e.g. an operator hand-editing scim_resources, or a future bug) so a
    // Group member `value` CAN reference it by scim_id.
    auto local_admin_mapping = ts.scim_store->create_resource("root-admin");
    REQUIRE(local_admin_mapping.has_value());

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json add_body{
        {"Operations",
         json::array({{{"op", "add"},
                       {"path", "members"},
                       {"value", json::array({{{"value", local_admin_mapping->scim_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    // The local admin's role/provenance are COMPLETELY untouched.
    CHECK(ts.auth_mgr.get_user_role("root-admin").value() == auth::Role::admin);
    CHECK(ts.auth_db->get_provisioning_source("root-admin").value() == "local");

    // No scim.user.role_changed audit row was ever written for this target.
    AuditQuery q;
    q.action = "scim.user.role_changed";
    q.target_id = local_admin_mapping->scim_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());

    // The membership ITSELF is a valid store operation (the local admin's
    // scim_id IS a live scim_resource row — the routes layer's
    // validate-and-skip only rejects a value that resolves to NO scim
    // resource at all; it does not, and must not, need to know about
    // provenance to decide what a Group's membership list contains). The
    // security boundary is entirely at ROLE APPLICATION — proven above by
    // the untouched role/provenance and the missing audit row.
    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    auto members = json::parse(get_res->body)["members"];
    bool found = false;
    for (const auto& m : members)
        if (m["value"] == local_admin_mapping->scim_id)
            found = true;
    CHECK(found);

    // Control: a BOGUS member value (never resolves to any SCIM User
    // resource at all) IS validate-and-skip'd — the PATCH still succeeds
    // and simply never persists that membership.
    json bogus_body{{"Operations",
                     json::array({{{"op", "add"},
                                   {"path", "members"},
                                   {"value", json::array({{{"value", "deadbeefdeadbeef"}}})}}})}};
    auto patch_res2 = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, bogus_body.dump(),
                                "application/scim+json");
    REQUIRE(patch_res2);
    CHECK(patch_res2->status == 200);
    auto get_res2 = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res2);
    auto members2 = json::parse(get_res2->body)["members"];
    for (const auto& m : members2)
        CHECK(m["value"] != "deadbeefdeadbeef");
}

TEST_CASE("Groups integration: deprovision ordering — a group-elevated admin cannot be SCIM-"
         "deprovisioned until the IdP removes them from the admin group",
         "[pg][scim][routes][integration][groups][deprovision-ordering]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "hank");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto promote_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                                 "application/scim+json");
    REQUIRE(promote_res);
    REQUIRE(promote_res->status == 200);
    REQUIRE(ts.auth_mgr.get_user_role("hank").value() == auth::Role::admin);

    // Group-elevated — deprovision_role_ok refuses exactly like an
    // operator-elevated account. 404, never 403.
    auto del1 = cli.Delete(("/scim/v2/Users/" + user_id).c_str(), hdr);
    REQUIRE(del1);
    CHECK(del1->status == 404);
    CHECK(ts.auth_mgr.get_user_role("hank").value() == auth::Role::admin);

    // The IdP removes them from the admin group — demotes back to 'user'.
    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    auto demote_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, remove_body.dump(),
                                "application/scim+json");
    REQUIRE(demote_res);
    REQUIRE(demote_res->status == 200);
    REQUIRE(ts.auth_mgr.get_user_role("hank").value() == auth::Role::user);

    // NOW the deprovision succeeds.
    auto del2 = cli.Delete(("/scim/v2/Users/" + user_id).c_str(), hdr);
    REQUIRE(del2);
    CHECK(del2->status == 204);
}

TEST_CASE("Groups integration: --scim-admin-group unset (empty) — group membership never "
         "promotes anyone",
         "[pg][scim][routes][integration][groups][admin-group-unset]") {
    ScimIntegrationServer ts; // no admin_group argument — empty by default
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "ivy");

    // Even a group literally named "Yuzu-Admins" (or anything else) cannot
    // promote when scim_admin_group is unconfigured — resolve_role_from_groups
    // never matches against an empty admin_group.
    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);
    CHECK(ts.auth_mgr.get_user_role("ivy").value() == auth::Role::user);
}

TEST_CASE("Groups integration: DELETE demotes every member and audits the demotion (qa-4)",
          "[pg][scim][routes][integration][groups][delete]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "quinn");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto promote_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                                 "application/scim+json");
    REQUIRE(promote_res);
    REQUIRE(promote_res->status == 200);
    REQUIRE(ts.auth_mgr.get_user_role("quinn").value() == auth::Role::admin);

    auto del = cli.Delete(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(del);
    CHECK(del->status == 204);

    // The member is demoted back to 'user' as soon as its only admin-
    // granting group disappears (recompute_scim_user_role runs over the
    // pre-delete membership snapshot).
    CHECK(ts.auth_mgr.get_user_role("quinn").value() == auth::Role::user);

    // A durable scim.user.role_changed=success audit row exists for the
    // demotion, keyed on the user's scim_id (not the group's).
    AuditQuery q;
    q.action = "scim.user.role_changed";
    q.target_id = user_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());
    bool found_demotion = false;
    for (const auto& row : *rows) {
        if (row.result == "success" && row.detail.find("new_role=user") != std::string::npos)
            found_demotion = true;
    }
    CHECK(found_demotion);

    // The group itself is gone.
    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    CHECK(get_res->status == 404);
}

TEST_CASE("Groups integration: PUT full-replace — dropped member demoted, added member promoted "
          "(qa-5)",
          "[pg][scim][routes][integration][groups][put]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto old_member = create_scim_user_over_wire(cli, ts.token, "rex");
    auto new_member = create_scim_user_over_wire(cli, ts.token, "sara");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Yuzu-Admins"},
                      {"members", json::array({{{"value", old_member}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("rex").value() == auth::Role::admin);
    REQUIRE(ts.auth_mgr.get_user_role("sara").value() == auth::Role::user);

    // Full replace: drop rex, add sara.
    json put_body{{"displayName", "Yuzu-Admins"},
                  {"members", json::array({{{"value", new_member}}})}};
    auto put_res = cli.Put(("/scim/v2/Groups/" + group_id).c_str(), hdr, put_body.dump(),
                           "application/scim+json");
    REQUIRE(put_res);
    CHECK(put_res->status == 200);

    CHECK(ts.auth_mgr.get_user_role("rex").value() == auth::Role::user);
    CHECK(ts.auth_mgr.get_user_role("sara").value() == auth::Role::admin);

    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    auto members = json::parse(get_res->body)["members"];
    REQUIRE(members.size() == 1);
    CHECK(members[0]["value"] == new_member);
}

TEST_CASE("Groups integration: PATCH with both replace and add/remove ops — replace wins "
          "because it comes LAST in this body's op order (qa-6, updated for #2127 rework)",
          "[pg][scim][routes][integration][groups][patch-precedence]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto replace_member = create_scim_user_over_wire(cli, ts.token, "tina");
    auto add_member = create_scim_user_over_wire(cli, ts.token, "uma");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    // A single PATCH body mixing an `add` op with a `replace` op on members,
    // in THAT order — the ordered fold (#2127 rework) applies the `add`
    // first (member set becomes {add_member}), then the `replace` LAST,
    // which SETS the member set outright, discarding whatever came before.
    // Only replace_member should end up a member. This is no longer a
    // special-cased "replace always wins" rule — it wins here because it is
    // the LAST member op in the body; see the dedicated ordered-ops tests
    // for the case where op order actually changes the outcome.
    json mixed_body{
        {"Operations",
         json::array(
             {{{"op", "add"},
              {"path", "members"},
              {"value", json::array({{{"value", add_member}}})}},
             {{"op", "replace"},
              {"path", "members"},
              {"value", json::array({{{"value", replace_member}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, mixed_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    auto members = json::parse(get_res->body)["members"];
    REQUIRE(members.size() == 1);
    CHECK(members[0]["value"] == replace_member);
    CHECK(ts.auth_mgr.get_user_role("tina").value() == auth::Role::admin);
    CHECK(ts.auth_mgr.get_user_role("uma").value() == auth::Role::user);
}

TEST_CASE("Groups integration: PUT rename onto an existing group's displayName 409s, B unchanged "
          "(arch-S4/UP-2)",
          "[pg][scim][routes][integration][groups][rename-409]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto a_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Group-A"})",
                           "application/scim+json");
    REQUIRE(a_post);
    REQUIRE(a_post->status == 201);

    auto b_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Group-B"})",
                           "application/scim+json");
    REQUIRE(b_post);
    REQUIRE(b_post->status == 201);
    auto b_id = json::parse(b_post->body)["id"].get<std::string>();
    auto b_etag = json::parse(b_post->body)["meta"]["version"].get<std::string>();

    auto put_res = cli.Put(("/scim/v2/Groups/" + b_id).c_str(), hdr,
                           R"({"displayName":"Group-A"})", "application/scim+json");
    REQUIRE(put_res);
    CHECK(put_res->status == 409);

    AuditQuery q;
    q.action = "scim.group.updated";
    q.target_id = b_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool found_denied = false;
    for (const auto& row : *rows)
        if (row.result == "denied")
            found_denied = true;
    CHECK(found_denied);

    auto get_res = cli.Get(("/scim/v2/Groups/" + b_id).c_str(), hdr);
    REQUIRE(get_res);
    auto body = json::parse(get_res->body);
    CHECK(body["displayName"] == "Group-B");
    CHECK(body["meta"]["version"] == b_etag);
}

TEST_CASE("Groups integration: PATCH rename onto an existing group's displayName 409s, B "
          "unchanged (arch-S4/UP-2)",
          "[pg][scim][routes][integration][groups][rename-409]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto a_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Group-C"})",
                           "application/scim+json");
    REQUIRE(a_post);
    REQUIRE(a_post->status == 201);

    auto b_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Group-D"})",
                           "application/scim+json");
    REQUIRE(b_post);
    REQUIRE(b_post->status == 201);
    auto b_id = json::parse(b_post->body)["id"].get<std::string>();

    json patch_body{
        {"Operations",
         json::array({{{"op", "replace"}, {"path", "displayName"}, {"value", "Group-C"}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + b_id).c_str(), hdr, patch_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 409);

    AuditQuery q;
    q.action = "scim.group.updated";
    q.target_id = b_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool found_denied = false;
    for (const auto& row : *rows)
        if (row.result == "denied")
            found_denied = true;
    CHECK(found_denied);

    auto get_res = cli.Get(("/scim/v2/Groups/" + b_id).c_str(), hdr);
    REQUIRE(get_res);
    CHECK(json::parse(get_res->body)["displayName"] == "Group-D");
}

TEST_CASE("Groups integration: an embedded-NUL displayName is rejected fail-closed — no spurious "
         "promotion to the configured admin group (UP-3)",
         "[pg][scim][routes][integration][groups][embedded-nul]") {
    // "Admins\0decoy" — PostgreSQL `text` columns cannot store an embedded
    // NUL (pg::exec_params hands libpq a NUL-terminated C string regardless
    // of declared length, so anything past the first NUL is silently
    // dropped on write). Storing the truncated "Admins" would exactly match
    // --scim-admin-group and spuriously promote the submitting member — so
    // the fix REJECTS any SCIM text field containing an embedded NUL at the
    // parse boundary (400 invalidValue), before it ever reaches the store.
    // The group is never created, so there is nothing to truncate and no
    // promotion.
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "walt");

    std::string nul_name = std::string("Admins") + std::string(1, '\0') + std::string("decoy");
    REQUIRE(nul_name.size() == 12);

    json group_body{{"displayName", nul_name},
                    {"members", json::array({{{"value", user_id}}})}};
    auto group_post = cli.Post("/scim/v2/Groups", hdr, group_body.dump(), "application/scim+json");
    REQUIRE(group_post);
    CHECK(group_post->status == 400);
    CHECK(json::parse(group_post->body)["scimType"] == "invalidValue");

    // No spurious promotion — the group was never created.
    CHECK(ts.auth_mgr.get_user_role("walt").value() == auth::Role::user);

    // Control: a group actually named exactly "Admins" (no embedded NUL)
    // DOES promote — confirms the guard above is about truncation, not
    // about the admin-group feature being broken outright.
    auto plain_group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Admins"})",
                                     "application/scim+json");
    REQUIRE(plain_group_post);
    REQUIRE(plain_group_post->status == 201);
    auto plain_group_id = json::parse(plain_group_post->body)["id"].get<std::string>();
    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + plain_group_id).c_str(), hdr,
                               add_body.dump(), "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);
    CHECK(ts.auth_mgr.get_user_role("walt").value() == auth::Role::admin);
}

TEST_CASE("Groups integration: sec-L3 caps over HTTP — oversized displayName on POST and PATCH "
          "400s",
          "[pg][scim][routes][integration][groups][caps]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    std::string oversized(scim::kMaxDisplayNameLen + 1, 'x');

    auto post_res = cli.Post("/scim/v2/Groups", hdr,
                             json{{"displayName", oversized}}.dump(), "application/scim+json");
    REQUIRE(post_res);
    CHECK(post_res->status == 400);

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"CapsGroup"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json patch_body{
        {"Operations",
         json::array({{{"op", "replace"}, {"path", "displayName"}, {"value", oversized}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, patch_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 400);

    // Unchanged.
    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    CHECK(json::parse(get_res->body)["displayName"] == "CapsGroup");
}

// Client read timeout for the tests that PATCH or POST against a group already holding
// kMaxGroupMembers (5000) members. Measured on the nightly ASan leg: one of these cases took
// 2.2 s start to finish (5000-row seeding included) on a quiet night, and its sibling took 7.4 s
// on the night the 5 s read timeout expired. That turned a slow runner into a null response
// (`REQUIRE(res)` failing with no HTTP status to look at) instead of the 400 the test is about.
// This is a liveness bound on the client, not a property under test, so a longer one weakens no
// assertion.
constexpr int kBigGroupReadTimeoutSecs = 30;

TEST_CASE("Groups integration: sec-L3/#7 member cap over HTTP — >5000 members 400s + denied",
          "[pg][scim][routes][integration][groups][caps][members]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(kBigGroupReadTimeoutSecs);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    // The cap check runs BEFORE any per-member resolution, so a synthetic
    // list of ids that never resolve to real SCIM Users is sufficient —
    // this proves the guard, not membership resolution semantics. Bare
    // single-char string entries (parse_group tolerates the plain-string
    // members shape) keep the body well under kMaxBodyBytes (64 KiB) even
    // at 5001 entries — a `{"value":...}` object shape per entry would blow
    // that budget first and mask the member-count guard behind a 413.
    json members = json::array();
    for (std::size_t i = 0; i < 5001; ++i)
        members.push_back("x");

    auto post_res =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "HugeGroup"}, {"members", members}}.dump(),
                 "application/scim+json");
    REQUIRE(post_res);
    CHECK(post_res->status == 400);

    AuditQuery q;
    q.action = "scim.group.created";
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool found_denied = false;
    for (const auto& row : *rows)
        if (row.result == "denied" && row.detail.find("member count exceeds cap") != std::string::npos)
            found_denied = true;
    CHECK(found_denied);

    // The group was never created.
    auto by_name =
        cli.Get(R"(/scim/v2/Groups?filter=displayName%20eq%20%22HugeGroup%22)", hdr);
    REQUIRE(by_name);
    CHECK(json::parse(by_name->body)["totalResults"] == 0);
}

// ── CC6.7 evidence-gap fix coverage (governance hardening round) ──────────
//
// recompute_scim_user_role's `AuthManager::update_role` call has a few ways
// to genuinely fail: an invalid username, a missing/inactive row, or a raw
// write error from AuthDB. The first two are unreachable here — every read
// this function performs first (`get_provisioning_source`, then
// `db_authoritative_role_checked`/`get_user`) shape-checks and `is_active=1`-filters
// identically to `update_role` itself, over the SAME username string, so
// they fail together, never letting the reads succeed while only the write
// fails (that would need concurrent mid-request mutation of the SAME
// connection — documented as an infeasible clean/fast unit-test injection
// elsewhere in this file; see the "NOTE (injection gap)" comment on the
// revive-role-refusal test above). A raw SQL write error, however, is
// reachable deterministically and without any race: plant a `BEFORE UPDATE
// OF role` PL/pgSQL trigger (via a second libpq connection to the SAME
// Postgres database AuthDB manages — ADR-0006) that RAISEs on this one
// user's role column. The reads (SELECTs) are entirely unaffected; only
// `AuthDB::update_role`'s UPDATE hits it and genuinely fails.
TEST_CASE("Groups integration: a genuine update_role failure during recompute audits "
         "scim.user.role_changed/failure and bumps yuzu_scim_role_change_failures_total "
         "(C1 remediation)",
         "[pg][scim][routes][integration][groups][role_change_failure]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.auth_mgr.set_metrics_registry(&ts.metrics);
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "carol");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    // Plant a trigger that aborts ONLY an UPDATE of 'carol's role column —
    // reads (get_provisioning_source/db_authoritative_role_checked, both plain
    // SELECTs) are untouched, so they resolve exactly as they would on the
    // happy path; only the subsequent `AuthDB::update_role` UPDATE fails.
    // AuthDB is now Postgres-backed (ADR-0006), so this uses a PL/pgSQL
    // BEFORE-UPDATE trigger over a second libpq connection to the SAME
    // database, instead of the SQLite RAISE(ABORT) idiom.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(ts.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult fn{PQexec(
            conn.get(), "CREATE OR REPLACE FUNCTION yuzu_test_block_carol_role_update() "
                       "RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'forced test write "
                       "failure'; END; $$ LANGUAGE plpgsql")};
        REQUIRE(fn.ok());
        yuzu::server::pg::PgResult trig{
            PQexec(conn.get(), "CREATE TRIGGER block_carol_role_update "
                              "BEFORE UPDATE OF role ON auth.users "
                              "FOR EACH ROW WHEN (NEW.username = 'carol') "
                              "EXECUTE FUNCTION yuzu_test_block_carol_role_update()")};
        REQUIRE(trig.ok());
    }

    // The Group PATCH (add member) itself still succeeds — recompute
    // failures are silent to the SCIM caller by design (set-and-proceed;
    // the Group mutation already committed).
    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, add_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    // The role change did NOT apply — the trigger aborted the UPDATE.
    auto entry = ts.auth_db->get_user("carol");
    REQUIRE(entry.has_value());
    CHECK(entry->role == auth::Role::user);

    // scim.user.role_changed/failure audit row, keyed on the user's scim_id.
    AuditQuery q;
    q.action = "scim.user.role_changed";
    q.target_id = user_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());
    bool found_failure = false;
    for (const auto& row : *rows) {
        if (row.result == "failure" &&
            row.detail.find("intended_new_role=admin") != std::string::npos)
            found_failure = true;
    }
    CHECK(found_failure);

    // yuzu_scim_role_change_failures_total bumped exactly once; the
    // success counter (yuzu_scim_role_changes_total) must NOT have moved —
    // this is the failure path, not the success path.
    CHECK(ts.metrics.counter("yuzu_scim_role_change_failures_total").value() == 1.0);
    CHECK(ts.metrics.counter("yuzu_scim_role_changes_total").value() == 0.0);
}

// ── PATCH displayName-rename must recompute all current members ────────────
//
// External-reviewer falsifier (CHANGES_REQUESTED on PR #2127): before this
// fix, a PATCH that changed ONLY `displayName` fell into the membership
// block with empty `affected_added`/`affected_removed` (no member op in the
// same PATCH), so the recompute loop touched nobody — even though the
// rename could move the group across the --scim-admin-group boundary and
// silently leave every current member's role stale. The PUT handler already
// snapshotted+recomputed the full membership on ANY replace, incl.
// metadata-only; these cases mirror that for PATCH.

TEST_CASE("Groups integration: PATCH rename OFF the admin group demotes every current member "
         "(reviewer falsifier, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][rename-recompute]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto member_id = create_scim_user_over_wire(cli, ts.token, "mia");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Yuzu-Admins"},
                      {"members", json::array({{{"value", member_id}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("mia").value() == auth::Role::admin);

    // A live session for mia, so the recompute's session-invalidation side
    // effect (AuthManager::update_role) is directly checkable, not just
    // inferred from the role/audit outcome.
    auto session_token =
        ts.auth_mgr.create_local_session_for_test("mia", auth::Role::admin, /*mfa_verified=*/true);
    REQUIRE_FALSE(session_token.empty());
    REQUIRE(ts.auth_mgr.validate_session(session_token, SessionTouch::kSlide).has_value());

    // A PATCH that ONLY renames the group — no member add/remove op at all.
    json rename_body{{"Operations",
                      json::array({{{"op", "replace"},
                                    {"value", json{{"displayName", "Former-Admins"}}}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, rename_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    // The falsifier: the member must be DEMOTED even though this PATCH never
    // explicitly touched membership.
    CHECK(ts.auth_mgr.get_user_role("mia").value() == auth::Role::user);

    // ...and the pre-existing session was invalidated by that role change —
    // the reviewer's ordering concern (stale valid sessions surviving an
    // effective demotion) is directly falsified here, not just inferred.
    CHECK_FALSE(ts.auth_mgr.validate_session(session_token, SessionTouch::kSlide).has_value());

    AuditQuery q;
    q.action = "scim.user.role_changed";
    q.target_id = member_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());
    bool found_demotion = false;
    bool found_trigger_detail = false;
    for (const auto& row : *rows) {
        if (row.result == "success" && row.detail.find("new_role=user") != std::string::npos)
            found_demotion = true;
        if (row.detail.find("via_group=\"Former-Admins") != std::string::npos)
            found_trigger_detail = true;
    }
    CHECK(found_demotion);
    // Minor #2: the audit detail carries the triggering group's (post-
    // rename) displayName.
    CHECK(found_trigger_detail);
}

TEST_CASE("Groups integration: PATCH rename ONTO the admin group promotes every current member "
         "(inverse of the reviewer falsifier)",
         "[pg][scim][routes][integration][groups][patch][rename-recompute]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto member_id = create_scim_user_over_wire(cli, ts.token, "nina");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Team-A"}, {"members", json::array({{{"value", member_id}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("nina").value() == auth::Role::user);

    // A PATCH that ONLY renames "Team-A" onto the admin group's name.
    json rename_body{{"Operations",
                      json::array({{{"op", "replace"},
                                    {"value", json{{"displayName", "Yuzu-Admins"}}}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, rename_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    CHECK(ts.auth_mgr.get_user_role("nina").value() == auth::Role::admin);
}

TEST_CASE("Groups integration: PATCH mixing a rename with a member add recomputes BOTH the "
         "pre-existing members and the newly-added one, exactly once each",
         "[pg][scim][routes][integration][groups][patch][rename-recompute]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto pre_existing_member = create_scim_user_over_wire(cli, ts.token, "oscar");
    auto new_member = create_scim_user_over_wire(cli, ts.token, "penny");

    auto group_post = cli.Post("/scim/v2/Groups", hdr,
                               json{{"displayName", "Yuzu-Admins"},
                                    {"members", json::array({{{"value", pre_existing_member}}})}}
                                   .dump(),
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("oscar").value() == auth::Role::admin);
    REQUIRE(ts.auth_mgr.get_user_role("penny").value() == auth::Role::user);

    // Single PATCH: rename OFF the admin group AND add a new member in the
    // same request. Both the pre-existing member (found only via the
    // rename-triggered recompute-all-current-members path) and the new
    // member (found via the ordinary add-op path) must end up demoted, and
    // neither may be recomputed/audited twice.
    json mixed_body{
        {"Operations",
         json::array({{{"op", "replace"},
                      {"value", json{{"displayName", "Former-Admins"}}}},
                     {{"op", "add"},
                      {"path", "members"},
                      {"value", json::array({{{"value", new_member}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, mixed_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    CHECK(ts.auth_mgr.get_user_role("oscar").value() == auth::Role::user);
    CHECK(ts.auth_mgr.get_user_role("penny").value() == auth::Role::user);

    // Exactly one scim.user.role_changed row per member for THIS PATCH (no
    // double-recompute from the dedup logic) — oscar's demotion.
    AuditQuery oscar_q;
    oscar_q.action = "scim.user.role_changed";
    oscar_q.target_id = pre_existing_member;
    auto oscar_rows = ts.audit_store->query(oscar_q);
    REQUIRE(oscar_rows.has_value());
    int oscar_demotions = 0;
    for (const auto& row : *oscar_rows)
        if (row.result == "success" && row.detail.find("new_role=user") != std::string::npos)
            ++oscar_demotions;
    CHECK(oscar_demotions == 1);
}

// ── Metadata TOCTOU: membership-only PATCH must not revert a concurrent
//    rename ──────────────────────────────────────────────────────────────
//
// Re-review MEDIUM (caught by two reviewers): the group was fetched via
// `get_group_by_id` at the TOP of the handler, BEFORE `kGroupMutationMu` was
// acquired. Inside the lock, `final_display`/`final_external` defaulted to
// that PRE-LOCK snapshot. So a membership-only PATCH (no displayName in the
// request) that read the group BEFORE a concurrent rename committed would,
// on winning `kGroupMutationMu` AFTER that rename, persist the STALE
// displayName — silently reverting the rename. Because displayName drives
// the --scim-admin-group match and recompute runs over every current
// member, this could re-promote a just-demoted member. The fix re-reads the
// group's CURRENT metadata inside the lock and uses THAT as the
// `value_or` baseline. Looped so the two critical sections have a real
// chance to interleave both ways under the scheduler.
TEST_CASE("Groups integration: concurrent membership-only PATCH never reverts a concurrent "
         "rename (metadata TOCTOU re-review MEDIUM, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][group-concurrency]") {
    ScimIntegrationServer ts(/*rate_per_second=*/1000, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client setup_cli("127.0.0.1", ts.port);
    setup_cli.set_connection_timeout(5);
    setup_cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto x_id = create_scim_user_over_wire(setup_cli, ts.token, "xena-toctou");
    auto y_id = create_scim_user_over_wire(setup_cli, ts.token, "yara-toctou");

    auto group_post = setup_cli.Post(
        "/scim/v2/Groups", hdr,
        json{{"displayName", "Yuzu-Admins"}, {"members", json::array({{{"value", x_id}}})}}
            .dump(),
        "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("xena-toctou").value() == auth::Role::admin);

    // (A) rename off the admin group — should demote x.
    json rename_body{{"Operations",
                      json::array({{{"op", "replace"},
                                    {"value", json{{"displayName", "Former-Admins"}}}}})}};
    // (B) membership-only — no displayName field at all.
    json membership_body{{"Operations",
                          json::array({{{"op", "add"},
                                        {"path", "members"},
                                        {"value", json::array({{{"value", y_id}}})}}})}};
    // Reset between iterations: rename back onto the admin group (re-
    // promotes x for the next iteration's assertion) and drop y (so the
    // next iteration's "add y" is a genuine add, not a no-op).
    json restore_body{
        {"Operations",
         json::array({{{"op", "replace"}, {"value", json{{"displayName", "Yuzu-Admins"}}}},
                      {{"op", "remove"}, {"path", "members[value eq \"" + y_id + "\"]"}}})}};

    for (int i = 0; i < 50; ++i) {
        CAPTURE(i);
        std::atomic<bool> saw_unexpected{false};

        std::thread rename_thread([&] {
            httplib::Client cli("127.0.0.1", ts.port);
            cli.set_connection_timeout(5);
            cli.set_read_timeout(5);
            auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr,
                                 rename_body.dump(), "application/scim+json");
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        std::thread membership_thread([&] {
            httplib::Client cli("127.0.0.1", ts.port);
            cli.set_connection_timeout(5);
            cli.set_read_timeout(5);
            auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr,
                                 membership_body.dump(), "application/scim+json");
            if (!res || res->status != 200)
                saw_unexpected.store(true);
        });
        rename_thread.join();
        membership_thread.join();
        CHECK_FALSE(saw_unexpected.load());

        auto get_res = setup_cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
        REQUIRE(get_res);
        REQUIRE(get_res->status == 200);
        auto current_display = json::parse(get_res->body)["displayName"].get<std::string>();
        // The falsifier: regardless of which PATCH wins `kGroupMutationMu`,
        // the rename must stick — a membership-only PATCH must never
        // silently revert it.
        CHECK(current_display == "Former-Admins");
        // ...and because displayName drives the --scim-admin-group match, a
        // reverted rename would silently re-promote x back to admin here.
        CHECK(ts.auth_mgr.get_user_role("xena-toctou").value() == auth::Role::user);

        auto restore_res = setup_cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr,
                                           restore_body.dump(), "application/scim+json");
        REQUIRE(restore_res);
        REQUIRE(restore_res->status == 200);
        REQUIRE(ts.auth_mgr.get_user_role("xena-toctou").value() == auth::Role::admin);
    }
}

// ── PATCH member-cap rejection must NOT commit a co-submitted rename ───────
//
// Re-review MEDIUM (same class as the [HIGH fix] above, on the error path):
// `update_group` committed the displayName rename BEFORE the member-count-cap
// check, so a PATCH that both renamed the group AND pushed membership over
// kMaxGroupMembers committed the rename, then 400'd on the cap, and never
// reached the recompute loop — leaving every current member's role stale
// (here: still admin, with a valid session, after a rejected PATCH). The PUT
// handler already ordered the cap check before update_group; this proves
// PATCH now matches.
//
// #2127 rework note: the cap is now checked against the RESOLVED final
// member set (see the fold_group_member_ops/resolve_member_values pipeline
// in scim_routes.cpp), not the raw requested-op count — closing the
// requested-remove-arithmetic bypass (MEDIUM finding #2, covered by the
// dedicated cap-bypass test below). That means tripping the cap here needs
// genuinely RESOLVABLE member ids, unlike the old arithmetic-based
// precheck this test exercised before the rework (which rejected on raw
// unresolved value count alone). The bulk of the pre-existing membership
// (4999 of the 5000) is seeded directly via `ScimStore::create_resource` +
// `add_group_member` (bypassing HTTP entirely — `resolve_member_values`
// only needs a `scim_resources` row to resolve) so the PATCH body itself
// only needs to add ONE more real id to cross the cap, keeping it well
// under kMaxBodyBytes (32-hex-char scim_ids don't fit 5000-to-a-body).

TEST_CASE("Groups integration: PATCH rejected by the member cap must not commit a "
         "co-submitted displayName rename (re-review MEDIUM, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][rename-recompute][member-cap]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(kBigGroupReadTimeoutSecs);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto member_id = create_scim_user_over_wire(cli, ts.token, "admin_member");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Yuzu-Admins"},
                      {"members", json::array({{{"value", member_id}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("admin_member").value() == auth::Role::admin);

    auto session_token = ts.auth_mgr.create_local_session_for_test("admin_member", auth::Role::admin,
                                                          /*mfa_verified=*/true);
    REQUIRE_FALSE(session_token.empty());

    // Seed 4999 more real, resolvable members directly via the store — with
    // the pre-existing admin_member that's exactly kMaxGroupMembers (5000),
    // right at the cap.
    for (int i = 0; i < 4999; ++i) {
        auto res = ts.scim_store->create_resource("capuser" + std::to_string(i));
        REQUIRE(res.has_value());
        REQUIRE(ts.scim_store->add_group_member(group_id, res->scim_id));
    }
    REQUIRE(ts.scim_store->list_group_member_user_scim_ids(group_id).value().size() == 5000);

    auto one_more = ts.scim_store->create_resource("capuser-over");
    REQUIRE(one_more.has_value());

    // Single PATCH: rename AWAY from the admin group's name AND add ONE
    // more real member — one over the cap.
    json mixed_body{
        {"Operations",
         json::array({{{"op", "replace"},
                      {"value", json{{"displayName", "Former-Admins"}}}},
                     {{"op", "add"},
                      {"path", "members"},
                      {"value", json::array({{{"value", one_more->scim_id}}})}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, mixed_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 400);

    // The rename must NOT have been committed on the rejected path.
    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    REQUIRE(get_res->status == 200);
    CHECK(json::parse(get_res->body)["displayName"].get<std::string>() == "Yuzu-Admins");

    // ...and membership was not committed either — still exactly the 5000
    // pre-existing members, NOT 5001 (asserts real state, not just the
    // rename).
    CHECK(ts.scim_store->list_group_member_user_scim_ids(group_id).value().size() == 5000);

    // No stale demotion-skip: the rename was rejected, so the member stays
    // admin and the pre-existing session stays valid.
    CHECK(ts.auth_mgr.get_user_role("admin_member").value() == auth::Role::admin);
    CHECK(ts.auth_mgr.validate_session(session_token, SessionTouch::kSlide).has_value());
}

// (Minor #3, optional per the review) — a group member value that maps to a
// non-SCIM account during a rename-triggered recompute bumps
// yuzu_scim_provenance_denied_total exactly like the ordinary add/remove
// path already does, without writing a per-member audit row (avoiding a
// bulk-rename audit flood).
TEST_CASE("Groups integration: PATCH rename over a non-SCIM member bumps "
         "yuzu_scim_provenance_denied_total (Minor #3)",
         "[pg][scim][routes][integration][groups][patch][provenance]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.auth_mgr.set_metrics_registry(&ts.metrics);
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    REQUIRE(ts.auth_mgr.upsert_user("root-admin", "correct-horse-battery-staple",
                                    auth::Role::admin));
    auto local_admin_mapping = ts.scim_store->create_resource("root-admin");
    REQUIRE(local_admin_mapping.has_value());

    auto group_post = cli.Post("/scim/v2/Groups", hdr,
                               json{{"displayName", "Team-B"},
                                    {"members", json::array(
                                                    {{{"value", local_admin_mapping->scim_id}}})}}
                                   .dump(),
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    json rename_body{{"Operations",
                      json::array({{{"op", "replace"},
                                    {"value", json{{"displayName", "Yuzu-Admins"}}}}})}};
    auto patch_res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, rename_body.dump(),
                               "application/scim+json");
    REQUIRE(patch_res);
    CHECK(patch_res->status == 200);

    CHECK(ts.auth_mgr.get_user_role("root-admin").value() == auth::Role::admin);
    CHECK(ts.metrics.counter("yuzu_scim_provenance_denied_total").value() >= 1.0);
}

// ── #2127 review rework: ordered PatchOp application (HIGH) ────────────────
//
// The old bucketed-apply design (members_to_add/members_to_remove, applied
// ALL-removes-then-ALL-adds regardless of the body's own op order) could not
// distinguish `[{add:U},{remove:U}]` from `[{remove:U},{add:U}]` — both
// collapsed to "U ends up a member" (a `remove` on a not-yet-added id was an
// idempotent no-op, so only the `add` bucket ever took effect), silently
// PROMOTING U on the admin group even though the caller's last word was
// "remove". RFC 7644 §3.5.2 requires ops applied in document order.

TEST_CASE("Groups integration: PATCH [{add:U},{remove:U}] leaves U NOT a member and NOT "
         "promoted (HIGH falsifier, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][ordered-ops]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "orderfelix");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("orderfelix").value() == auth::Role::user);

    // Single PATCH, in this exact order: add U, then remove U.
    json body{{"Operations",
              json::array({{{"op", "add"},
                            {"path", "members"},
                            {"value", json::array({{{"value", user_id}}})}},
                          {{"op", "remove"},
                           {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, body.dump(),
                         "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 200);

    // The falsifier: U must NOT be a member (store-level, real state), and
    // must NOT be promoted.
    CHECK(ts.scim_store->list_group_member_user_scim_ids(group_id).value().empty());
    CHECK(ts.auth_mgr.get_user_role("orderfelix").value() == auth::Role::user);
}

TEST_CASE("Groups integration: PATCH [{remove:U},{add:U}] leaves U a member and PROMOTED "
         "(reverse of the HIGH falsifier, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][ordered-ops]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto user_id = create_scim_user_over_wire(cli, ts.token, "orderginny");

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"Yuzu-Admins"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("orderginny").value() == auth::Role::user);

    // Same two ops, REVERSED order: remove U (no-op, never a member yet),
    // then add U.
    json body{{"Operations",
              json::array({{{"op", "remove"},
                            {"path", "members[value eq \"" + user_id + "\"]"}},
                          {{"op", "add"},
                           {"path", "members"},
                           {"value", json::array({{{"value", user_id}}})}}})}};
    auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, body.dump(),
                         "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 200);

    auto members = ts.scim_store->list_group_member_user_scim_ids(group_id).value();
    REQUIRE(members.size() == 1);
    CHECK(members[0] == user_id);
    CHECK(ts.auth_mgr.get_user_role("orderginny").value() == auth::Role::admin);
}

// ── #2127 review rework: cap-bypass via bogus removes (MEDIUM #2) ──────────
//
// Before the rework, the cap precheck computed `current_count - remove_
// count`, where `remove_count` was the REQUESTED remove count — never
// checked against who was actually a member. N bogus (non-member) removes
// bought N slots of arithmetic headroom for N real adds, netting +N past
// the cap. The rework checks the cap against the RESOLVED final set, which
// already reflects that a remove naming a non-member is a no-op.

TEST_CASE("Groups integration: PATCH with bogus removes cannot buy cap headroom for real "
         "adds (cap-bypass, MEDIUM finding #2, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][member-cap][cap-bypass]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(kBigGroupReadTimeoutSecs);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"BigGroup"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    // Seed exactly kMaxGroupMembers (5000) real, resolvable members directly
    // via the store (bypassing HTTP for setup speed).
    for (int i = 0; i < 5000; ++i) {
        auto res = ts.scim_store->create_resource("bypassuser" + std::to_string(i));
        REQUIRE(res.has_value());
        REQUIRE(ts.scim_store->add_group_member(group_id, res->scim_id));
    }
    REQUIRE(ts.scim_store->list_group_member_user_scim_ids(group_id).value().size() == 5000);

    auto real_add = ts.scim_store->create_resource("bypassuser-real-add");
    REQUIRE(real_add.has_value());

    // 10 bogus removes — ids that were NEVER a member of this group (never
    // even provisioned) — plus ONE real add. Net final size is 5001, one
    // over the cap. The old (broken) arithmetic would have computed
    // 5000 - 10 (assuming all 10 removes hit an actual member) + 1 = 4991,
    // comfortably under the cap — the exact bypass this closes.
    json remove_values = json::array();
    for (int i = 0; i < 10; ++i)
        remove_values.push_back("nonexistent-bogus-" + std::to_string(i));

    json body{{"Operations",
              json::array({{{"op", "remove"}, {"path", "members"}, {"value", remove_values}},
                          {{"op", "add"},
                           {"path", "members"},
                           {"value", json::array({{{"value", real_add->scim_id}}})}}})}};
    auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, body.dump(),
                         "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 400);

    // Group unchanged — still exactly the 5000 pre-existing members.
    CHECK(ts.scim_store->list_group_member_user_scim_ids(group_id).value().size() == 5000);
}

TEST_CASE("Groups integration: PATCH whose net final size stays within cap succeeds even "
         "when it names bogus removes (cap-bypass inverse, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][member-cap][cap-bypass]") {
    ScimIntegrationServer ts;
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto group_post = cli.Post("/scim/v2/Groups", hdr, R"({"displayName":"SmallGroup"})",
                               "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();

    auto add1 = create_scim_user_over_wire(cli, ts.token, "bypass_ok_1");
    auto add2 = create_scim_user_over_wire(cli, ts.token, "bypass_ok_2");

    json remove_values = json::array();
    for (int i = 0; i < 10; ++i)
        remove_values.push_back("nonexistent-bogus-" + std::to_string(i));

    json body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members"}, {"value", remove_values}},
                      {{"op", "add"},
                       {"path", "members"},
                       {"value", json::array({{{"value", add1}}, {{"value", add2}}})}}})}};
    auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, body.dump(),
                         "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 200);

    auto members = ts.scim_store->list_group_member_user_scim_ids(group_id).value();
    std::sort(members.begin(), members.end());
    std::vector<std::string> expected{add1, add2};
    std::sort(expected.begin(), expected.end());
    CHECK(members == expected);
}

// ── #2127 review rework: persist-500 must not leave a partial commit (#3) ──
//
// PUT and PATCH previously committed the rename (`update_group`) and the
// membership change (`set_group_members`/add/remove) as SEPARATE
// transactions — a failure partway through the membership write left a
// COMMITTED rename with stale/partial membership + roles. The atomic
// `replace_group_and_members` primitive is the fix: fault-inject a
// mid-transaction failure (a poison trigger on the real member id that gets
// re-inserted — `replace_group_and_members` deletes-then-reinserts the
// WHOLE final membership set, even an unchanged one) and assert NOTHING
// committed: displayName, membership, AND role all unchanged.

TEST_CASE("Groups integration: PATCH persist failure leaves displayName, membership, and "
         "roles UNCHANGED — no partial commit (MEDIUM finding #3, PR #2127)",
         "[pg][scim][routes][integration][groups][patch][persist-fail]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto member_id = create_scim_user_over_wire(cli, ts.token, "faultowen");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Yuzu-Admins"},
                      {"members", json::array({{{"value", member_id}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("faultowen").value() == auth::Role::admin);

    auto session_token = ts.auth_mgr.create_local_session_for_test("faultowen", auth::Role::admin,
                                                           /*mfa_verified=*/true);
    REQUIRE_FALSE(session_token.empty());

    // Poison the EXISTING member's real scim_id. ScimStore is now
    // Postgres-backed (ADR-0006, schema `scim_store`) — plant a PL/pgSQL
    // BEFORE-INSERT trigger over a second libpq connection to the SAME
    // database, instead of the SQLite RAISE(ABORT) idiom.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(ts.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult fn{PQexec(
            conn.get(), "CREATE OR REPLACE FUNCTION yuzu_test_poison_patch_persist() "
                       "RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'induced failure'; "
                       "END; $$ LANGUAGE plpgsql")};
        REQUIRE(fn.ok());
        std::string trigger_sql =
            "CREATE TRIGGER poison_patch_persist BEFORE INSERT ON "
            "scim_store.scim_group_members FOR EACH ROW WHEN (NEW.user_scim_id = '" +
            member_id + "') EXECUTE FUNCTION yuzu_test_poison_patch_persist()";
        yuzu::server::pg::PgResult trig{PQexec(conn.get(), trigger_sql.c_str())};
        REQUIRE(trig.ok());
    }

    json rename_body{{"Operations",
                      json::array({{{"op", "replace"},
                                    {"value", json{{"displayName", "Former-Admins"}}}}})}};
    auto res = cli.Patch(("/scim/v2/Groups/" + group_id).c_str(), hdr, rename_body.dump(),
                         "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 500);

    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    REQUIRE(get_res->status == 200);
    CHECK(json::parse(get_res->body)["displayName"].get<std::string>() == "Yuzu-Admins");

    auto members = ts.scim_store->list_group_member_user_scim_ids(group_id).value();
    REQUIRE(members.size() == 1);
    CHECK(members[0] == member_id);

    CHECK(ts.auth_mgr.get_user_role("faultowen").value() == auth::Role::admin);
    CHECK(ts.auth_mgr.validate_session(session_token, SessionTouch::kSlide).has_value());

    AuditQuery q;
    q.action = "scim.group.updated";
    q.target_id = group_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool found_failure = false;
    for (const auto& row : *rows)
        if (row.result == "failure")
            found_failure = true;
    CHECK(found_failure);
}

TEST_CASE("Groups integration: PUT persist failure leaves displayName, membership, and "
         "roles UNCHANGED — no partial commit (MEDIUM finding #3, PR #2127)",
         "[pg][scim][routes][integration][groups][put][persist-fail]") {
    ScimIntegrationServer ts(/*rate_per_second=*/100, /*admin_group=*/"Yuzu-Admins");
    ts.start();
    httplib::Client cli("127.0.0.1", ts.port);
    cli.set_connection_timeout(5);
    cli.set_read_timeout(5);
    httplib::Headers hdr{{"Authorization", "Bearer " + ts.token}};

    auto member_id = create_scim_user_over_wire(cli, ts.token, "faultpia");

    auto group_post =
        cli.Post("/scim/v2/Groups", hdr,
                 json{{"displayName", "Yuzu-Admins"},
                      {"members", json::array({{{"value", member_id}}})}}
                     .dump(),
                 "application/scim+json");
    REQUIRE(group_post);
    REQUIRE(group_post->status == 201);
    auto group_id = json::parse(group_post->body)["id"].get<std::string>();
    REQUIRE(ts.auth_mgr.get_user_role("faultpia").value() == auth::Role::admin);

    auto session_token = ts.auth_mgr.create_local_session_for_test("faultpia", auth::Role::admin,
                                                           /*mfa_verified=*/true);
    REQUIRE_FALSE(session_token.empty());

    // Poison the EXISTING member's real scim_id. ScimStore is now
    // Postgres-backed (ADR-0006, schema `scim_store`) — plant a PL/pgSQL
    // BEFORE-INSERT trigger over a second libpq connection to the SAME
    // database, instead of the SQLite RAISE(ABORT) idiom.
    {
        yuzu::server::pg::PgConn conn{PQconnectdb(ts.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult fn{PQexec(
            conn.get(), "CREATE OR REPLACE FUNCTION yuzu_test_poison_put_persist() "
                       "RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'induced failure'; "
                       "END; $$ LANGUAGE plpgsql")};
        REQUIRE(fn.ok());
        std::string trigger_sql =
            "CREATE TRIGGER poison_put_persist BEFORE INSERT ON "
            "scim_store.scim_group_members FOR EACH ROW WHEN (NEW.user_scim_id = '" +
            member_id + "') EXECUTE FUNCTION yuzu_test_poison_put_persist()";
        yuzu::server::pg::PgResult trig{PQexec(conn.get(), trigger_sql.c_str())};
        REQUIRE(trig.ok());
    }

    // PUT full-replace: rename, keep the SAME member (so the "intended"
    // membership, absent the fault, is unchanged).
    json put_body{{"displayName", "Former-Admins"},
                  {"members", json::array({{{"value", member_id}}})}};
    auto res = cli.Put(("/scim/v2/Groups/" + group_id).c_str(), hdr, put_body.dump(),
                       "application/scim+json");
    REQUIRE(res);
    CHECK(res->status == 500);

    auto get_res = cli.Get(("/scim/v2/Groups/" + group_id).c_str(), hdr);
    REQUIRE(get_res);
    REQUIRE(get_res->status == 200);
    CHECK(json::parse(get_res->body)["displayName"].get<std::string>() == "Yuzu-Admins");

    auto members = ts.scim_store->list_group_member_user_scim_ids(group_id).value();
    REQUIRE(members.size() == 1);
    CHECK(members[0] == member_id);

    CHECK(ts.auth_mgr.get_user_role("faultpia").value() == auth::Role::admin);
    CHECK(ts.auth_mgr.validate_session(session_token, SessionTouch::kSlide).has_value());

    AuditQuery q;
    q.action = "scim.group.updated";
    q.target_id = group_id;
    auto rows = ts.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool found_failure = false;
    for (const auto& row : *rows)
        if (row.result == "failure")
            found_failure = true;
    CHECK(found_failure);
}

// ── 2026-07-25 review HIGH #3 + Hermes MEDIUM: ROUTE-level fail-closed ──────
//
// The store-layer tests prove the reads return nullopt on failure. These prove
// the ROUTES act on it. Without them the route-level nullopt checks could be
// reverted and every other test in this file would still pass (Hermes pass 1,
// MEDIUM) — the fix would silently regress into the exact durable-membership-
// loss bug it was written to close.
//
// Fault injection is a REVERSIBLE rename rather than a DROP, so each test can
// assert both halves of the contract: the request fails closed with 503, AND
// the real membership is still intact afterwards.

namespace {

void hide_membership_table(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        conn.get(),
        "ALTER TABLE scim_store.scim_group_members RENAME TO scim_group_members_hidden")};
    REQUIRE(r.ok());
}

void restore_membership_table(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        conn.get(),
        "ALTER TABLE scim_store.scim_group_members_hidden RENAME TO scim_group_members")};
    REQUIRE(r.ok());
}

// Provision a user + a group containing them; returns {user_scim_id, group_id}.
std::pair<std::string, std::string>
seed_group_with_member(Fixture& f, const std::string& username, const std::string& group_name) {
    auto ur = f.post("/scim/v2/Users", {{"userName", username}});
    REQUIRE(ur);
    REQUIRE(ur->status == 201);
    auto user_id = json::parse(ur->body)["id"].get<std::string>();

    auto gr = f.post("/scim/v2/Groups",
                     {{"displayName", group_name},
                      {"members", json::array({json{{"value", user_id}}})}});
    REQUIRE(gr);
    REQUIRE(gr->status == 201);
    auto group_id = json::parse(gr->body)["id"].get<std::string>();
    return {user_id, group_id};
}

} // namespace

TEST_CASE("ScimRoutes: PATCH Groups fails closed and preserves membership when the membership "
          "read is unavailable",
          "[pg][scim][routes][failclosed]") {
    Fixture f;
    auto [user_id, group_id] = seed_group_with_member(f, "patchfc", "PatchFailClosed");

    hide_membership_table(f.auth_db.dsn());

    // The fold would otherwise start from an empty set and COMMIT it,
    // wiping the real membership.
    auto res = f.patch("/scim/v2/Groups/" + group_id,
                       {{"Operations",
                         json::array({json{{"op", "add"},
                                           {"path", "members"},
                                           {"value", json::array({json{{"value", "ghost"}}})}}})}});
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");

    restore_membership_table(f.auth_db.dsn());

    auto members = f.scim_store->list_group_member_user_scim_ids(group_id);
    REQUIRE(members.has_value());
    REQUIRE(members->size() == 1);
    CHECK((*members)[0] == user_id); // untouched
}

TEST_CASE("ScimRoutes: PUT Groups fails closed when the membership snapshot is unavailable",
          "[pg][scim][routes][failclosed]") {
    Fixture f;
    auto [user_id, group_id] = seed_group_with_member(f, "putfc", "PutFailClosed");

    hide_membership_table(f.auth_db.dsn());

    auto res = f.put("/scim/v2/Groups/" + group_id,
                     {{"displayName", "PutFailClosedRenamed"}, {"members", json::array()}});
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2"); // #6835: the contract on every 503

    restore_membership_table(f.auth_db.dsn());

    // Neither the rename nor the membership replace was applied.
    auto grp = f.scim_store->get_group_by_id(group_id);
    REQUIRE(grp.has_value());
    CHECK(grp->display_name == "PutFailClosed");
    auto members = f.scim_store->list_group_member_user_scim_ids(group_id);
    REQUIRE(members.has_value());
    CHECK(members->size() == 1);
}

TEST_CASE("ScimRoutes: DELETE Groups fails closed when the membership snapshot is unavailable",
          "[pg][scim][routes][failclosed]") {
    Fixture f;
    auto [user_id, group_id] = seed_group_with_member(f, "delfc", "DeleteFailClosed");

    hide_membership_table(f.auth_db.dsn());

    // Deleting without the snapshot would leave former members holding a role
    // this group conferred, with no group left to justify it.
    auto res = f.del("/scim/v2/Groups/" + group_id);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");

    restore_membership_table(f.auth_db.dsn());
    CHECK(f.scim_store->get_group_by_id(group_id).has_value()); // still there
}

TEST_CASE("ScimRoutes: GET Groups fails closed rather than rendering an empty members[]",
          "[pg][scim][routes][failclosed]") {
    Fixture f;
    auto [user_id, group_id] = seed_group_with_member(f, "getfc", "GetFailClosed");

    hide_membership_table(f.auth_db.dsn());

    // A 200 with `members: []` would tell the IdP the group is empty, and a
    // reconciling connector could then "restore" that emptiness.
    auto single = f.get("/scim/v2/Groups/" + group_id);
    REQUIRE(single);
    CHECK(single->status == 503);
    CHECK(single->get_header_value("Retry-After") == "2");
    auto listed = f.get("/scim/v2/Groups");
    REQUIRE(listed);
    CHECK(listed->status == 503);
    CHECK(listed->get_header_value("Retry-After") == "2");

    restore_membership_table(f.auth_db.dsn());
}

#endif // YUZU_SCIM_TSAN_BUILD

// ═════════════════════════════════════════════════════════════════════════════════════════════
// #4966: the last-Administrator guard on every SCIM site that deactivates or demotes an account
// ═════════════════════════════════════════════════════════════════════════════════════════════
//
// SCIM only ever owns role='user' accounts, and `deprovision_role_ok` 404s any column admin BEFORE
// the guard runs. The refusal therefore fires on the GRANT floor: a role='user' SCIM account that
// is the fleet's only authenticatable Administrator grant holder, under RBAC ON. (The column floor
// is reachable from SCIM only through the group-derived demotion in `recompute_scim_user_role`.)

namespace {

constexpr const char* kRefusedAction = "scim.user.last_administrator_refused";

json deactivate_ops() {
    return json{{"Operations", json::array({{{"op", "replace"}, {"value", {{"active", false}}}}})}};
}

/// The captured spdlog text ends each line with the sink's platform EOL ("\r\n" on Windows). The
/// CWE-117 checks look for an INJECTED carriage return, so drop that terminator first. It erases
/// the '\r' of EVERY "\r\n" pair, an injected pair included: an injected CRLF pair is covered by
/// the LF checks, and the '\r' checks only see a lone injected '\r'.
std::string without_sink_crlf(std::string text) {
    for (std::size_t pos = 0; (pos = text.find("\r\n", pos)) != std::string::npos;) {
        text.erase(pos, 1);
    }
    return text;
}

/// RBAC ON with `name` as the SOLE authenticatable Administrator grant holder.
void make_sole_grant_holder(Fixture& f, const std::string& name) {
    REQUIRE(f.rbac_guard->assign_role({"user", name, "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->set_rbac_enabled(true).has_value());
}

double scim_refused(Fixture& f) {
    return f.metrics
        .counter("yuzu_server_rbac_last_admin_guard_refused_total", {{"transport", "scim"}})
        .value();
}

/// The analytics events of one type (the severity channel the critical escalations use).
std::vector<AnalyticsEvent> events_of(Fixture& f, const std::string& type) {
    auto all = f.analytics_store->query_recent(100);
    REQUIRE(all.has_value());
    std::vector<AnalyticsEvent> out;
    for (const auto& e : *all)
        if (e.event_type == type)
            out.push_back(e);
    return out;
}

/// `yuzu_server_rbac_lifecycle_store_failure_total{op}` and
/// `yuzu_scim_compensation_failed_total{outcome}` as the SCIM tests observe them.
double lifecycle_failures(Fixture& f, const char* op) {
    return f.metrics.counter("yuzu_server_rbac_lifecycle_store_failure_total", {{"op", op}})
        .value();
}
double compensation_failed(Fixture& f, const char* outcome) {
    return f.metrics.counter("yuzu_scim_compensation_failed_total", {{"outcome", outcome}})
        .value();
}

json activate_ops() {
    return json{{"Operations", json::array({{{"op", "replace"}, {"value", {{"active", true}}}}})}};
}

} // namespace

TEST_CASE("ScimRoutes: deprovisioning the fleet's last Administrator grant holder is refused "
          "EARLY with 409/mutability on PATCH, PUT and DELETE, nothing revoked (#4966)",
          "[pg][scim][routes][lastadmin]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ada"}})->body);
    const auto id = created["id"].get<std::string>();
    auto token = f.token_store->create_token("t-ada", "ada");
    REQUIRE(token.has_value());
    make_sole_grant_holder(f, "ada");

    std::unique_ptr<httplib::Response> res;
    SECTION("PATCH active:false") {
        res = f.patch("/scim/v2/Users/" + id, deactivate_ops());
    }
    SECTION("PUT active:false") {
        res = f.put("/scim/v2/Users/" + id, {{"userName", "ada"}, {"active", false}});
    }
    SECTION("DELETE") {
        res = f.del("/scim/v2/Users/" + id);
    }
    REQUIRE(res);
    CHECK(res->status == 409);
    const auto body = json::parse(res->body);
    CHECK(body["scimType"] == "mutability");
    CHECK(body["status"] == "409");
    CHECK(body["detail"].get<std::string>().find("last administrator") != std::string::npos);
    // The early refusal states no credential sentence, because none was revoked.
    CHECK(body["detail"].get<std::string>().find("revoked") == std::string::npos);

    // Nothing changed: the account, the mapping and the credentials are all intact.
    CHECK(f.auth_mgr.get_user_role("ada").has_value());
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK(resource->active);
    CHECK(f.token_store->validate_token(*token).has_value());

    const auto rows = audit_rows(f, kRefusedAction, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "denied"); // vocabulary: a policy refusal, like provenance_denied
    CHECK(rows[0].detail.find("early_refusal=true") != std::string::npos);
    CHECK(rows[0].detail.find("credentials_revoked_before_refusal=false") != std::string::npos);
    // What the refusal LEFT in place: the person's token is still live and no session was touched.
    CHECK(rows[0].detail.find("live_api_tokens_slug=1") != std::string::npos);
    // The count is the username's own tokens only: a 0 must never read as "nothing live".
    CHECK(rows[0].detail.find("linked_principals_not_walked=true") != std::string::npos);
    CHECK(rows[0].detail.find("sessions_not_revoked=true") != std::string::npos);
    CHECK(audit_rows(f, "scim.user.deactivated", id).empty());
    CHECK(audit_rows(f, "scim.user.deleted", id).empty());
    CHECK(scim_refused(f) == 1.0);
    // A terminated person whose account and credentials stay live is escalated, not only a 409.
    const auto crit = events_of(f, kRefusedAction);
    REQUIRE(crit.size() == 1);
    CHECK(crit[0].severity == Severity::kCritical);
}

TEST_CASE("ScimRoutes: a repeated refusal is audited and counted EVERY time (#4966)",
          "[pg][scim][routes][lastadmin][retry]") {
    // An IdP retries a 409, and a 409 does not prove it ever stops. Only the LOG line is
    // throttled (refusal_log_throttle.hpp, unit-tested below); the evidence never is.
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "bea"}})->body);
    const auto id = created["id"].get<std::string>();
    make_sole_grant_holder(f, "bea");

    for (int i = 0; i < 3; ++i) {
        auto res = f.patch("/scim/v2/Users/" + id, deactivate_ops());
        REQUIRE(res);
        CHECK(res->status == 409);
    }
    CHECK(audit_rows(f, kRefusedAction, id).size() == 3);
    CHECK(scim_refused(f) == 3.0);
    CHECK(events_of(f, kRefusedAction).size() == 3); // the critical event is never throttled
    CHECK(f.auth_mgr.get_user_role("bea").has_value());
}

TEST_CASE("ScimRoutes: the grant floor applies under RBAC ON only; under RBAC OFF the same "
          "deprovision proceeds (#4966)",
          "[pg][scim][routes][lastadmin][regime]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "cleo"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.rbac_guard->assign_role({"user", "cleo", "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->set_rbac_enabled(false).has_value());

    auto res = f.patch("/scim/v2/Users/" + id, deactivate_ops());
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("cleo").has_value());
    CHECK(scim_refused(f) == 0.0);
}

TEST_CASE("ScimRoutes: a LATE refusal (state changed after the early check) says the linked "
          "credentials were revoked and the account remains active (#4966)",
          "[pg][scim][routes][lastadmin][late]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "dara"}})->body);
    const auto id = created["id"].get<std::string>();
    // A second authenticatable grant holder makes the early check pass.
    REQUIRE(f.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));
    REQUIRE(f.rbac_guard->assign_role({"user", "dara", "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->assign_role({"user", "carol", "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->set_rbac_enabled(true).has_value());
    auto token = f.token_store->create_token("t-dara", "dara");
    REQUIRE(token.has_value());

    std::unique_ptr<httplib::Response> res;
    std::string audit_action;
    {
        yuzu::test::PrincipalLockGate gate(f.auth_db.pool(), "dara");
        // Declared AFTER the gate: destroyed first, releases the gate, then joins (RAII).
        yuzu::test::Workers workers([&] { gate.release(); });
        SECTION("PATCH active:false") {
            audit_action = "scim.user.deactivated";
            workers.add([&] { res = f.patch("/scim/v2/Users/" + id, deactivate_ops()); });
        }
        SECTION("DELETE") {
            audit_action = "scim.user.deleted";
            workers.add([&] { res = f.del("/scim/v2/Users/" + id); });
        }
        REQUIRE(gate.wait_until_contended());
        // The other holder loses the grant (allowed: dara remains), so dara is now the last.
        REQUIRE(f.rbac_guard->unassign_role("user", "carol", "Administrator").has_value());
        gate.release();
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 409);
    const auto body = json::parse(res->body);
    CHECK(body["scimType"] == "mutability");
    const auto detail = body["detail"].get<std::string>();
    CHECK(detail.find("revoked before the refusal") != std::string::npos);
    CHECK(detail.find("remains active") != std::string::npos);

    // The sentence matches the recorded state: credentials gone, account and mapping intact.
    CHECK_FALSE(f.token_store->validate_token(*token).has_value());
    CHECK(f.auth_mgr.get_user_role("dara").has_value());
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK(resource->active);

    const auto rows = audit_rows(f, kRefusedAction, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("early_refusal=false") != std::string::npos);
    CHECK(rows[0].detail.find("credentials_revoked_before_refusal=true") != std::string::npos);
    CHECK(rows[0].detail.find("api_tokens_revoked=1") != std::string::npos);
    CHECK(rows[0].detail.find("attempted_action=" + audit_action) != std::string::npos);
    // `partial`, not `denied`: the credentials WERE revoked before the guard refused (the early
    // refusal above stays `denied`, nothing was revoked).
    CHECK(rows[0].result == "partial");
    CHECK(rows[0].detail.find("live_api_tokens_slug=0") != std::string::npos); // revoked
    CHECK(rows[0].detail.find("identity_links_unchanged=true") != std::string::npos);
    CHECK(audit_rows(f, audit_action, id).empty()); // no success row for a refused termination
    CHECK(scim_refused(f) == 1.0);
    const auto crit = events_of(f, kRefusedAction); // the LATE refusal is escalated too
    REQUIRE(crit.size() == 1);
    CHECK(crit[0].severity == Severity::kCritical);
}

TEST_CASE("ScimRoutes: POST active:false is a REQUESTED deactivation, guarded and typed 409 "
          "(#4966)",
          "[pg][scim][routes][lastadmin][post_inactive]") {
    Fixture f;
    REQUIRE(f.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));
    REQUIRE(f.rbac_guard->assign_role({"user", "carol", "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->set_rbac_enabled(true).has_value());

    std::unique_ptr<httplib::Response> res;
    {
        // Park the new account's credential revoke; while it waits the account is granted the
        // fleet's only Administrator (carol loses hers), so the guard refuses what the early
        // check let through.
        yuzu::test::PrincipalLockGate gate(f.auth_db.pool(), "pia");
        yuzu::test::Workers workers([&] { gate.release(); });
        workers.add([&] {
            res = f.post("/scim/v2/Users", {{"userName", "pia"}, {"active", false}});
        });
        REQUIRE(gate.wait_until_contended());
        REQUIRE(f.rbac_guard->assign_role({"user", "pia", "Administrator"}).has_value());
        REQUIRE(f.rbac_guard->unassign_role("user", "carol", "Administrator").has_value());
        gate.release();
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(json::parse(res->body)["scimType"] == "mutability");
    // The account stays ACTIVE and mapped (it is the last counted administrator, so no undo can
    // remove it): documented non-convergence, an operator resolves it.
    CHECK(f.auth_mgr.get_user_role("pia").has_value());
    CHECK(f.scim_store->get_by_username("pia").has_value());
    CHECK(scim_refused(f) == 1.0);
}

TEST_CASE("ScimRoutes: a group-derived DEMOTION of the last active administrator account is "
          "refused, recorded as its own audit action, and the role is unchanged (#4966)",
          "[pg][scim][routes][lastadmin][groups]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "gil"}})->body);
    const auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}})->body);
    const auto group_id = group["id"].get<std::string>();

    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, add_body)->status == 200);
    REQUIRE(f.auth_mgr.get_user_role("gil").value() == auth::Role::admin);
    // gil is now the ONLY active admin account.
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated);

    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    auto res = f.patch("/scim/v2/Groups/" + group_id, remove_body);
    REQUIRE(res);
    CHECK(res->status == 200); // the Group op itself succeeded; the demotion side effect did not

    CHECK(f.auth_mgr.get_user_role("gil").value() == auth::Role::admin);
    const auto rows = audit_rows(f, kRefusedAction, user_id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("attempted_action=scim.user.role_changed") != std::string::npos);
    CHECK(rows[0].detail.find("role_unchanged=true") != std::string::npos);
    CHECK(scim_refused(f) == 1.0);
    // Distinguishable from a store fault: no generic role-change failure row, no failure counter.
    for (const auto& r : audit_rows(f, "scim.user.role_changed", user_id))
        CHECK(r.result != "failure");
    CHECK(f.metrics.counter("yuzu_scim_role_change_failures_total").value() == 0.0);
}

TEST_CASE("ScimRoutes: revive refuses an elevated TOMBSTONE before reactivating it (#4966)",
          "[pg][scim][routes][lastadmin][precheck]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "hal"}})->body);
    const auto old_id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.update_role("hal", auth::Role::admin));
    REQUIRE(f.auth_mgr.remove_user("hal")); // tombstoned at role 'admin' (spare_admin remains)
    REQUIRE(f.scim_store->delete_by_scim_id(old_id).has_value());
    // The tombstone's role is readable although the row is inactive.
    REQUIRE(f.auth_db->get_role_including_inactive("hal").value() == auth::Role::admin);

    auto res = f.post("/scim/v2/Users", {{"userName", "hal"}});
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK_FALSE(f.auth_mgr.get_user_role("hal").has_value()); // never reactivated
    CHECK_FALSE(f.scim_store->get_by_username("hal").has_value());
    const auto rows = audit_rows(f, "scim.user.provenance_denied", "hal");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.find("tombstone role is not 'user'") != std::string::npos);
}

TEST_CASE("ScimRoutes: provisioning refuses a username that already holds an Administrator "
          "grant, for both fresh create and revive (#4966)",
          "[pg][scim][routes][lastadmin][precheck]") {
    Fixture f;
    SECTION("fresh create") {
        REQUIRE(f.rbac_guard->assign_role({"user", "ivo", "Administrator"}).has_value());
        auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}});
        REQUIRE(res);
        CHECK(res->status == 404);
        // Nothing was created: no auth row, no provenance, no mapping.
        CHECK_FALSE(f.auth_db->get_provisioning_source("ivo").has_value());
        CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
    }
    SECTION("revive") {
        auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivo"}})->body);
        REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
        REQUIRE(f.rbac_guard->assign_role({"user", "ivo", "Administrator"}).has_value());
        auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}});
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value()); // still a tombstone
        CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
    }
    const auto rows = audit_rows(f, "scim.user.provenance_denied", "ivo");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail == "username holds an Administrator grant");
}

TEST_CASE("ScimRoutes: a compensation the guard refuses is a 500 that leaves the account "
          "active, with a failure audit row, a critical event and the refusal counter (#4966)",
          "[pg][scim][routes][lastadmin][compensation]") {
    Fixture f;
    REQUIRE(f.auth_mgr.upsert_user("carol", "carolpassword1", auth::Role::user));
    REQUIRE(f.rbac_guard->assign_role({"user", "carol", "Administrator"}).has_value());
    REQUIRE(f.rbac_guard->set_rbac_enabled(true).has_value());

    std::unique_ptr<httplib::Response> res;
    {
        // Park the mapping write on the externalId unique index. While it waits the freshly
        // created account is granted the fleet's only Administrator, so when the collision then
        // fails the write the undo of the account creation is refused by the guard.
        yuzu::test::UncommittedScimRowGate gate(f.auth_db.pool(), "ext-collide");
        // Unwinding rolls the gate back (the request's insert then succeeds) before joining.
        yuzu::test::Workers workers([&] { gate.rollback(); });
        workers.add([&] {
            res = f.post("/scim/v2/Users", {{"userName", "jo"}, {"externalId", "ext-collide"}});
        });
        REQUIRE(gate.wait_until_contended());
        REQUIRE(f.rbac_guard->assign_role({"user", "jo", "Administrator"}).has_value());
        REQUIRE(f.rbac_guard->unassign_role("user", "carol", "Administrator").has_value());
        gate.commit();
        workers.join_all();
    }
    REQUIRE(res);
    // Not the 409 uniqueness the IdP could act on: the undo did not happen, so a retryable 500.
    CHECK(res->status == 500);
    CHECK(f.auth_mgr.get_user_role("jo").has_value()); // left ACTIVE
    // A refused undo is NOT an IdP removal attempt: it has its own counter and does not feed the
    // refusal counter.
    CHECK(scim_refused(f) == 0.0);
    CHECK(compensation_failed(f, "guard_refused_last_administrator") == 1.0);
    CHECK(compensation_failed(f, "store_failure") == 0.0);

    const auto rows = audit_rows(f, "scim.user.compensation_failed", "jo");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.find("guard_refused_last_administrator") != std::string::npos);

    auto events = f.analytics_store->query_recent(20);
    REQUIRE(events.has_value());
    bool found = false;
    for (const auto& e : *events) {
        if (e.event_type == "scim.user.compensation_failed") {
            CHECK(e.severity == Severity::kCritical);
            found = true;
        }
    }
    CHECK(found);
}

TEST_CASE("ScimRoutes: a revive that loses the externalId race undoes its reactivation and "
          "answers 409",
          "[pg][scim][routes][compensation][revive]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivo"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("ivo").has_value()); // a tombstone
    const auto token = f.token_store->create_token("survivor", "ivo");
    REQUIRE(token.has_value());
    REQUIRE(f.token_store->validate_token(*token).has_value());

    std::unique_ptr<httplib::Response> res;
    {
        // The holder is uncommitted, so the pre-check cannot see it: the revoke and the
        // reactivation run, then the mapping write parks on the externalId unique index and
        // fails when the holder commits.
        yuzu::test::UncommittedScimRowGate gate(f.auth_db.pool(), "ext-revive-race");
        yuzu::test::Workers workers([&] { gate.rollback(); });
        workers.add([&] {
            res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-revive-race"}});
        });
        REQUIRE(gate.wait_until_contended());
        gate.commit();
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(json::parse(res->body)["scimType"] == "uniqueness");
    // The reactivation is undone: the account is down and unmapped, as before the request.
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
    CHECK(compensation_failed(f, "guard_refused_last_administrator") == 0.0);
    CHECK(compensation_failed(f, "store_failure") == 0.0);
    CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
    const auto denied = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(denied.empty());
    CHECK(denied.back().result == "denied");
    CHECK(denied.back().detail.find("externalId already mapped") != std::string::npos);
    // The revive and its revoke ran before the mapping write failed (the pre-check, which would
    // revoke nothing, did not answer): the row names the revoke and the token is dead.
    CHECK(denied.back().detail.find("credentials_revoked=true api_tokens_revoked=1 "
                                    "sessions_revoked=0 principals=1 revoked_principals=ivo") !=
          std::string::npos);
    CHECK_FALSE(f.token_store->validate_token(*token).has_value());

    // The IdP's retry meets the pre-check 409 with nothing to undo.
    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-revive-race"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
}

TEST_CASE("ScimRoutes: concurrent creates for one userName are handled one at a time",
          "[pg][scim][routes][revive][race]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "lena"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("lena").has_value()); // a tombstone

    std::unique_ptr<httplib::Response> first;
    std::unique_ptr<httplib::Response> second;
    std::atomic<bool> second_done{false};
    {
        // The first request revives the account and parks inside the mapping write (an
        // uncommitted holder of its externalId). The second names the same userName. Handled
        // concurrently it would pass the mapping check while the first is parked and end in the
        // create_resource conflict branch; handled one at a time it meets the first's mapping at
        // the mapping check. The answer's audit detail tells the two paths apart.
        yuzu::test::UncommittedScimRowGate gate(f.auth_db.pool(), "ext-serial");
        yuzu::test::Workers workers([&] { gate.rollback(); });
        workers.add([&] {
            first = f.post("/scim/v2/Users", {{"userName", "lena"}, {"externalId", "ext-serial"}});
        });
        REQUIRE(gate.wait_until_contended());
        workers.add([&] {
            second = f.post("/scim/v2/Users", {{"userName", "lena"}});
            second_done.store(true);
        });
        // Give the second request time to reach the lock (or, without it, the mapping check).
        std::this_thread::sleep_for(std::chrono::milliseconds(400));
        // Still waiting for its turn while the first is parked. A late second thread cannot
        // finish early, so this holds on a loaded box; only a lock regression fails it.
        CHECK_FALSE(second_done.load());
        gate.rollback();
        workers.join_all();
    }
    REQUIRE(first);
    REQUIRE(second);
    CHECK(first->status == 201);
    CHECK(second->status == 409);

    int denied_rows = 0;
    for (const auto& row : audit_rows(f, "scim.user.provisioned", "lena")) {
        if (row.result != "denied")
            continue;
        ++denied_rows;
        CHECK(row.detail == "userName already exists");
    }
    CHECK(denied_rows == 1);
    CHECK(audit_rows(f, "scim.user.compensation_failed", "lena").empty());

    // The winner's account is active and mapped: nothing undid it.
    REQUIRE(f.auth_mgr.get_user_role("lena").has_value());
    int total = -1;
    const auto page = f.scim_store->list(1, 100, total);
    CHECK(total == 1);
    REQUIRE_FALSE(page.empty());
    CHECK(page.front().active);
}

TEST_CASE("ScimRoutes: a create that waits too long for its userName's turn answers 503 and "
          "changes nothing",
          "[pg][scim][routes][revive][race]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "mara"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("mara").has_value()); // a tombstone

    std::unique_ptr<httplib::Response> first;
    std::unique_ptr<httplib::Response> second;
    {
        // The first request holds the userName's turn while it is parked in the mapping write.
        // The second outwaits the bound and is refused before it touches any state.
        yuzu::test::UncommittedScimRowGate gate(f.auth_db.pool(), "ext-timeout");
        yuzu::test::Workers workers([&] { gate.rollback(); });
        workers.add([&] {
            first = f.post("/scim/v2/Users", {{"userName", "mara"}, {"externalId", "ext-timeout"}});
        });
        REQUIRE(gate.wait_until_contended());
        std::atomic<bool> second_done{false};
        workers.add([&] {
            second = f.post("/scim/v2/Users", {{"userName", "mara"}});
            second_done.store(true);
        });
        // Release the first request only after the second has answered, whatever the box's load:
        // a fixed sleep would let a late-scheduled second request outlive the gate.
        for (int i = 0; i < 300 && !second_done.load(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        REQUIRE(second_done.load());
        gate.rollback();
        workers.join_all();
    }
    REQUIRE(first);
    REQUIRE(second);
    CHECK(second->status == 503);
    CHECK(second->get_header_value("Retry-After") == "2");
    int failure_rows = 0;
    for (const auto& row : audit_rows(f, "scim.user.provisioned", "mara")) {
        if (row.result != "failure")
            continue;
        ++failure_rows;
        CHECK(row.detail == "create serialisation timeout; nothing changed");
    }
    CHECK(failure_rows == 1);
    // The first request was not disturbed: it maps an active account.
    CHECK(first->status == 201);
    REQUIRE(f.auth_mgr.get_user_role("mara").has_value());
}

TEST_CASE("ScimRoutes: the externalId pre-check deactivates an account left active with no mapping",
          "[pg][scim][routes][compensation][revive]") {
    Fixture f;
    // A holder of the externalId, and a tombstone for the userName that asks for it.
    REQUIRE(f.post("/scim/v2/Users", {{"userName", "xavi"}, {"externalId", "ext-heal"}})->status ==
            201);
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivo"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("ivo").has_value());

    SECTION("an inactive tombstone is left alone") {
        const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
        CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
        const auto denied = audit_rows(f, "scim.user.provisioned", "ivo");
        REQUIRE_FALSE(denied.empty());
        CHECK(denied.back().detail.find("unmapped active account deactivated") ==
              std::string::npos);
        // An inactive tombstone gets no first revoke (the account was never reactivated): the
        // row names none. The sweep that follows finds nothing to revoke and adds nothing.
        CHECK(denied.back().detail.find("credentials_revoked") == std::string::npos);
    }
    SECTION("an active unmapped account is deactivated by the refusal") {
        // The state an earlier revive leaves when its undo is refused or its mapping read faults.
        REQUIRE(f.auth_mgr.reactivate_user("ivo"));
        REQUIRE(f.auth_mgr.get_user_role("ivo").has_value());
        REQUIRE_FALSE(f.scim_store->get_by_username("ivo").has_value());
        // A token minted while the account was active: a plain human token authenticates with
        // no active-account check, so the deactivation must revoke it.
        const auto token = f.token_store->create_token("survivor", "ivo");
        REQUIRE(token.has_value());
        REQUIRE(f.token_store->validate_token(*token).has_value());

        const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK(json::parse(res->body)["scimType"] == "uniqueness");
        CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
        CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
        CHECK(compensation_failed(f, "guard_refused_last_administrator") == 0.0);
        CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
        const auto denied = audit_rows(f, "scim.user.provisioned", "ivo");
        REQUIRE_FALSE(denied.empty());
        CHECK(denied.back().result == "denied");
        CHECK(denied.back().detail.find("unmapped active account deactivated") !=
              std::string::npos);
        CHECK(denied.back().detail.find("credentials_revoked=true api_tokens_revoked=1 "
                                        "sessions_revoked=0 principals=1 revoked_principals=ivo") !=
              std::string::npos);
        CHECK_FALSE(f.token_store->validate_token(*token).has_value());

        // A repeat finds the account already down and changes nothing.
        const auto again = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        REQUIRE(again);
        CHECK(again->status == 409);
        CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
        // The repeat finds the account down and writes no heal suffix: only the first request's
        // row carries it.
        std::size_t healed_rows = 0;
        for (const auto& row : audit_rows(f, "scim.user.provisioned", "ivo"))
            if (row.detail.find("unmapped active account deactivated") != std::string::npos)
                ++healed_rows;
        CHECK(healed_rows == 1);
    }
    SECTION("a credential revoke that does not persist leaves the account active and answers 500") {
        f.use_session_store();
        REQUIRE(f.auth_mgr.reactivate_user("ivo"));
        REQUIRE_FALSE(
            f.auth_mgr.create_local_session_for_test("ivo", auth::Role::user, true).empty());
        const auto token = f.token_store->create_token("survivor", "ivo");
        REQUIRE(token.has_value());

        f.wipe_fault.arm();
        const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        f.wipe_fault.repair();
        REQUIRE(res);
        CHECK(res->status == 500);
        // Fail closed before the undo: the account is still up for the retry, and the token
        // leg (independent of the failed session leg) is already revoked.
        CHECK(f.auth_mgr.get_user_role("ivo").has_value());
        CHECK_FALSE(f.token_store->validate_token(*token).has_value());
        const auto failed = audit_rows(f, "scim.user.provisioned", "ivo");
        REQUIRE_FALSE(failed.empty());
        CHECK(failed.back().result == "failure");
        CHECK(failed.back().detail.find("sessions_db_error=true") != std::string::npos);

        // The retry, with the store answering, converges.
        const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        REQUIRE(retry);
        CHECK(retry->status == 409);
        CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    }
}

namespace {

/// Live (not revoked) API tokens of `principal`, read straight from the table so the answer does
/// not pass through the token store's validation cache.
int live_token_rows(Fixture& f, const std::string& principal) {
    auto lease = f.auth_db.pool().acquire();
    REQUIRE(lease);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
        lease.get(),
        "SELECT 1 FROM api_token_store.api_tokens WHERE principal_id = $1 AND revoked = FALSE",
        std::vector<std::string>{principal});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    return PQntuples(r.get());
}

/// The state the externalId pre-check heals: `ivo` is a SCIM tombstone that something left
/// ACTIVE and unmapped, and `xavi` holds the externalId the POST asks for.
void make_unmapped_active_account(Fixture& f) {
    REQUIRE(f.post("/scim/v2/Users", {{"userName", "xavi"}, {"externalId", "ext-heal"}})->status ==
            201);
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ivo"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE(f.auth_mgr.reactivate_user("ivo"));
    REQUIRE_FALSE(f.scim_store->get_by_username("ivo").has_value());
}

/// A ONE-SHOT fault on the `scim_store.scim_resources` read: the real table is renamed aside and a
/// view of the old name reads it through a function that raises on exactly the `nth` read since
/// `arm()` and answers every other read from the real rows (a SET-RETURNING function in a FROM
/// clause runs once per query). A view is read-only, so a case using it must fail before any
/// write to the table. RAII, like `SamlLinkNthReadFault`.
class ScimResourcesNthReadFault : public yuzu::test::SqlFault {
public:
    ScimResourcesNthReadFault(yuzu::server::pg::PgPool& pool, int nth)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_real; "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_resources_read_seq; "
                   "CREATE SEQUENCE public.yuzu_test_resources_read_seq; "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_resources() "
                   "RETURNS SETOF scim_store.scim_resources_real LANGUAGE plpgsql AS $b$ BEGIN "
                   "IF nextval('public.yuzu_test_resources_read_seq') = " +
                       std::to_string(nth) +
                       " THEN RAISE EXCEPTION 'yuzu_test_resources_read'; END IF; "
                       "RETURN QUERY SELECT * FROM scim_store.scim_resources_real; END $b$$f$; "
                       "EXECUTE $f$CREATE VIEW scim_store.scim_resources AS "
                       "SELECT * FROM public.yuzu_test_resources()$f$; "
                       "END $do$",
                   "DO $do$ BEGIN "
                   "DROP VIEW IF EXISTS scim_store.scim_resources; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_resources(); "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_resources_read_seq; "
                   "IF to_regclass('scim_store.scim_resources_real') IS NOT NULL THEN "
                   "ALTER TABLE scim_store.scim_resources_real RENAME TO scim_resources; "
                   "END IF; END $do$") {}
};

/// Step 2: the `auth.users.provisioning_source` column moved aside, so
/// `AuthDB::get_provisioning_source` fails while `get_user` (role) still answers.
class ProvisioningSourceFault : public yuzu::test::SqlFault {
public:
    explicit ProvisioningSourceFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool,
                   "ALTER TABLE auth.users RENAME COLUMN provisioning_source TO prov_src_gone",
                   "ALTER TABLE auth.users RENAME COLUMN prov_src_gone TO provisioning_source") {}
};

} // namespace

TEST_CASE("ScimRoutes: the externalId pre-check answers 500 when its undo does not complete",
          "[pg][scim][routes][compensation][revive]") {
    Fixture f;
    f.use_session_store();
    make_unmapped_active_account(f);
    // Fires when the deactivation commits, so the credential revoke before it persists and only
    // the post-deactivation session wipe inside the guarded undo faults.
    yuzu::test::SessionWipeFaultAfterDeactivation fault{f.auth_db.pool()};
    fault.arm();

    const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    fault.repair();
    REQUIRE(res);
    // Not the 409 the IdP could act on: the undo did not complete, so a retryable 500.
    CHECK(res->status == 500);
    CHECK(compensation_failed(f, "deactivated_but_session_wipe_failed") == 1.0);
    const auto comp = audit_rows(f, "scim.user.compensation_failed", "ivo");
    REQUIRE(comp.size() == 1);
    CHECK(comp[0].detail.find("reason=revive_precheck_unmapped_active") != std::string::npos);
    const auto rows = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "failure");
    CHECK(rows.back().detail.find("externalId held by another resource; undo did not complete; "
                                  "see scim.user.compensation_failed") != std::string::npos);
    // The credentials were revoked before the undo, and the row says so.
    CHECK(rows.back().detail.find("credentials_revoked=true") != std::string::npos);

    // The deactivation had committed, so the retry meets a down account and converges.
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
}

TEST_CASE(
    "ScimRoutes: the externalId pre-check answers a retryable 503 and changes nothing when it "
    "cannot read whether the account is active",
    "[pg][scim][routes][compensation][revive][store-error]") {
    Fixture f;
    make_unmapped_active_account(f);
    const auto survivor = f.token_store->create_token("survivor", "ivo");
    REQUIRE(survivor.has_value());
    REQUIRE(live_token_rows(f, "ivo") == 1);
    const double role_before =
        f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "role"}}).value();
    const double provenance_before =
        f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "provenance"}})
            .value();
    std::unique_ptr<httplib::Response> res;
    {
        yuzu::test::IsActiveColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        fault.repair();
    }
    REQUIRE(res);
    // A 409 would end the IdP's retries with the account still active. Nothing is undone, swept or
    // revoked on a guess, and no denial is written.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 1); // nothing swept on a guess
    CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
    const auto rows = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "failure");
    CHECK(rows.back().detail.find("store_unavailable: account state check") != std::string::npos);
    CHECK(rows.back().detail.find("unmapped active account deactivated") == std::string::npos);
    CHECK(
        f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "role"}}).value() ==
        role_before + 1);
    CHECK(f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "provenance"}})
              .value() == provenance_before);

    // Once the store answers, the retry heals the account and answers the 409.
    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 0);
}

TEST_CASE("ScimRoutes: a create answers a retryable 503 and changes nothing when the "
          "provisioning source cannot be read",
          "[pg][scim][routes][compensation][revive][store-error]") {
    Fixture f;
    make_unmapped_active_account(f);
    const auto survivor = f.token_store->create_token("survivor", "ivo");
    REQUIRE(survivor.has_value());
    const auto counter = [&](const char* guard) {
        return f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", guard}})
            .value();
    };
    const double provenance_before = counter("provenance");
    const double role_before = counter("role");
    std::unique_ptr<httplib::Response> res;
    {
        ProvisioningSourceFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        fault.repair();
    }
    REQUIRE(res);
    // Read as "no row", the create would meet the active unmapped account and answer a final 409
    // that leaves it active.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 1);
    CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
    CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
    const auto rows = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "failure");
    CHECK(rows.back().detail == "store_unavailable: provenance check");
    CHECK(counter("provenance") == provenance_before + 1);
    CHECK(counter("role") == role_before);

    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 0);
}

TEST_CASE("ScimRoutes: a revive answers a retryable 503 and revokes nothing when the externalId "
          "holder cannot be read",
          "[pg][scim][routes][compensation][revive][store-error]") {
    Fixture f;
    make_unmapped_active_account(f);
    const auto survivor = f.token_store->create_token("survivor", "ivo");
    REQUIRE(survivor.has_value());
    const auto resource_count = [&] {
        return f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "resource"}})
            .value();
    };
    const double before = resource_count();
    std::unique_ptr<httplib::Response> res;
    {
        // Read 1 is the live-mapping check, read 2 the externalId holder check.
        ScimResourcesNthReadFault fault{f.auth_db.pool(), 2};
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
        fault.repair();
    }
    REQUIRE(res);
    // Read as "no holder", the revive would revoke the credential and reactivate before a 409.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 1);
    CHECK_FALSE(f.scim_store->get_by_username("ivo").has_value());
    CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());
    const auto rows = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "failure");
    CHECK(rows.back().detail == "store_unavailable: lookup (externalId check (create, revive))");
    CHECK(resource_count() == before + 1);

    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 0);
}

TEST_CASE("ScimRoutes: the externalId pre-check sweeps credentials again after the undo",
          "[pg][scim][routes][compensation][revive][sweep]") {
    Fixture f;
    make_unmapped_active_account(f);
    const auto token = f.token_store->create_token("survivor", "ivo");
    REQUIRE(token.has_value());
    REQUIRE(live_token_rows(f, "ivo") == 1);
    // Models a token that becomes live after the first revoke: the deactivation's commit
    // un-revokes it, so only a sweep AFTER the undo leaves it revoked.
    yuzu::test::TokenUnrevokeAfterDeactivation fault{f.auth_db.pool(), "ivo"};
    fault.arm();

    const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(live_token_rows(f, "ivo") == 0);
    const auto denied = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(denied.empty());
    CHECK(denied.back().detail.find("unmapped active account deactivated") != std::string::npos);
    CHECK(denied.back().detail.find("post_undo_tokens_revoked=1") != std::string::npos);
}

TEST_CASE("ScimRoutes: a post-undo credential sweep that does not persist is a 500 and a retry "
          "converges",
          "[pg][scim][routes][compensation][revive][sweep]") {
    Fixture f;
    f.use_session_store();
    make_unmapped_active_account(f);
    // The third session DELETE: the first is the credentials-first revoke, the second the wipe
    // inside the guarded undo, the third the sweep after it.
    auto fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 3);
    fault.arm();

    const auto res = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(res);
    CHECK(res->status == 500);
    // The account IS down; the answer says so and the audit row is `partial`.
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
    CHECK(json::parse(res->body)["detail"].get<std::string>().find("account is deactivated") !=
          std::string::npos);
    const auto rows = audit_rows(f, "scim.user.provisioned", "ivo");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "partial");
    CHECK(rows.back().detail.find("post_undo_sweep_not_persisted=true") != std::string::npos);
    CHECK(audit_rows(f, "scim.user.compensation_failed", "ivo").empty());

    // The retry meets the account already down and sweeps again; later statements pass.
    const auto retry = f.post("/scim/v2/Users", {{"userName", "ivo"}, {"externalId", "ext-heal"}});
    REQUIRE(retry);
    CHECK(retry->status == 409);
    CHECK_FALSE(f.auth_mgr.get_user_role("ivo").has_value());
}

TEST_CASE("ScimStore: a userName turn excludes a taker on another replica until it is dropped",
          "[pg][scim][store][serialise]") {
    using Clock = std::chrono::steady_clock;
    using Outcome = ScimStore::UserNameTurnOutcome;
    using namespace std::chrono_literals;
    Fixture f;
    REQUIRE(f.auth_db.pool().size() > 2); // a pool of 2 or less never pins a connection
    // A second store over the same database stands in for a second replica: it has its own
    // in-process budget, so a refusal here can only come from the database lock.
    ScimStore replica_b(f.auth_db.pool());
    REQUIRE(replica_b.is_open());

    auto first = f.scim_store->take_username_turn("tia", Clock::now() + 2s);
    REQUIRE(first.outcome == Outcome::Held);
    CHECK(first.turn.held());
    const auto blocked = replica_b.take_username_turn("tia", Clock::now() + 300ms);
    CHECK(blocked.outcome == Outcome::Busy);
    CHECK_FALSE(blocked.turn.held());

    // Names are exact: "tia" holds nothing of "Tia".
    auto upper = replica_b.take_username_turn("Tia", Clock::now() + 2s);
    CHECK(upper.outcome == Outcome::Held);
    upper.turn = ScimStore::UserNameTurn{}; // each store's slot budget may be as small as one

    first.turn = ScimStore::UserNameTurn{}; // drop it: the lock goes with the object
    auto later = replica_b.take_username_turn("tia", Clock::now() + 2s);
    CHECK(later.outcome == Outcome::Held);

    // A name outside the username alphabet, or over 64 characters, is refused rather than put in
    // SQL text.
    CHECK(f.scim_store->take_username_turn("a'b", Clock::now() + 1s).outcome ==
          Outcome::Unavailable);
    CHECK(f.scim_store->take_username_turn("", Clock::now() + 1s).outcome == Outcome::Unavailable);
    CHECK(f.scim_store->take_username_turn(std::string(65, 'a'), Clock::now() + 1s).outcome ==
          Outcome::Unavailable);
    CHECK(f.scim_store->take_username_turn(std::string(64, 'a'), Clock::now() + 1s).outcome ==
          Outcome::Held);
}

TEST_CASE("ScimStore: held turns are capped at (pool size - 1) / 2 and a refused taker returns "
          "its slot",
          "[pg][scim][store][serialise]") {
    using Clock = std::chrono::steady_clock;
    using Outcome = ScimStore::UserNameTurnOutcome;
    using namespace std::chrono_literals;
    Fixture f;
    const std::size_t size = f.auth_db.pool().size();
    REQUIRE(size > 2);
    const std::size_t cap = (size - 1) / 2;
    REQUIRE(cap >= 1);

    std::vector<ScimStore::UserNameTurnResult> held;
    for (std::size_t i = 0; i < cap; ++i) {
        held.push_back(
            f.scim_store->take_username_turn("cap" + std::to_string(i), Clock::now() + 2s));
        REQUIRE(held.back().outcome == Outcome::Held);
    }
    // The budget is spent: a different userName waits for a slot and is refused at the deadline,
    // with nothing held.
    const auto refused = f.scim_store->take_username_turn("capx", Clock::now() + 300ms);
    CHECK(refused.outcome == Outcome::Busy);
    CHECK_FALSE(refused.turn.held());

    // Dropping one holder frees a slot, and the refused taker's own attempt did not keep one.
    held.pop_back();
    const auto after = f.scim_store->take_username_turn("capx", Clock::now() + 2s);
    CHECK(after.outcome == Outcome::Held);
}

TEST_CASE("ScimStore: a turn is Unavailable when no pooled connection can be had, and Skipped on a "
          "pool of 2 or fewer",
          "[pg][scim][store][serialise]") {
    using Clock = std::chrono::steady_clock;
    using Outcome = ScimStore::UserNameTurnOutcome;
    using namespace std::chrono_literals;
    Fixture f;
    SECTION("saturated pool") {
        std::vector<yuzu::server::pg::PgPool::Lease> all;
        for (std::size_t i = 0; i < f.auth_db.pool().size(); ++i) {
            all.push_back(f.auth_db.pool().try_acquire_for(5s));
            REQUIRE(all.back());
        }
        const auto starved = f.scim_store->take_username_turn("sal", Clock::now() + 3s);
        CHECK(starved.outcome == Outcome::Unavailable);
        CHECK_FALSE(starved.turn.held());
        all.clear();
        // The refusal took no slot: the same taker succeeds once connections are back.
        CHECK(f.scim_store->take_username_turn("sal", Clock::now() + 2s).outcome == Outcome::Held);
    }
    SECTION("a pool of 2") {
        yuzu::server::pg::PgPool small{{.conninfo = f.auth_db.dsn(), .size = 2}};
        ScimStore small_store(small);
        REQUIRE(small_store.is_open());
        const auto r = small_store.take_username_turn("sal", Clock::now() + 1s);
        CHECK(r.outcome == Outcome::Skipped);
        CHECK_FALSE(r.turn.held());
    }
}

TEST_CASE("ScimRoutes: a create waits for another replica's turn on its userName and then "
          "proceeds",
          "[pg][scim][routes][serialise]") {
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;
    Fixture f;
    REQUIRE(f.auth_db.pool().size() > 2);
    ScimStore replica_b(f.auth_db.pool());
    REQUIRE(replica_b.is_open());
    auto held = replica_b.take_username_turn("nell", Clock::now() + 2s);
    REQUIRE(held.outcome == ScimStore::UserNameTurnOutcome::Held);

    std::unique_ptr<httplib::Response> res;
    std::atomic<bool> done{false};
    {
        // Unwinding releases the turn before the worker is joined.
        yuzu::test::Workers workers([&] { held.turn = ScimStore::UserNameTurn{}; });
        workers.add([&] {
            res = f.post("/scim/v2/Users", {{"userName", "nell"}});
            done.store(true);
        });
        std::this_thread::sleep_for(500ms);
        // Still waiting: nothing was created while the other replica held the turn.
        CHECK_FALSE(done.load());
        CHECK_FALSE(f.auth_mgr.get_user_role("nell").has_value());
        held.turn = ScimStore::UserNameTurn{};
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(f.auth_mgr.get_user_role("nell").has_value());
}

TEST_CASE("ScimRoutes: a create refused for want of a turn slot answers 503 and changes nothing",
          "[pg][scim][routes][serialise]") {
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;
    Fixture f;
    const std::size_t cap = (f.auth_db.pool().size() - 1) / 2;
    REQUIRE(f.auth_db.pool().size() > 2);
    REQUIRE(cap >= 1);
    std::vector<ScimStore::UserNameTurnResult> held;
    for (std::size_t i = 0; i < cap; ++i) {
        held.push_back(
            f.scim_store->take_username_turn("slot" + std::to_string(i), Clock::now() + 2s));
        REQUIRE(held.back().outcome == ScimStore::UserNameTurnOutcome::Held);
    }
    // A DIFFERENT userName than any holder: only the slot budget refuses it.
    const auto res = f.post("/scim/v2/Users", {{"userName", "slotx"}});
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("too many creates in progress") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("slotx").has_value());
    const auto rows = audit_rows(f, "scim.user.provisioned", "slotx");
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail == "create serialisation timeout; nothing changed");

    held.pop_back(); // a slot frees: the same create now succeeds
    const auto retry = f.post("/scim/v2/Users", {{"userName", "slotx"}});
    REQUIRE(retry);
    CHECK(retry->status == 201);
}

TEST_CASE("ScimRoutes: a compensation that SUCCEEDS still answers the original 409 and "
          "deactivates the just-created account (#4966)",
          "[pg][scim][routes][lastadmin][compensation]") {
    Fixture f;
    json first = json::parse(
        f.post("/scim/v2/Users", {{"userName", "kay"}, {"externalId", "ext-dup"}})->body);
    auto res = f.post("/scim/v2/Users", {{"userName", "lou"}, {"externalId", "ext-dup"}});
    REQUIRE(res);
    CHECK(res->status == 409);
    CHECK(json::parse(res->body)["scimType"] == "uniqueness");
    CHECK_FALSE(f.auth_mgr.get_user_role("lou").has_value()); // undone through the guard
    CHECK(audit_rows(f, "scim.user.compensation_failed", "lou").empty());
}

TEST_CASE("ScimRoutes: a hostile group displayName is neutralised in the demotion-refusal "
          "audit detail AND its log line (CWE-117, #4966)",
          "[pg][scim][routes][lastadmin][groups][logforge]") {
    // The admin-group name is configuration, so the hostile name can be BOTH the configured admin
    // group and the group the IdP sends: scim_json.cpp validates a displayName for NUL and a
    // 256-byte cap only, so CR/LF and a forged "[error]" prefix reach the route.
    const std::string hostile = "Yuzu-Admins\r\n[error] FORGED user=root";
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/hostile};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "gus_log"}})->body);
    const auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", hostile}})->body);
    const auto group_id = group["id"].get<std::string>();
    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, add_body)->status == 200);
    REQUIRE(f.auth_mgr.get_user_role("gus_log").value() == auth::Role::admin);
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated); // gus_log is now the ONLY active admin account

    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    // The refusal's WARN text is written through the process-wide `refusal_log_throttle()` (one
    // warn per username per 60 s, shared by every Fixture in this process): this case sees the
    // warn only because no other case refuses 'gus_log' first. Keep the username unique to this
    // case, or assert on the throttle-independent audit detail instead.
    yuzu::test::LogCapture capture;
    auto res = f.patch("/scim/v2/Groups/" + group_id, remove_body);
    capture.stop(); // quiesce before reading the captured text
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.auth_mgr.get_user_role("gus_log").value() == auth::Role::admin);

    const std::string neutral = "via_group=\"Yuzu-Admins__[error] FORGED user=root op=group_patch\"";
    const auto refused = audit_rows(f, kRefusedAction, user_id);
    REQUIRE(refused.size() == 1);
    CHECK(refused[0].detail.find('\r') == std::string::npos);
    CHECK(refused[0].detail.find('\n') == std::string::npos);
    CHECK(refused[0].detail.find(neutral) != std::string::npos);
    // The pre-existing role-change rows on the same path embed the same group name: neutralised too.
    const auto changed = audit_rows(f, "scim.user.role_changed", user_id);
    REQUIRE_FALSE(changed.empty());
    for (const auto& r : changed) {
        CHECK(r.detail.find('\r') == std::string::npos);
        CHECK(r.detail.find('\n') == std::string::npos);
    }

    const std::string logs = without_sink_crlf(capture.text());
    CHECK(logs.find('\r') == std::string::npos);
    // The forged prefix never starts a physical log line of its own ...
    CHECK(logs.find("\n[error] FORGED") == std::string::npos);
    // ... and the neutralised text does appear (on the refusal's own line).
    CHECK(logs.find(neutral) != std::string::npos);
    CHECK(logs.find("refused to remove the last protected administrator 'gus_log'") !=
          std::string::npos);
}

TEST_CASE("ScimRoutes: Unicode line separators (NEL, U+2028, U+2029) and quote characters in a "
          "group displayName are neutralised in the audit detail AND the log line (CWE-117, #4966)",
          "[pg][scim][routes][lastadmin][groups][logforge]") {
    // The admin-group name is configuration; the hostile name is both the configured admin group
    // and the group the IdP sends, then the group is RENAMED to a second hostile name so the
    // refusal's trigger carries BOTH names (`via_group="<new>" ... renamed_from='<old>'`).
    const std::string old_name = "Yuzu-Admins\xE2\x80\xA8[error] FORGED 'q' \xC2\x85 x\xE2\x80\xA9y";
    const std::string new_name = "Renamed\xE2\x80\xA8\r\n[error] 'evil' \"dq\"";
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/old_name};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "uni_log"}})->body);
    const auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", old_name}})->body);
    const auto group_id = group["id"].get<std::string>();
    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, add_body)->status == 200);
    REQUIRE(f.auth_mgr.get_user_role("uni_log").value() == auth::Role::admin);
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated); // uni_log is now the ONLY active admin account

    json rename_body{
        {"Operations",
         json::array({{{"op", "replace"}, {"path", "displayName"}, {"value", new_name}}})}};
    yuzu::test::LogCapture capture;
    auto res = f.patch("/scim/v2/Groups/" + group_id, rename_body);
    capture.stop();
    REQUIRE(res);
    CHECK(res->status == 200);

    // Each separator is ONE '_' (log_key_token folds NEL / U+2028 / U+2029 as units), both quote
    // characters are '_', spaces and '=' survive.
    const std::string expected =
        "via_group=\"Renamed___[error] _evil_ _dq_ op=group_patch "
        "renamed_from='Yuzu-Admins_[error] FORGED _q_ _ x_y'\"";
    const auto refused = audit_rows(f, kRefusedAction, user_id);
    REQUIRE(refused.size() == 1);
    CHECK(refused[0].detail.find(expected) != std::string::npos);
    for (const auto& r : refused) {
        CHECK(r.detail.find("\xE2\x80\xA8") == std::string::npos);
        CHECK(r.detail.find("\xE2\x80\xA9") == std::string::npos);
        CHECK(r.detail.find("\xC2\x85") == std::string::npos);
    }
    // The renamed_from value cannot be closed early: exactly the two delimiter apostrophes.
    const auto from = refused[0].detail.find("renamed_from='");
    REQUIRE(from != std::string::npos);
    const auto close = refused[0].detail.find('\'', from + 14);
    REQUIRE(close != std::string::npos);
    CHECK(refused[0].detail.find('\'', close + 1) == std::string::npos);

    const std::string logs = without_sink_crlf(capture.text());
    CHECK(logs.find("\xE2\x80\xA8") == std::string::npos);
    CHECK(logs.find("\xE2\x80\xA9") == std::string::npos);
    CHECK(logs.find("\xC2\x85") == std::string::npos);
    CHECK(logs.find('\r') == std::string::npos);
    CHECK(logs.find("\n[error] FORGED") == std::string::npos);
    CHECK(logs.find("\n[error] 'evil'") == std::string::npos);
    CHECK(logs.find(expected) != std::string::npos);
}

TEST_CASE("enumerate_principals_for_audit maps every byte >= 0x80 and caps the length of an "
          "IdP-chosen principal (CWE-117, #4966)",
          "[scim][lastadmin][logforge]") {
    // A line separator (U+2028 = E2 80 A8) and NEL (C2 85) inside an OIDC sub / SAML NameID.
    const std::vector<std::string> principals = {"oidc:iss#a\xE2\x80\xA8" "b", "saml:n\xC2\x85" "m"};
    const auto out = enumerate_principals_for_audit(principals);
    CHECK(out == " revoked_principals=oidc:iss#a___b,saml:n__m");
    CHECK(out.find("\xE2") == std::string::npos);
    CHECK(out.find("\xC2") == std::string::npos);
    // A very long principal is shortened, not embedded whole.
    const std::vector<std::string> long_one = {"oidc:" + std::string(5000, 'x')};
    const auto capped = enumerate_principals_for_audit(long_one);
    CHECK(capped.size() < 400);
    CHECK(capped.find('~') != std::string::npos);
}

TEST_CASE("enumerate_principals_for_audit neutralises an IdP-chosen principal string (CWE-117, "
          "#4966)",
          "[scim][lastadmin][logforge]") {
    const std::vector<std::string> principals = {"slug", "oidc:https://iss#su\nb=1,x y"};
    const auto out = enumerate_principals_for_audit(principals);
    CHECK(out == " revoked_principals=slug,oidc:https://iss#su_b_1_x_y");
    CHECK(out.find('\n') == std::string::npos);
    // The field's own delimiters survive, so the parser still sees exactly two entries.
    CHECK(std::count(out.begin(), out.end(), ',') == 1);
}

TEST_CASE("ScimRoutes: a StoreFailure from the guarded deactivation is a retryable 503 with the "
          "account state stated, credentials revoked, counted (#4966)",
          "[pg][scim][routes][lastadmin][storefailure]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/{}, std::chrono::milliseconds(300)};
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "sfa"}})->body);
    const auto id = created["id"].get<std::string>();
    auto token = f.token_store->create_token("t-sfa", "sfa");
    REQUIRE(token.has_value());

    std::unique_ptr<httplib::Response> res;
    std::string audit_action;
    yuzu::test::HeldLocks hold(f.auth_db.pool());
    hold.lock_rbac_enabled(); // every guarded lifecycle write queues behind this row
    yuzu::test::Workers workers([&] { hold.rollback(); });
    SECTION("PATCH active:false") {
        audit_action = "scim.user.deactivated";
        workers.add([&] { res = f.patch("/scim/v2/Users/" + id, deactivate_ops()); });
    }
    SECTION("PUT active:false") {
        audit_action = "scim.user.deactivated";
        workers.add([&] { res = f.put("/scim/v2/Users/" + id, {{"userName", "sfa"}, {"active", false}}); });
    }
    SECTION("DELETE") {
        audit_action = "scim.user.deleted";
        workers.add([&] { res = f.del("/scim/v2/Users/" + id); });
    }
    SECTION("POST active:false") {
        audit_action = "scim.user.provisioned";
        workers.add([&] {
            res = f.post("/scim/v2/Users", {{"userName", "sfb"}, {"active", false}});
        });
    }
    workers.join_all(); // the guarded write waits out the shortened lock_timeout and fails

    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    const auto body = json::parse(res->body);
    // The standard header is the retry contract on the SCIM surface; the body is the plain
    // RFC 7644 error (no `retry_after_ms` extension member).
    CHECK_FALSE(body.contains("retry_after_ms"));
    CHECK(body["status"] == "503");
    CHECK(body["detail"].get<std::string>().find("indeterminate") != std::string::npos);
    CHECK(body["detail"].get<std::string>().find("retry") != std::string::npos);

    const bool post_case = audit_action == "scim.user.provisioned";
    std::string target = id;
    if (post_case) {
        auto mapped = f.scim_store->get_by_username("sfb"); // the half-made account's mapping
        REQUIRE(mapped.has_value());
        target = mapped->scim_id;
    }
    const auto rows = audit_rows(f, audit_action, target);
    REQUIRE_FALSE(rows.empty());
    const auto& row = rows.back();
    CHECK(row.result == "failure");
    CHECK(row.detail.find("account_state=unknown credentials_revoked=true") != std::string::npos);
    CHECK(lifecycle_failures(f, "deactivate") == 1.0);
    CHECK(scim_refused(f) == 0.0); // a store fault is not a refusal
    if (!post_case) {
        // Credentials-first: the token IS gone, the account is untouched (nothing committed).
        CHECK_FALSE(f.token_store->validate_token(*token).has_value());
        CHECK(f.auth_mgr.get_user_role("sfa").has_value());
    }
}

// #4772: the credentials-first revoke holds the durable session DELETE to the same fail-closed
// contract as the token revoke. A row that did not delete survives, and any other replica (or this
// one after a restart) rehydrates a valid session from it, so a "clean" deprovision would leave the
// principal signed in. The account must stay active so the IdP / operator can retry.
TEST_CASE("ScimRoutes: deprovision fails closed when the durable session delete does not persist "
          "(#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "sdp"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE_FALSE(f.auth_mgr.create_local_session_for_test("sdp", auth::Role::user, false).empty());
    REQUIRE(durable_session_rows(f, "sdp") == 1);
    auto token = f.token_store->create_token("sdp-token", "sdp");
    REQUIRE(token.has_value());
    f.wipe_fault.arm();

    std::unique_ptr<httplib::Response> res;
    std::string audit_action;
    std::function<std::unique_ptr<httplib::Response>()> retry;
    SECTION("PATCH active:false") {
        audit_action = "scim.user.deactivated";
        res = f.patch("/scim/v2/Users/" + id, deactivate_ops());
        retry = [&] { return f.patch("/scim/v2/Users/" + id, deactivate_ops()); };
    }
    SECTION("PUT active:false") {
        audit_action = "scim.user.deactivated";
        const json body{{"userName", "sdp"}, {"active", false}};
        res = f.put("/scim/v2/Users/" + id, body);
        retry = [&, body] { return f.put("/scim/v2/Users/" + id, body); };
    }
    SECTION("DELETE") {
        audit_action = "scim.user.deleted";
        res = f.del("/scim/v2/Users/" + id);
        retry = [&] { return f.del("/scim/v2/Users/" + id); };
    }
    REQUIRE(res);
    CHECK(res->status == 500);

    // NOT a clean success: the account is still live and was never marked inactive.
    CHECK(f.auth_mgr.get_user_role("sdp").has_value());
    auto stored = f.scim_store->get_by_scim_id(id);
    REQUIRE(stored.has_value());
    CHECK(stored->active);
    // Credentials-first still applied what it could: the token is gone.
    CHECK_FALSE(f.token_store->validate_token(*token).has_value());

    const auto rows = audit_rows(f, audit_action, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "partial");
    CHECK(rows[0].detail.find("sessions_db_error=true") != std::string::npos);
    CHECK(rows[0].detail.find("api_tokens_db_error=true") == std::string::npos);

    // Once the store is healthy the retry converges: the durable row is deleted and the account
    // is deprovisioned. The surviving row is exactly what the failed attempt left behind.
    f.wipe_fault.repair();
    CHECK(durable_session_rows(f, "sdp") == 1);
    auto again = retry();
    REQUIRE(again);
    CHECK(again->status / 100 == 2);
    CHECK(durable_session_rows(f, "sdp") == 0);
    CHECK_FALSE(f.auth_mgr.get_user_role("sdp").has_value());
}

// #4772 on SCIM create-inactive (POST active:false). The account is created or revived as ACTIVE
// and mapped BEFORE the credential revoke, so failing the call there on the session leg would
// strand a live account that the IdP's retry meets with a 409. The session leg is therefore not
// what gates this path (`SessionLegGate::BackstoppedByAccountRemoval`): the account removal that
// follows runs its own post-deactivation session wipe, which fails closed. The token leg still
// fails closed. These tests pin all three halves of that decision.
namespace {
std::vector<AuditEvent> provisioned_rows(Fixture& f) {
    AuditQuery q;
    q.action = "scim.user.provisioned";
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    return *rows;
}
} // namespace

TEST_CASE("ScimRoutes: POST active:false with a healthy session store deactivates and records no "
          "session fault (#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    HookedScim h{f};
    auto res = h.send(f, "POST", "/scim/v2/Users",
                      json{{"userName", "pia"}, {"active", false}}.dump());
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK_FALSE(f.auth_mgr.get_user_role("pia").has_value()); // deactivated
    const auto rows = provisioned_rows(f);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "success");
    CHECK(rows[0].detail.find("sessions_db_error") == std::string::npos);
    CHECK(rows[0].detail.find("session_leg_backstopped") == std::string::npos);
    CHECK(rows[0].detail.find("api_tokens_db_error") == std::string::npos);
    REQUIRE(h.calls.size() == 1);
    CHECK(h.calls[0] == std::vector<std::string>{"pia"});
}

TEST_CASE("ScimRoutes: POST active:false is NOT stranded by a failed session delete in the revoke "
          "leg: the account removal's own wipe is the backstop (#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    HookedScim h{f};

    SECTION("the revoke leg's delete fails, the post-deactivation wipe persists: deactivated, 201") {
        // Fails exactly the FIRST session DELETE statement (the revoke leg's); the wipe inside
        // the account removal is the second and goes through.
        auto fault = yuzu::test::SessionDeleteFault::FirstStatement(f.auth_db.pool());
        fault.arm();
        auto res = h.send(f, "POST", "/scim/v2/Users",
                          json{{"userName", "quin"}, {"active", false}}.dump());
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 201);
        CHECK_FALSE(f.auth_mgr.get_user_role("quin").has_value()); // deactivated, not stranded
        CHECK(durable_session_rows(f, "quin") == 0);
        const auto rows = provisioned_rows(f);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "success");
        // The failure is on the record, marked so the success row is not read as "all clean".
        CHECK(rows[0].detail.find("sessions_db_error=true") != std::string::npos);
        CHECK(rows[0].detail.find("session_leg_backstopped=true") != std::string::npos);
        // The principal set still reached the erasure hook (the early-return guard).
        REQUIRE(h.calls.size() == 1);
        CHECK(h.calls[0] == std::vector<std::string>{"quin"});
    }

    SECTION("both session deletes fail: still fails CLOSED - deactivated and a 500, never a 201") {
        f.wipe_fault.arm(); // the whole table: the revoke leg's delete AND the wipe fail
        auto res = h.send(f, "POST", "/scim/v2/Users",
                          json{{"userName", "rhea"}, {"active", false}}.dump());
        f.wipe_fault.repair();
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK_FALSE(f.auth_mgr.get_user_role("rhea").has_value()); // deactivated, not left active
        const auto rows = provisioned_rows(f);
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].result == "failure");
        CHECK(rows[0].detail.find("account deactivated; durable session wipe failed") !=
              std::string::npos);
        // The revoke leg's own failure is on this refused row too, with the backstop marker (the
        // backstop was relied on and then failed).
        CHECK(rows[0].detail.find("sessions_db_error=true") != std::string::npos);
        CHECK(rows[0].detail.find("session_leg_backstopped=true") != std::string::npos);
    }
}

TEST_CASE("ScimRoutes: POST active:false still fails closed on the API-token leg (#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    // The exhausted-pool idiom from the PATCH token test above: a second ApiTokenStore whose only
    // connection is held, so revoke_for_principal times out and reports "did not persist".
    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());
    HookedScim h{f, /*throws=*/false, &starved_token_store};
    auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    auto res = h.send(f, "POST", "/scim/v2/Users",
                      json{{"userName", "sol"}, {"active", false}}.dump());
    hog.reset();
    REQUIRE(res);
    CHECK(res->status == 500);
    const auto rows = provisioned_rows(f);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "partial");
    CHECK(rows[0].detail.find("api_tokens_db_error=true") != std::string::npos);
    CHECK(rows[0].detail.find("sessions_db_error") == std::string::npos);
    // The call was refused before the account removal: the account stays active and mapped (the
    // documented create-inactive non-convergence: the IdP's retry meets 409).
    CHECK(f.auth_mgr.get_user_role("sol").has_value());
}

// When the token leg refuses the call the backstop is never relied on, so the marker that means
// "the account removal's own wipe is the backstop" must NOT be written on that `partial` row.
TEST_CASE("ScimRoutes: POST active:false with BOTH legs failing is a partial that carries no "
          "backstop marker (#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());
    HookedScim h{f, /*throws=*/false, &starved_token_store};
    auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    f.wipe_fault.arm();
    auto res = h.send(f, "POST", "/scim/v2/Users",
                      json{{"userName", "ula"}, {"active", false}}.dump());
    f.wipe_fault.repair();
    hog.reset();
    REQUIRE(res);
    CHECK(res->status == 500);
    // Only the token leg gates here, so the body names only it; the audit detail names both.
    CHECK(res->body.find("failed to revoke API tokens for one or more linked identities") !=
          std::string::npos);
    const auto rows = provisioned_rows(f);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "partial");
    CHECK(rows[0].detail.find("api_tokens_db_error=true") != std::string::npos);
    CHECK(rows[0].detail.find("sessions_db_error=true") != std::string::npos);
    CHECK(rows[0].detail.find("session_leg_backstopped") == std::string::npos);
}

// When BOTH credential legs fail, the 500 names both (it used to name only the API tokens), and the
// audit detail carries both flags.
TEST_CASE("ScimRoutes: deprovision names every failed credential leg (#4772)",
          "[pg][scim][routes][adr2001][deprovision][sessions-persisted]") {
    Fixture f;
    f.use_session_store();
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "tess"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE_FALSE(f.auth_mgr.create_local_session_for_test("tess", auth::Role::user, false).empty());

    yuzu::server::pg::PgPool starved_pool{{.conninfo = f.auth_db.dsn(), .size = 1}};
    ApiTokenStore starved_token_store{starved_pool};
    REQUIRE(starved_token_store.is_open());
    HookedScim h{f, /*throws=*/false, &starved_token_store};
    auto hog = starved_pool.try_acquire_for(std::chrono::seconds{5});
    REQUIRE(hog);
    f.wipe_fault.arm();
    auto res = h.send(f, "PATCH", "/scim/v2/Users/" + id, deactivate_ops().dump());
    f.wipe_fault.repair();
    hog.reset();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("failed to revoke API tokens and sessions for one or more linked "
                         "identities") != std::string::npos);
    const auto rows = audit_rows(f, "scim.user.deactivated", id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "partial");
    CHECK(rows[0].detail.find("api_tokens_db_error=true") != std::string::npos);
    CHECK(rows[0].detail.find("sessions_db_error=true") != std::string::npos);
    CHECK(f.auth_mgr.get_user_role("tess").has_value()); // untouched
}

TEST_CASE("ScimRoutes: a failed durable session wipe after the deactivation is a 500 that says "
          "the account IS deactivated (#4966)",
          "[pg][scim][routes][lastadmin][wipefailed]") {
    Fixture f;
    f.use_session_store();
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "wfa"}})->body);
    const auto id = created["id"].get<std::string>();
    // Armed to fire AFTER the deactivation commits: the #4772 revoke leg must still succeed.
    yuzu::test::SessionWipeFaultAfterDeactivation fault{f.auth_db.pool()};
    fault.arm();

    std::unique_ptr<httplib::Response> res;
    std::string audit_action;
    SECTION("PATCH active:false") {
        audit_action = "scim.user.deactivated";
        res = f.patch("/scim/v2/Users/" + id, deactivate_ops());
    }
    SECTION("PUT active:false") {
        audit_action = "scim.user.deactivated";
        res = f.put("/scim/v2/Users/" + id, {{"userName", "wfa"}, {"active", false}});
    }
    SECTION("DELETE") {
        audit_action = "scim.user.deleted";
        res = f.del("/scim/v2/Users/" + id);
    }
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->get_header_value("Retry-After").empty()); // no retry promise: see #5214
    CHECK_FALSE(f.auth_mgr.get_user_role("wfa").has_value()); // the account IS deactivated
    const auto rows = audit_rows(f, audit_action, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.find("account deactivated; durable session wipe failed") !=
          std::string::npos);
    CHECK(lifecycle_failures(f, "deactivate") == 0.0); // a wipe failure is not a guard failure
}

TEST_CASE("ScimRoutes: a failed durable session wipe on POST active:false is the same 500 "
          "(#4966)",
          "[pg][scim][routes][lastadmin][wipefailed]") {
    Fixture f;
    f.use_session_store();
    // Renames the table when the deactivation commits, so only the post-deactivation wipe faults.
    yuzu::test::SessionWipeFaultAfterDeactivation fault{f.auth_db.pool()};
    fault.arm();
    auto res = f.post("/scim/v2/Users", {{"userName", "wfp"}, {"active", false}});
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK_FALSE(f.auth_mgr.get_user_role("wfp").has_value());
    const auto rows = provisioned_rows(f);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.find("account deactivated; durable session wipe failed") !=
          std::string::npos);
}

namespace {

/// Poll `pred` every few milliseconds up to a deadline (event-driven, never a fixed sleep).
template <typename Pred>
bool wait_until(Pred pred, std::chrono::milliseconds deadline = std::chrono::milliseconds(10000)) {
    const auto end = std::chrono::steady_clock::now() + deadline;
    while (std::chrono::steady_clock::now() < end) {
        if (pred())
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

double recompute_skipped(Fixture& f, const char* cause) {
    return f.metrics.counter("yuzu_scim_group_recompute_skipped_total", {{"cause", cause}})
        .value();
}

/// The value of ` <key>=<value>` in an audit detail (up to the next space), or empty.
std::string detail_field(const std::string& detail, const std::string& key) {
    const auto pos = detail.find(" " + key + "=");
    if (pos == std::string::npos)
        return {};
    const auto start = pos + key.size() + 2;
    return detail.substr(start, detail.find(' ', start) - start);
}

/// The detail of the single audit row of `action` on `target` (the Group success rows carry the
/// recompute verdict; the summary row carries the per-class counts and names).
std::string only_detail(Fixture& f, const char* action, const std::string& target) {
    const auto rows = audit_rows(f, action, target);
    REQUIRE(rows.size() == 1);
    return rows[0].detail;
}

// The read faults of the recompute's steps 1-3 (step 4 is `yuzu::test::RoleColumnFault`). Each is a
// REAL failed SQL read, restored by RAII. They are test-file-local on purpose: nothing but this
// file's recompute cases needs them.

/// Step 1: `scim_store.scim_resources` moved aside, so `get_by_scim_id` and `resource_exists`
/// both fail. The Group tables, the bearer token and the audit store keep working, so a Group
/// DELETE (which resolves no member) still reaches the recompute.
class ScimResourcesFault : public yuzu::test::SqlFault {
public:
    explicit ScimResourcesFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool, "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_gone",
                   "ALTER TABLE scim_store.scim_resources_gone RENAME TO scim_resources") {}
};

/// Step 3: `scim_store.scim_group_members` moved aside AT THE COMMIT of a Group DELETE, i.e. after
/// the delete is durable but before the recompute reads the members' groups
/// (`list_group_display_names_for_user`). No plain rename can do this, because the Group handlers
/// read and write the same table first: `arm()` installs a DEFERRED constraint trigger on
/// `scim_groups` that renames the members table when the deleting transaction commits, `repair()`
/// drops it and restores the table. Inert for every other statement.
class MembersReadFaultAfterGroupDelete : public yuzu::test::SqlFault {
public:
    explicit MembersReadFaultAfterGroupDelete(yuzu::server::pg::PgPool& pool)
        : SqlFault(
              pool,
              "DO $do$ BEGIN "
              "EXECUTE $f$CREATE OR REPLACE FUNCTION public.yuzu_test_after_group_delete() "
              "RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN "
              "EXECUTE 'ALTER TABLE scim_store.scim_group_members RENAME TO "
              "scim_group_members_gone'; RETURN NULL; END $b$$f$; "
              "EXECUTE $f$CREATE CONSTRAINT TRIGGER yuzu_test_after_group_delete AFTER DELETE ON "
              "scim_store.scim_groups DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
              "EXECUTE FUNCTION public.yuzu_test_after_group_delete()$f$; "
              "END $do$",
              "DO $do$ BEGIN "
              "DROP TRIGGER IF EXISTS yuzu_test_after_group_delete ON scim_store.scim_groups; "
              "DROP FUNCTION IF EXISTS public.yuzu_test_after_group_delete(); "
              "IF to_regclass('scim_store.scim_group_members_gone') IS NOT NULL THEN "
              "ALTER TABLE scim_store.scim_group_members_gone RENAME TO scim_group_members; "
              "END IF; END $do$") {}
};

} // namespace

TEST_CASE("ScimRoutes: a group role recompute skips the remaining PROMOTIONS after the first "
          "store failure and records ONE recompute_incomplete row (#4966)",
          "[pg][scim][routes][lastadmin][groups][storefailure]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins",
              std::chrono::milliseconds(300)};
    json members = json::array();
    std::vector<std::string> ids;
    for (const char* name : {"gm1", "gm2", "gm3"}) {
        auto u = json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body);
        ids.push_back(u["id"].get<std::string>());
        members.push_back({{"value", ids.back()}});
    }

    std::unique_ptr<httplib::Response> res;
    json group_body;
    {
        yuzu::test::HeldLocks hold(f.auth_db.pool());
        hold.lock_rbac_enabled();
        yuzu::test::Workers workers([&] { hold.rollback(); });
        workers.add([&] {
            // All three members would be promoted; every promotion queues behind the held row.
            res = f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}, {"members", members}});
        });
        workers.join_all();
    }
    REQUIRE(res);
    // The status is NOT changed by the skipped promotions: the membership write committed.
    CHECK(res->status == 201);
    group_body = json::parse(res->body);

    // ONE member paid the wait and failed; the other two were skipped, not retried.
    CHECK(lifecycle_failures(f, "set_role") == 1.0);
    CHECK(f.metrics.counter("yuzu_scim_role_change_failures_total").value() == 1.0);
    std::size_t failure_rows = 0;
    for (const auto& id : ids)
        for (const auto& r : audit_rows(f, "scim.user.role_changed", id))
            if (r.result == "failure")
                ++failure_rows;
    CHECK(failure_rows == 1);
    // Nothing was promoted.
    for (const char* name : {"gm1", "gm2", "gm3"})
        CHECK(f.auth_mgr.get_user_role(name).value() == auth::Role::user);

    // The skipped promotions are recorded ONCE, with the count and the (neutralised) usernames,
    // as a `partial` Group row, and counted by cause.
    const auto incomplete = audit_rows(f, "scim.group.recompute_incomplete",
                                       group_body["id"].get<std::string>());
    REQUIRE(incomplete.size() == 1);
    CHECK(incomplete[0].result == "partial");
    CHECK(incomplete[0].target_type == "Group");
    CHECK(detail_field(incomplete[0].detail, "skipped_promotions") == "2");
    CHECK(detail_field(incomplete[0].detail, "failed") == "1"); // the member that paid the wait
    std::size_t skipped_named = 0;
    for (const char* name : {"gm1", "gm2", "gm3"})
        if (detail_field(incomplete[0].detail, "skipped_promotions_users").find(name) !=
            std::string::npos)
            ++skipped_named;
    CHECK(skipped_named == 2); // the failed member is NOT in the skipped list
    CHECK(recompute_skipped(f, "promotion") == 2.0);
    CHECK(recompute_skipped(f, "undetermined") == 0.0);
    // The success row never claims a completeness the recompute did not reach.
    CHECK(only_detail(f, "scim.group.created", group_body["id"].get<std::string>()) ==
          "recompute=incomplete");
}

TEST_CASE("ScimRoutes: after a store failure the remaining DEMOTIONS are still attempted, and each "
          "failed demotion of an IdP-removed administrator is escalated (#4966)",
          "[pg][scim][routes][lastadmin][groups][storefailure][demotion]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins",
              std::chrono::milliseconds(300)};
    json members = json::array();
    std::vector<std::string> ids;
    const std::vector<std::string> names{"dm1", "dm2", "dm3"};
    for (const auto& name : names) {
        auto u = json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body);
        ids.push_back(u["id"].get<std::string>());
        members.push_back({{"value", ids.back()}});
    }
    auto group = json::parse(
        f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}, {"members", members}})->body);
    for (const auto& name : names) // all three are admins through the group (spare_admin remains)
        REQUIRE(f.auth_mgr.get_user_role(name).value() == auth::Role::admin);

    std::unique_ptr<httplib::Response> res;
    yuzu::test::LogCapture capture;
    {
        yuzu::test::HeldLocks hold(f.auth_db.pool());
        hold.lock_rbac_enabled();
        yuzu::test::Workers workers([&] { hold.rollback(); });
        workers.add([&] { res = f.del("/scim/v2/Groups/" + group["id"].get<std::string>()); });
        // The FIRST demotion waits out the 300 ms lock bound and fails; release the row as soon as
        // that failure is counted, so the SECOND and THIRD demotions find it free. They are
        // attempted only because demotions are never skipped.
        REQUIRE(wait_until([&] {
            return f.metrics.counter("yuzu_scim_role_change_failures_total").value() >= 1.0;
        }));
        hold.rollback();
        workers.join_all();
    }
    capture.stop();
    REQUIRE(res);
    CHECK(res->status == 204); // the Group DELETE itself committed

    std::size_t still_admin = 0, demoted = 0;
    std::string retained;
    for (const auto& name : names) {
        if (f.auth_mgr.get_user_role(name).value() == auth::Role::admin) {
            ++still_admin;
            retained = name;
        } else {
            ++demoted;
        }
    }
    CHECK(still_admin == 1); // only the member whose attempt hit the lock timeout
    CHECK(demoted == 2);     // members 2 and 3 WERE attempted after the failure and demoted
    CHECK(f.metrics.counter("yuzu_scim_role_change_failures_total").value() == 1.0);
    // No promotion was involved, so nothing is reported as skipped; but the ONE failed demotion
    // is on record in the summary row, and the success row says the recompute was incomplete.
    const auto gid = group["id"].get<std::string>();
    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    CHECK(detail_field(summary, "failed") == "1");
    CHECK(detail_field(summary, "failed_users") == retained);
    CHECK(detail_field(summary, "skipped_promotions").empty());
    CHECK(recompute_skipped(f, "promotion") == 0.0);
    CHECK(only_detail(f, "scim.group.deleted", gid) == "recompute=incomplete");

    // The failed demotion is escalated: a critical analytics event naming the user, and a
    // critical log line saying an IdP-removed admin retains the role.
    const auto crit = events_of(f, "scim.user.role_demotion_incomplete");
    REQUIRE(crit.size() == 1);
    CHECK(crit[0].severity == Severity::kCritical);
    CHECK(crit[0].attributes.value("username", "") == retained);
    CHECK(capture.text().find("IdP-removed admin '" + retained + "'") != std::string::npos);
    CHECK(capture.text().find("retains or may retain role") != std::string::npos);
    // A StoreFailure is INDETERMINATE (the write may have committed): the event says "unknown",
    // never the false "role_applied":false, and the log does not claim the change did not apply.
    REQUIRE(crit[0].attributes.contains("role_applied"));
    CHECK(crit[0].attributes["role_applied"] == "unknown");
    CHECK(crit[0].attributes["session_wipe_failed"] == "unknown"); // the wipe state is unknown too
    // The failure AUDIT row carries the same marker, so it never reads like a definite no-apply.
    REQUIRE(!retained.empty()); // the lookup below indexes by it
    const auto retained_id =
        ids[static_cast<std::size_t>(std::find(names.begin(), names.end(), retained) -
                                     names.begin())];
    std::vector<AuditEvent> fail_rows;
    for (const auto& r : audit_rows(f, "scim.user.role_changed", retained_id))
        if (r.result == "failure") // the earlier promotion's success row is not the subject
            fail_rows.push_back(r);
    REQUIRE(fail_rows.size() == 1);
    CHECK(fail_rows[0].detail.find(" role_applied=unknown") != std::string::npos);
    CHECK(fail_rows[0].detail.find("role_changed=true") == std::string::npos);
    CHECK(capture.text().find("may not have completed") != std::string::npos);
    CHECK(capture.text().find("the role change may not have applied") != std::string::npos);
    CHECK(capture.text().find("did NOT complete") == std::string::npos);
    CHECK(capture.text().find("role change did NOT apply") == std::string::npos);
}

TEST_CASE("ScimRoutes: a refused group-derived demotion raises the critical analytics event "
          "(#4966)",
          "[pg][scim][routes][lastadmin][groups]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "crt"}})->body);
    const auto user_id = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}})->body);
    const auto group_id = group["id"].get<std::string>();
    json add_body{{"Operations",
                   json::array({{{"op", "add"},
                                 {"path", "members"},
                                 {"value", json::array({{{"value", user_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, add_body)->status == 200);
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated); // crt is now the ONLY active admin account

    json remove_body{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + user_id + "\"]"}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, remove_body)->status == 200);
    // The IdP repeats the sync cycle: the member is re-added (no role change, still admin) and
    // removed again, so the demotion is attempted and refused a second time.
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, add_body)->status == 200);
    REQUIRE(f.patch("/scim/v2/Groups/" + group_id, remove_body)->status == 200);

    // Every refusal escalates (an IdP-demoted person keeps admin; the operator must act).
    CHECK(audit_rows(f, kRefusedAction, user_id).size() == 2);
    CHECK(scim_refused(f) == 2.0);
    // Each refused request says so: a summary row, and a group success row that is NOT complete.
    const auto summaries = audit_rows(f, "scim.group.recompute_incomplete", group_id);
    REQUIRE(summaries.size() == 2);
    for (const auto& r : summaries) {
        CHECK(r.result == "partial");
        CHECK(detail_field(r.detail, "refused") == "1");
        CHECK(detail_field(r.detail, "refused_users") == "crt");
    }
    std::size_t incomplete_updates = 0;
    for (const auto& r : audit_rows(f, "scim.group.updated", group_id))
        if (r.detail == "recompute=incomplete")
            ++incomplete_updates;
    CHECK(incomplete_updates == 2); // the two removals; the two re-adds are complete
    const auto crit = events_of(f, kRefusedAction);
    REQUIRE(crit.size() == 2);
    for (const auto& e : crit) {
        CHECK(e.severity == Severity::kCritical);
        CHECK(e.attributes.value("username", "") == "crt");
        CHECK(e.attributes.value("group_derived_demotion", false));
    }
    CHECK(f.auth_mgr.get_user_role("crt").value() == auth::Role::admin);
}

TEST_CASE("ScimRoutes: a Group change whose recompute reaches every member says "
          "recompute=complete on all four handlers (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto h1 = json::parse(f.post("/scim/v2/Users", {{"userName", "h1"}})->body)["id"]
                        .get<std::string>();
    const auto h2 = json::parse(f.post("/scim/v2/Users", {{"userName", "h2"}})->body)["id"]
                        .get<std::string>();
    const auto member_list = [](const std::string& id) {
        return json::array({{{"value", id}}});
    };

    auto created = f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                              {"members", member_list(h1)}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    CHECK(f.auth_mgr.get_user_role("h1").value() == auth::Role::admin);
    CHECK(only_detail(f, "scim.group.created", gid) == "recompute=complete");

    // PUT swaps h1 for h2: a demotion and a promotion, both landed.
    REQUIRE(f.put("/scim/v2/Groups/" + gid,
                  {{"displayName", "Yuzu-Admins"}, {"members", member_list(h2)}})->status == 200);
    CHECK(f.auth_mgr.get_user_role("h1").value() == auth::Role::user);
    CHECK(f.auth_mgr.get_user_role("h2").value() == auth::Role::admin);

    json add_h1{{"Operations", json::array({{{"op", "add"}, {"path", "members"},
                                             {"value", member_list(h1)}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + gid, add_h1)->status == 200);
    CHECK(f.auth_mgr.get_user_role("h1").value() == auth::Role::admin);

    REQUIRE(f.del("/scim/v2/Groups/" + gid)->status == 204);
    CHECK(f.auth_mgr.get_user_role("h1").value() == auth::Role::user);
    CHECK(f.auth_mgr.get_user_role("h2").value() == auth::Role::user);

    for (const auto& r : audit_rows(f, "scim.group.updated", gid))
        CHECK(r.detail == "recompute=complete");
    CHECK(audit_rows(f, "scim.group.updated", gid).size() == 2);
    CHECK(only_detail(f, "scim.group.deleted", gid) == "recompute=complete");
    CHECK(audit_rows(f, "scim.group.recompute_incomplete", gid).empty());
    CHECK(recompute_skipped(f, "promotion") == 0.0);
    CHECK(recompute_skipped(f, "undetermined") == 0.0);
}

TEST_CASE("ScimRoutes: a Group request recomputes its REMOVED members before the kept ones, so a "
          "failing store is spent on the demotion first (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][order]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins",
              std::chrono::milliseconds(300)};
    // The store lists a group's members by ascending scim_id. Give the KEPT member the smaller id,
    // so a naive old-then-new order would recompute it before the removed one.
    std::vector<std::pair<std::string, std::string>> users; // (scim_id, username)
    for (const char* name : {"ordx", "ordy"})
        users.emplace_back(json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body)["id"]
                               .get<std::string>(),
                           name);
    std::sort(users.begin(), users.end());
    const auto& [kept_id, kept_name] = users[0];
    const auto& [removed_id, removed_name] = users[1];

    auto created = f.post(
        "/scim/v2/Groups",
        {{"displayName", "Yuzu-Admins"},
         {"members", json::array({{{"value", kept_id}}, {{"value", removed_id}}})}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    // The kept member needs a PROMOTION again (its role was lowered out of band); the removed one
    // is an admin the IdP is taking away: a DEMOTION.
    REQUIRE(f.auth_mgr.update_role_checked(kept_name, auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated);
    REQUIRE(f.auth_mgr.get_user_role(removed_name).value() == auth::Role::admin);

    std::unique_ptr<httplib::Response> res;
    {
        yuzu::test::HeldLocks hold(f.auth_db.pool());
        hold.lock_rbac_enabled();
        yuzu::test::Workers workers([&] { hold.rollback(); });
        workers.add([&] {
            res = f.put("/scim/v2/Groups/" + gid,
                        {{"displayName", "Yuzu-Admins"},
                         {"members", json::array({{{"value", kept_id}}})}});
        });
        workers.join_all();
    }
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    // The removed member went FIRST: its demotion paid the wait and failed, which then skipped the
    // kept member's promotion. The other order fails BOTH members and skips nothing.
    CHECK(detail_field(summary, "failed") == "1");
    CHECK(detail_field(summary, "failed_users") == removed_name);
    CHECK(detail_field(summary, "skipped_promotions") == "1");
    CHECK(detail_field(summary, "skipped_promotions_users") == kept_name);
    CHECK(only_detail(f, "scim.group.updated", gid) == "recompute=incomplete");
}

TEST_CASE("ScimRoutes: a failed READ in the Group recompute is UNDETERMINED, never silently "
          "'no change': it is counted, named in the summary row and the success row is "
          "incomplete (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][undetermined]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto user_id = json::parse(f.post("/scim/v2/Users", {{"userName", "und"}})->body)["id"]
                             .get<std::string>();
    auto created = f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                              {"members", json::array({{{"value", user_id}}})}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("und").value() == auth::Role::admin);

    // The IdP deletes the admin group. The recompute must demote `und`, but one of its reads
    // fails: it has to be reported, not skipped as if nothing needed doing.
    std::string expected_name = "und";
    std::unique_ptr<httplib::Response> res;
    SECTION("step 1: the SCIM resource read fails") {
        ScimResourcesFault fault(f.auth_db.pool());
        fault.arm();
        res = f.del("/scim/v2/Groups/" + gid);
        fault.repair();
        expected_name = "scim_id:" + user_id;
    }
    SECTION("step 2: the provisioning-source read fails") {
        ProvisioningSourceFault fault(f.auth_db.pool());
        fault.arm();
        res = f.del("/scim/v2/Groups/" + gid);
        fault.repair();
    }
    SECTION("step 3: the group-membership read fails") {
        MembersReadFaultAfterGroupDelete fault(f.auth_db.pool());
        fault.arm();
        res = f.del("/scim/v2/Groups/" + gid);
        fault.repair();
    }
    SECTION("step 4: the current-role read fails") {
        yuzu::test::RoleColumnFault fault(f.auth_db.pool());
        fault.arm();
        res = f.del("/scim/v2/Groups/" + gid);
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 204); // the delete itself committed; the status never changes
    // Nothing was changed: the account is still an admin, and the delete is the only evidence.
    CHECK(f.auth_mgr.get_user_role("und").value() == auth::Role::admin);
    CHECK(audit_rows(f, "scim.user.role_changed", user_id).size() == 1); // the promotion only

    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    CHECK(detail_field(summary, "undetermined") == "1");
    CHECK(detail_field(summary, "undetermined_users") == expected_name);
    CHECK(detail_field(summary, "failed").empty());
    CHECK(detail_field(summary, "skipped_promotions").empty());
    CHECK(recompute_skipped(f, "undetermined") == 1.0);
    CHECK(recompute_skipped(f, "promotion") == 0.0);
    CHECK(only_detail(f, "scim.group.deleted", gid) == "recompute=incomplete");
}

TEST_CASE("ScimRoutes: provisioning answers a retryable 503 when the Administrator-grant read "
          "is unavailable, and 500 when a tombstone's role cannot be read (#4966)",
          "[pg][scim][routes][lastadmin][precheck][storefailure]") {
    Fixture f;
    SECTION("grant read unavailable: 503 + Retry-After, nothing created") {
        const double role_before =
            f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "role"}})
                .value();
        yuzu::test::GrantReadFault fault(f.auth_db.pool());
        fault.arm();
        auto res = f.post("/scim/v2/Users", {{"userName", "gr1"}});
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
        CHECK_FALSE(json::parse(res->body).contains("retry_after_ms"));
        fault.repair();
        CHECK_FALSE(f.auth_db->get_provisioning_source("gr1").has_value());
        CHECK_FALSE(f.scim_store->get_by_username("gr1").has_value());
        const auto rows = audit_rows(f, "scim.user.provisioned", "gr1");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail == "administrator grant check unavailable");
        CHECK(lifecycle_failures(f, "grant_read") == 1.0);
        CHECK(f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "role"}})
                  .value() == role_before + 1);
    }
    SECTION("tombstone role unreadable: 500, never revived") {
        auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "tr1"}})->body);
        REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
        yuzu::test::RoleColumnFault fault(f.auth_db.pool());
        fault.arm();
        auto res = f.post("/scim/v2/Users", {{"userName", "tr1"}});
        REQUIRE(res);
        CHECK(res->status == 500);
        fault.repair();
        CHECK_FALSE(f.auth_mgr.get_user_role("tr1").has_value()); // still a tombstone
        const auto rows = audit_rows(f, "scim.user.provisioned", "tr1");
        REQUIRE_FALSE(rows.empty());
        CHECK(rows.back().detail == "tombstone role unreadable before revive");
    }
}

TEST_CASE("ScimRoutes: PATCH/PUT active:true applies the same pre-checks as a POST revive "
          "(#4966)",
          "[pg][scim][routes][lastadmin][precheck][reactivate]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rea"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.patch("/scim/v2/Users/" + id, deactivate_ops())->status == 200);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("rea").has_value()); // deactivated

    std::unique_ptr<httplib::Response> res;
    std::string expect_detail;
    int expect_status = 404;
    SECTION("a username that now holds an Administrator grant is not reactivated") {
        REQUIRE(f.rbac_guard->assign_role({"user", "rea", "Administrator"}).has_value());
        res = f.patch("/scim/v2/Users/" + id, activate_ops());
        expect_detail = "username holds an Administrator grant";
    }
    SECTION("a tombstone elevated outside SCIM is not reactivated (PUT)") {
        auto lease = f.auth_db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(
            lease.get(), "UPDATE auth.users SET role = 'admin' WHERE username = 'rea'",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
        lease.reset();
        res = f.put("/scim/v2/Users/" + id, {{"userName", "rea"}, {"active", true}});
        expect_detail = "tombstone role is not 'user' for username=rea";
    }
    SECTION("an unreadable grant answer fails closed with a retryable 503") {
        yuzu::test::GrantReadFault fault(f.auth_db.pool());
        fault.arm();
        res = f.patch("/scim/v2/Users/" + id, activate_ops());
        expect_status = 503;
        expect_detail = "administrator grant check unavailable";
        CHECK(res->get_header_value("Retry-After") == "2");
        CHECK(f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", "role"}})
                  .value() == 1.0);
    }
    REQUIRE(res);
    CHECK(res->status == expect_status);
    CHECK_FALSE(f.auth_mgr.get_user_role("rea").has_value()); // never reactivated
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK_FALSE(resource->active);
    const std::string action = expect_status == 404 ? "scim.user.provenance_denied"
                                                    : "scim.user.reactivated";
    const auto rows = audit_rows(f, action, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail == expect_detail);
}

TEST_CASE("ScimRoutes: a Group request that removes members writes ONE crash-breadcrumb log "
          "line naming their SCIM ids; one that removes nobody writes none (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][breadcrumb]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto id_of = [&](const std::string& name) {
        return json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body)["id"]
            .get<std::string>();
    };
    const auto b1 = id_of("bc_one");
    const auto b2 = id_of("bc_two");
    const auto b3 = id_of("bc_three");
    const auto members = [](std::initializer_list<std::string> ids) {
        json a = json::array();
        for (const auto& i : ids)
            a.push_back({{"value", i}});
        return a;
    };
    const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Crumbs"},
                                                            {"members", members({b1, b2, b3})}})
                                     ->body)["id"].get<std::string>();
    const std::string marker = "role recompute starting for";

    SECTION("PUT that removes one member") {
        // Captured at WARN: the line must reach a logger configured with --log-level warn.
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Crumbs"}, {"members", members({b1, b2})}})->status == 200);
        capture.stop();
        const std::string logs = without_sink_crlf(capture.text());
        const auto at = logs.find(marker);
        REQUIRE(at != std::string::npos);
        CHECK(logs.find("[warning] SCIM: Group scim_id=" + gid) != std::string::npos);
        CHECK(logs.find(marker, at + 1) == std::string::npos); // exactly one line
        // The member is named by SCIM id, never by username: the line needs no store read.
        CHECK(logs.find("1 removed member(s): " + b3) != std::string::npos);
        CHECK(logs.find("bc_three", at) == std::string::npos);
        CHECK(logs.find("Group scim_id=" + gid + " membership change committed; " + marker) !=
              std::string::npos);
        CHECK(logs.find(b1, at) == std::string::npos); // kept members are not named
    }
    SECTION("PUT that removes nobody") {
        yuzu::test::LogCapture capture;
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Crumbs"}, {"members", members({b1, b2, b3})}})
                    ->status == 200);
        capture.stop();
        CHECK(capture.text().find(marker) == std::string::npos);
    }
    SECTION("PATCH remove") {
        json ops{{"Operations",
                  json::array({{{"op", "remove"},
                                {"path", "members[value eq \"" + b2 + "\"]"}}})}};
        yuzu::test::LogCapture capture;
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, ops)->status == 200);
        capture.stop();
        CHECK(capture.text().find("1 removed member(s): " + b2) != std::string::npos);
    }
    SECTION("PATCH add removes nobody") {
        json ops{{"Operations", json::array({{{"op", "add"},
                                              {"path", "members"},
                                              {"value", members({b1})}}})}};
        yuzu::test::LogCapture capture;
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, ops)->status == 200);
        capture.stop();
        CHECK(capture.text().find(marker) == std::string::npos);
    }
    SECTION("DELETE names every former member") {
        yuzu::test::LogCapture capture;
        REQUIRE(f.del("/scim/v2/Groups/" + gid)->status == 204);
        capture.stop();
        const std::string logs = capture.text();
        CHECK(logs.find("3 removed member(s): ") != std::string::npos);
        CHECK(logs.find(b1) != std::string::npos);
        CHECK(logs.find(b2) != std::string::npos);
        CHECK(logs.find(b3) != std::string::npos);
    }
}

TEST_CASE("ScimRoutes: a Group rename that flips the admin-group match writes the crash "
          "breadcrumb even when nobody is removed; one that does not writes none (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][breadcrumb]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto id_of = [&](const std::string& name) {
        return json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body)["id"]
            .get<std::string>();
    };
    const auto r1 = id_of("rn_one");
    const auto r2 = id_of("rn_two");
    const json members = json::array({{{"value", r1}}, {{"value", r2}}});
    const std::string marker = "membership change committed; role recompute starting";
    const std::string flip_text =
        "the group rename changes the admin-group match and 2 current member(s) will be "
        "recomputed";
    const auto rename_ops = [](const std::string& to) {
        return json{{"Operations", json::array({{{"op", "replace"},
                                                  {"path", "displayName"},
                                                  {"value", to}}})}};
    };

    SECTION("PATCH rename onto the admin group name") {
        const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Crumbs"},
                                                                {"members", members}})
                                         ->body)["id"].get<std::string>();
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, rename_ops("Yuzu-Admins"))->status == 200);
        capture.stop();
        const std::string logs = without_sink_crlf(capture.text());
        CHECK(logs.find("[warning] SCIM: Group scim_id=" + gid + " " + marker) !=
              std::string::npos);
        CHECK(logs.find(flip_text) != std::string::npos);
        CHECK(logs.find("removed member(s)") == std::string::npos); // nobody was removed
    }
    SECTION("PUT rename away from the admin group name") {
        const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                                                {"members", members}})
                                         ->body)["id"].get<std::string>();
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Crumbs"}, {"members", members}})->status == 200);
        capture.stop();
        const std::string logs = without_sink_crlf(capture.text());
        CHECK(logs.find("Group scim_id=" + gid + " " + marker) != std::string::npos);
        CHECK(logs.find(flip_text) != std::string::npos);
    }
    SECTION("PUT rename that also removes a member writes ONE line with both facts") {
        const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Crumbs"},
                                                                {"members", members}})
                                         ->body)["id"].get<std::string>();
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Yuzu-Admins"},
                       {"members", json::array({{{"value", r1}}})}})->status == 200);
        capture.stop();
        const std::string logs = without_sink_crlf(capture.text());
        const auto at = logs.find(marker);
        REQUIRE(at != std::string::npos);
        CHECK(logs.find(marker, at + 1) == std::string::npos);
        CHECK(logs.find("for 1 removed member(s): " + r2) != std::string::npos);
        CHECK(logs.find("the group rename changes the admin-group match and 1 current member(s) "
                        "will be recomputed") != std::string::npos);
    }
    SECTION("a flipping rename of an EMPTY group writes nothing (no '0 current member(s)' line)") {
        const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Crumbs"}})
                                         ->body)["id"].get<std::string>();
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, rename_ops("Yuzu-Admins"))->status == 200);
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Crumbs"}, {"members", json::array()}})->status == 200);
        capture.stop();
        CHECK(capture.text().find(marker) == std::string::npos);
        CHECK(capture.text().find("0 current member(s)") == std::string::npos);
    }
    SECTION("a rename that does not change the admin-group match writes nothing") {
        const auto gid = json::parse(f.post("/scim/v2/Groups", {{"displayName", "Crumbs"},
                                                                {"members", members}})
                                         ->body)["id"].get<std::string>();
        yuzu::test::LogCapture capture(spdlog::level::warn);
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, rename_ops("Crumbs-Renamed"))->status == 200);
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Crumbs-Again"}, {"members", members}})->status == 200);
        capture.stop();
        CHECK(capture.text().find(marker) == std::string::npos);
    }
}

TEST_CASE("ScimRoutes: the crash-breadcrumb names at most 20 member ids and counts the rest "
          "exactly (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][breadcrumb]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    json members = json::array();
    std::vector<std::string> ids;
    for (int i = 0; i < 22; ++i) {
        const auto name = "bulk" + std::to_string(i);
        ids.push_back(json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body)["id"]
                          .get<std::string>());
        members.push_back({{"value", ids.back()}});
    }
    const auto gid = json::parse(
        f.post("/scim/v2/Groups", {{"displayName", "Crumbs"}, {"members", members}})->body)["id"]
                         .get<std::string>();

    yuzu::test::LogCapture capture;
    REQUIRE(f.put("/scim/v2/Groups/" + gid, {{"displayName", "Crumbs"}, {"members", json::array()}})
                ->status == 200);
    capture.stop();
    const std::string logs = capture.text();
    const auto at = logs.find("22 removed member(s): ");
    REQUIRE(at != std::string::npos);
    const auto eol = logs.find('\n', at);
    const std::string line = logs.substr(at, eol == std::string::npos ? eol : eol - at);
    CHECK(line.find(",+2 more") != std::string::npos);
    std::size_t named = 0;
    for (const auto& id : ids)
        if (line.find(id) != std::string::npos)
            ++named;
    CHECK(named == 20);
}

namespace {

/// A spdlog sink that records what reaches it, counts flushes, and optionally throws on the
/// crash-breadcrumb line (its logger's error handler rethrows, so the exception reaches the
/// caller of `logger->warn`, as a failing format or a broken sink would).
class BreadcrumbProbeSink final : public spdlog::sinks::base_sink<std::mutex> {
public:
    bool throw_on_breadcrumb = false;
    int flushes = 0;
    int breadcrumb_attempts = 0;
    std::vector<std::string> lines;
    int flushes_after_breadcrumb = 0;
    /// Invoked at most ONCE, on the first flush after the breadcrumb line made by
    /// `callback_thread`, from inside flush_(). A flush from any other thread (a background
    /// store thread holding a copy of this logger) is counted but never runs it.
    ///
    /// The real constraint: flush_() runs with this sink's (non-recursive) mutex held, so
    /// anything the callback does that logs through the logger owning this sink on the SAME
    /// thread re-enters sink_it_ and self-deadlocks. The callback must therefore silence that
    /// logger for its duration (the test does) and must not take a lock the logging path holds.
    /// It captures test locals by reference: call `disarm()` before they go out of scope.
    std::function<void()> on_first_flush_after_breadcrumb;
    std::thread::id callback_thread{}; ///< the only thread allowed to run the callback

    /// Drops the callback under the sink mutex, so no later flush can run a closure whose
    /// captures have been destroyed.
    void disarm() {
        std::lock_guard<std::mutex> lock(mutex_);
        on_first_flush_after_breadcrumb = nullptr;
    }

protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        const std::string text(msg.payload.data(), msg.payload.size());
        if (text.find("role recompute starting") != std::string::npos) {
            ++breadcrumb_attempts;
            seen_breadcrumb_ = true;
            if (throw_on_breadcrumb)
                throw std::runtime_error("injected sink failure");
        }
        lines.push_back(text);
    }
    void flush_() override {
        ++flushes;
        if (seen_breadcrumb_) {
            ++flushes_after_breadcrumb;
            if (!callback_fired_ && on_first_flush_after_breadcrumb &&
                std::this_thread::get_id() == callback_thread) {
                callback_fired_ = true; // strictly one-shot, set before the call
                on_first_flush_after_breadcrumb();
            }
        }
    }

private:
    bool seen_breadcrumb_ = false;
    bool callback_fired_ = false;
};

/// Installs a probe-sink logger as the default logger for its lifetime.
struct BreadcrumbProbe {
    std::shared_ptr<BreadcrumbProbeSink> sink = std::make_shared<BreadcrumbProbeSink>();
    std::shared_ptr<spdlog::logger> logger;
    std::shared_ptr<spdlog::logger> prev = spdlog::default_logger();
    spdlog::level::level_enum prev_level = spdlog::get_level();
    BreadcrumbProbe() {
        logger = std::make_shared<spdlog::logger>("breadcrumb_probe", sink);
        logger->set_level(spdlog::level::trace);
        logger->set_error_handler([](const std::string& msg) { throw std::runtime_error(msg); });
        spdlog::set_default_logger(logger);
        spdlog::set_level(spdlog::level::trace);
    }
    /// Idempotent: the destructor does not re-install `prev` after an explicit stop(), which
    /// would clobber a default logger some later scope installed in between. It also disarms
    /// the sink callback first, so a throwing step or a failed REQUIRE in a test (which unwinds
    /// to the destructor) cannot leave a closure over dead test locals armed.
    void stop() {
        if (stopped_)
            return;
        stopped_ = true;
        sink->disarm();
        spdlog::set_default_logger(prev);
        spdlog::set_level(prev_level);
    }
    ~BreadcrumbProbe() { stop(); }

private:
    bool stopped_ = false;
};

} // namespace

TEST_CASE("ScimRoutes: the crash-breadcrumb flushes the logger right after its line, before "
          "the first member is recomputed (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][breadcrumb]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto uid = json::parse(f.post("/scim/v2/Users", {{"userName", "fl_admin"}})->body)["id"]
                         .get<std::string>();
    const auto gid =
        json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                               {"members", json::array({{{"value", uid}}})}})
                        ->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("fl_admin").value() == auth::Role::admin);
    BreadcrumbProbe probe;
    // The removed member is demoted by the recompute loop. At the first flush after the
    // breadcrumb line the demotion must NOT have happened yet: the flush precedes the loop, so a
    // SIGKILL inside the loop cannot lose a line still sitting in a buffer.
    //
    // The callback runs under the sink mutex, so it reads the role with AuthDB::get_user (a
    // plain store read) rather than AuthManager::get_user_role, whose error paths log, and it
    // silences the probe logger for its duration: a Postgres blip inside the read would
    // otherwise log through this very sink and self-deadlock the test instead of failing it.
    std::optional<auth::Role> role_at_first_flush;
    probe.sink->callback_thread = std::this_thread::get_id();
    probe.sink->on_first_flush_after_breadcrumb = [&] {
        // RAII: a throwing get_user must not leave the probe logger silenced.
        struct LevelGuard {
            spdlog::logger& l;
            explicit LevelGuard(spdlog::logger& lg) : l(lg) { l.set_level(spdlog::level::off); }
            ~LevelGuard() { l.set_level(spdlog::level::trace); }
        } silence{*probe.logger};
        if (auto u = f.auth_db->get_user("fl_admin"))
            role_at_first_flush = u->role;
    };
    // probe.stop() (or the destructor, if the REQUIRE throws) disarms the callback before the
    // closure's captures die.
    REQUIRE(f.put("/scim/v2/Groups/" + gid,
                  {{"displayName", "Yuzu-Admins"}, {"members", json::array()}})
                ->status == 200);
    probe.stop();
    CHECK(probe.sink->breadcrumb_attempts == 1);
    CHECK(probe.sink->flushes_after_breadcrumb >= 1);
    REQUIRE(role_at_first_flush.has_value());
    CHECK(*role_at_first_flush == auth::Role::admin);
    CHECK(f.auth_mgr.get_user_role("fl_admin").value() == auth::Role::user); // demoted after
}

TEST_CASE("ScimRoutes: a logger that throws on the crash-breadcrumb does not skip the recompute "
          "(#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][breadcrumb]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto uid = json::parse(f.post("/scim/v2/Users", {{"userName", "th_admin"}})->body)["id"]
                         .get<std::string>();
    const auto gid =
        json::parse(f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                               {"members", json::array({{{"value", uid}}})}})
                        ->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("th_admin").value() == auth::Role::admin);

    BreadcrumbProbe probe;
    probe.sink->throw_on_breadcrumb = true;
    const auto res = f.put("/scim/v2/Groups/" + gid,
                           {{"displayName", "Yuzu-Admins"}, {"members", json::array()}});
    probe.stop();
    REQUIRE(res);
    CHECK(res->status == 200); // the helper swallowed the logger failure
    CHECK(probe.sink->breadcrumb_attempts == 1);
    // The recompute loop still ran: the removed member was demoted and the request says complete.
    CHECK(f.auth_mgr.get_user_role("th_admin").value() == auth::Role::user);
    CHECK(only_detail(f, "scim.group.updated", gid) == "recompute=complete");
}

TEST_CASE("ScimRoutes: replacing the ONLY administrator in ONE Group change keeps the old one "
          "(the guard refuses, the recompute is incomplete) while the new one is promoted; the "
          "same replacement as TWO changes demotes the old one completely (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][replace]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto old_id = json::parse(f.post("/scim/v2/Users", {{"userName", "hpa"}})->body)["id"]
                            .get<std::string>();
    const auto new_id = json::parse(f.post("/scim/v2/Users", {{"userName", "hpb"}})->body)["id"]
                            .get<std::string>();
    auto created = f.post("/scim/v2/Groups",
                          {{"displayName", "Yuzu-Admins"},
                           {"members", json::array({{{"value", old_id}}})}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("hpa").value() == auth::Role::admin);
    // hpa is now the ONLY active local admin account: no other administrator exists to take over.
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated);
    const auto replace_ops = json{{"Operations",
                                   json::array({{{"op", "remove"},
                                                 {"path", "members[value eq \"" + old_id + "\"]"}},
                                                {{"op", "add"},
                                                 {"path", "members"},
                                                 {"value", json::array({{{"value", new_id}}})}}})}};

    SECTION("ONE change removes hpa and adds hpb (PUT)") {
        REQUIRE(f.put("/scim/v2/Groups/" + gid,
                      {{"displayName", "Yuzu-Admins"},
                       {"members", json::array({{{"value", new_id}}})}})->status == 200);
    }
    SECTION("ONE change removes hpa and adds hpb (PATCH)") {
        REQUIRE(f.patch("/scim/v2/Groups/" + gid, replace_ops)->status == 200);
    }
    // Removed members are recomputed first: hpa's demotion ran while hpb was still a plain user,
    // so the guard refused it; hpb was promoted afterwards. Both end up administrators, loudly.
    CHECK(f.auth_mgr.get_user_role("hpa").value() == auth::Role::admin);
    CHECK(f.auth_mgr.get_user_role("hpb").value() == auth::Role::admin);
    const auto refused = audit_rows(f, kRefusedAction, old_id);
    REQUIRE(refused.size() == 1);
    CHECK(scim_refused(f) == 1.0);
    CHECK(only_detail(f, "scim.group.updated", gid) == "recompute=incomplete");
    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    CHECK(detail_field(summary, "refused") == "1");
    CHECK(detail_field(summary, "refused_users") == "hpa");
    CHECK(detail_field(summary, "failed").empty());
    CHECK(events_of(f, kRefusedAction).size() == 1);
}

TEST_CASE("ScimRoutes: replacing the ONLY administrator as TWO Group changes (add the new one, "
          "then remove the old one) demotes the old one and says recompute=complete both times "
          "(#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][replace]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    const auto old_id = json::parse(f.post("/scim/v2/Users", {{"userName", "hpc"}})->body)["id"]
                            .get<std::string>();
    const auto new_id = json::parse(f.post("/scim/v2/Users", {{"userName", "hpd"}})->body)["id"]
                            .get<std::string>();
    auto created = f.post("/scim/v2/Groups",
                          {{"displayName", "Yuzu-Admins"},
                           {"members", json::array({{{"value", old_id}}})}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.update_role_checked("spare_admin", auth::Role::user) ==
            auth::UpdateRoleOutcome::Updated); // hpc is the ONLY active administrator

    const json add_new{{"Operations",
                        json::array({{{"op", "add"},
                                      {"path", "members"},
                                      {"value", json::array({{{"value", new_id}}})}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + gid, add_new)->status == 200);
    CHECK(f.auth_mgr.get_user_role("hpd").value() == auth::Role::admin);
    CHECK(f.auth_mgr.get_user_role("hpc").value() == auth::Role::admin);

    const json remove_old{
        {"Operations",
         json::array({{{"op", "remove"}, {"path", "members[value eq \"" + old_id + "\"]"}}})}};
    REQUIRE(f.patch("/scim/v2/Groups/" + gid, remove_old)->status == 200);
    CHECK(f.auth_mgr.get_user_role("hpc").value() == auth::Role::user);
    CHECK(f.auth_mgr.get_user_role("hpd").value() == auth::Role::admin);

    const auto updated = audit_rows(f, "scim.group.updated", gid);
    REQUIRE(updated.size() == 2);
    for (const auto& r : updated)
        CHECK(r.detail == "recompute=complete");
    CHECK(audit_rows(f, "scim.group.recompute_incomplete", gid).empty());
    CHECK(audit_rows(f, kRefusedAction, old_id).empty());
    CHECK(scim_refused(f) == 0.0);
}

TEST_CASE("ScimRoutes: a Group DELETE whose demotion lands but whose durable session wipe fails "
          "is reported incomplete, with the role applied and the escalation saying so (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][wipefailed]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    f.use_session_store();
    const auto uid = json::parse(f.post("/scim/v2/Users", {{"userName", "wgd"}})->body)["id"]
                         .get<std::string>();
    auto created = f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"},
                                              {"members", json::array({{{"value", uid}}})}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();
    REQUIRE(f.auth_mgr.get_user_role("wgd").value() == auth::Role::admin);
    // The member holds a live (durable) session: the demotion must wipe it.
    REQUIRE_FALSE(f.auth_mgr.create_local_session_for_test("wgd", auth::Role::admin, false).empty());

    yuzu::test::LogCapture capture;
    f.wipe_fault.arm();
    const auto res = f.del("/scim/v2/Groups/" + gid);
    f.wipe_fault.repair();
    capture.stop();
    REQUIRE(res);
    CHECK(res->status == 204); // the Group DELETE itself committed

    // The role change DID commit; only the durable session wipe failed.
    CHECK(f.auth_mgr.get_user_role("wgd").value() == auth::Role::user);
    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    CHECK(detail_field(summary, "failed") == "1");
    CHECK(detail_field(summary, "failed_users") == "wgd");
    CHECK(only_detail(f, "scim.group.deleted", gid) == "recompute=incomplete");
    CHECK(f.metrics.counter("yuzu_scim_role_change_failures_total").value() == 1.0);

    std::vector<AuditEvent> fail_rows;
    for (const auto& r : audit_rows(f, "scim.user.role_changed", uid))
        if (r.result == "failure")
            fail_rows.push_back(r);
    REQUIRE(fail_rows.size() == 1);
    CHECK(fail_rows[0].detail.find(" role_changed=true session_wipe_failed=true") !=
          std::string::npos);

    const auto crit = events_of(f, "scim.user.role_demotion_incomplete");
    REQUIRE(crit.size() == 1);
    CHECK(crit[0].severity == Severity::kCritical);
    REQUIRE(crit[0].attributes.contains("role_applied"));
    CHECK(crit[0].attributes["role_applied"] == true);
    CHECK(crit[0].attributes["session_wipe_failed"] == true);
    CHECK(capture.text().find("was applied but the durable session wipe failed") !=
          std::string::npos);
    CHECK(capture.text().find("the role IS changed but its durable session wipe failed") !=
          std::string::npos);
    CHECK(capture.text().find("did NOT complete") == std::string::npos);
}

TEST_CASE("ScimRoutes: the Group summary row names at most 20 members per class and counts the "
          "rest exactly (#4966)",
          "[pg][scim][routes][lastadmin][groups][recompute][undetermined]") {
    Fixture f{/*broken_audit=*/false, /*scim_admin_group=*/"Yuzu-Admins"};
    constexpr std::size_t kMembers = 22; // two more than the 20 that are named
    json members = json::array();
    std::set<std::string> ids;
    for (std::size_t i = 0; i < kMembers; ++i) {
        auto u = json::parse(
            f.post("/scim/v2/Users", {{"userName", "cap" + std::to_string(i)}})->body);
        ids.insert(u["id"].get<std::string>());
        members.push_back({{"value", u["id"]}});
    }
    auto created = f.post("/scim/v2/Groups", {{"displayName", "Yuzu-Admins"}, {"members", members}});
    REQUIRE(created->status == 201);
    const auto gid = json::parse(created->body)["id"].get<std::string>();

    // Every member's SCIM resource read fails, so each is UNDETERMINED and named `scim_id:<id>`.
    std::unique_ptr<httplib::Response> res;
    {
        ScimResourcesFault fault(f.auth_db.pool());
        fault.arm();
        res = f.del("/scim/v2/Groups/" + gid);
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 204);

    const auto summary = only_detail(f, "scim.group.recompute_incomplete", gid);
    const std::string head = "members=22 undetermined=22 undetermined_users=";
    const std::string tail = ",+2 more";
    REQUIRE(summary.rfind(head, 0) == 0);
    const auto tail_pos = summary.find(tail);
    REQUIRE(tail_pos != std::string::npos);
    // Exactly 20 distinct names, every one a real member, then the exact remainder.
    const std::string listed = summary.substr(head.size(), tail_pos - head.size());
    std::set<std::string> named;
    for (std::size_t start = 0; start <= listed.size();) {
        const auto comma = listed.find(',', start);
        const auto end = comma == std::string::npos ? listed.size() : comma;
        named.insert(listed.substr(start, end - start));
        start = end + 1;
    }
    CHECK(named.size() == 20);
    for (const auto& n : named) {
        INFO(n);
        CHECK(n.rfind("scim_id:", 0) == 0);
        CHECK(ids.count(n.substr(std::string("scim_id:").size())) == 1);
    }
    CHECK(recompute_skipped(f, "undetermined") == 22.0);
    CHECK(only_detail(f, "scim.group.deleted", gid) == "recompute=incomplete");
}

TEST_CASE("RefusalLogThrottle: one warn per key per interval, bounded memory, clock-injected "
          "(#4966)",
          "[scim][lastadmin][throttle]") {
    using namespace std::chrono;
    RefusalLogThrottle t(seconds(60), /*max_keys=*/2);
    const auto t0 = RefusalLogThrottle::Clock::now();

    CHECK(t.should_warn("a", t0));                    // first sighting warns
    CHECK_FALSE(t.should_warn("a", t0 + seconds(1))); // within the window: demoted
    CHECK_FALSE(t.should_warn("a", t0 + seconds(59)));
    CHECK(t.should_warn("a", t0 + seconds(60)));       // window elapsed: warns again
    CHECK(t.should_warn("b", t0 + seconds(60)));       // keys are independent
    // The table is full of live keys: a third key is demoted, never tracked, never unbounded.
    CHECK_FALSE(t.should_warn("c", t0 + seconds(61)));
    CHECK_FALSE(t.should_warn("c", t0 + seconds(62)));
    // Once the old keys age out, the table accepts a new one again.
    CHECK(t.should_warn("c", t0 + seconds(130)));
}

// ── #4068 (CC6.8): the desync-repair read answering with a STORE ERROR ─────────────────────────
//
// PUT/PATCH `active:false` on a resource whose mirror already reads inactive must verify the REAL
// account state before taking the "already deprovisioned" no-op. A store ERROR on that read is not
// "genuinely inactive": the old `has_value()` branch took the no-op (a 200 reporting the
// deprovision complete while the account may still be live). The fault moves ONLY `auth.users`
// aside, so the SCIM mirror, the bearer token and the audit store keep working and the 503 can
// only come from the new branch. RAII-restored.

namespace {

class AuthUsersFault : public yuzu::test::SqlFault {
public:
    explicit AuthUsersFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool, "ALTER TABLE auth.users RENAME TO users_4068_gone",
                   "ALTER TABLE auth.users_4068_gone RENAME TO users") {}
};

/// The `scim.user.deactivated` rows of one resource, keyed by `scim_id` like every row of that
/// action.
std::vector<AuditEvent> deactivated_failure_rows(Fixture& f, const std::string& scim_id) {
    std::vector<AuditEvent> out;
    for (auto& r : audit_rows(f, "scim.user.deactivated", scim_id))
        if (r.result == "failure")
            out.push_back(std::move(r));
    return out;
}

double get_user_role_store_errors(Fixture& f) {
    return f.metrics.counter("yuzu_auth_get_user_role_store_error_total").value();
}

/// Hold every connection of the Fixture pool (a bounded probe per lease).
std::vector<yuzu::server::pg::PgPool::Lease> drain_fixture_pool(yuzu::server::pg::PgPool& pool) {
    std::vector<yuzu::server::pg::PgPool::Lease> held;
    for (int i = 0; i < 64; ++i) {
        auto lease = pool.try_acquire_for(std::chrono::milliseconds(50));
        if (!lease)
            break;
        held.push_back(std::move(lease));
    }
    // The Fixture pool (AuthDbPg) has 4 connections: a short drain would let the request
    // succeed and turn the 401 assertion into a flake, so fail loudly instead.
    REQUIRE(held.size() == 4);
    return held;
}

} // namespace

TEST_CASE("ScimRoutes: PATCH active=false on a desynced mirror answers a retryable 503, not the "
          "no-op, when the auth store cannot confirm the account state (#4068)",
          "[pg][scim][routes][patch][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ursa"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->set_active(id, false)); // mirror inactive, account live
    const auto errors_before = get_user_role_store_errors(f);

    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};
    AuthUsersFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = f.patch("/scim/v2/Users/" + id, patch_body);
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("authorization store unavailable") != std::string::npos);

    // The refusal is the NEW branch's: one failure row keyed by scim_id, the store-error counter
    // moved, and nothing was repaired (the account is still live).
    const auto rows = deactivated_failure_rows(f, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.starts_with("store_unavailable"));
    CHECK(get_user_role_store_errors(f) == errors_before + 1);
    CHECK(f.auth_mgr.get_user_role("ursa").has_value());

    // A retry once the store is healthy completes the deactivation.
    auto retry = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(retry);
    CHECK(retry->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("ursa").has_value());
}

TEST_CASE("ScimRoutes: PUT active=false on a desynced mirror answers a retryable 503, not the "
          "no-op, when the auth store cannot confirm the account state (#4068)",
          "[pg][scim][routes][put][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "ursula2"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->set_active(id, false)); // mirror inactive, account live
    const auto errors_before = get_user_role_store_errors(f);

    AuthUsersFault fault{f.auth_db.pool()};
    fault.arm();
    auto res = f.put("/scim/v2/Users/" + id, {{"userName", "ursula2"}, {"active", false}});
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("authorization store unavailable") != std::string::npos);

    const auto rows = deactivated_failure_rows(f, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].detail.starts_with("store_unavailable"));
    CHECK(get_user_role_store_errors(f) == errors_before + 1);
    CHECK(f.auth_mgr.get_user_role("ursula2").has_value()); // still live, not reported done

    auto retry = f.put("/scim/v2/Users/" + id, {{"userName", "ursula2"}, {"active", false}});
    REQUIRE(retry);
    CHECK(retry->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("ursula2").has_value());
}

// The store-outage cells first pinned as a CHARACTERISATION (governance Gate 5, CH-1) of what the
// #4068 fix did not cover. Both known gaps are now closed: #6836 flipped the provenance cell
// (404 -> 503) and #6835 the bearer cell (401 -> 503). Kept as the compact two-cell regression;
// the all-verbs matrix is in the #6835 tests below.
TEST_CASE("ScimRoutes: the two cells the #4068 fix left open now answer a retryable 503: "
          "provenance (#6836) and a whole-pool outage at bearer validation (#6835)",
          "[pg][scim][routes][patch][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "chara"}})->body);
    const auto id = created["id"].get<std::string>();
    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};

    SECTION("mirror ACTIVE + auth.users unreadable: deactivate()'s provenance check -> 503 "
            "(#6836)") {
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = f.patch("/scim/v2/Users/" + id, patch_body);
        fault.repair();
        REQUIRE(res);
        // #6836: a store error is no longer read as "not ours". It is the retryable 503, so the
        // IdP retries a deprovision that did not happen instead of being told the resource is
        // gone.
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
        CHECK(f.auth_mgr.get_user_role("chara").has_value()); // still live
    }

    SECTION("whole-pool outage: the bearer check fails first -> 503 (#6835)") {
        std::unique_ptr<httplib::Response> res;
        {
            auto held = drain_fixture_pool(f.auth_db.pool());
            REQUIRE_FALSE(held.empty());
            res = f.patch("/scim/v2/Users/" + id, patch_body);
        }
        REQUIRE(res);
        // #6835: validate_token_checked reports Unavailable when it cannot lease, so a pool
        // outage is a retryable 503 and not a credential failure (401) on this surface.
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
        CHECK(f.auth_mgr.get_user_role("chara").has_value());
    }
}

// ── #6836: provenance_ok / deprovision_role_ok tell a store fault from a refusal ─────────────────
//
// `AuthUsersFault` (the whole `auth.users` table unreadable) bites the FIRST guard read
// (`provenance_ok`); `yuzu::test::RoleColumnFault` (only the `role` column unreadable) lets
// `provenance_ok` pass and bites the SECOND (`deprovision_role_ok`), i.e. the mid-handler flap
// of the issue. Both must answer the retryable 503, audit the CALLER's verb as a `failure` with a
// `store_unavailable:` detail, leave the account untouched, and neither count a provenance denial
// nor raise the ADR-2001 D1 "role-refused with a linked identity" escalation, because nothing was
// refused.

namespace {

double provenance_denied_count(Fixture& f) {
    return f.metrics.counter("yuzu_scim_provenance_denied_total").value();
}

double guard_unavailable(Fixture& f, const char* guard) {
    return f.metrics.counter("yuzu_scim_guard_store_unavailable_total", {{"guard", guard}})
        .value();
}

/// One raw statement on the Fixture's auth database (test setup only).
void exec_sql(yuzu::server::pg::PgPool& pool, const char* sql,
              const std::vector<std::string>& params) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    yuzu::server::pg::PgResult r = yuzu::server::pg::exec_params(lease.get(), sql, params);
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

/// The audit rows of one resource for `action` whose `result` is `result`.
std::size_t rows_with_result(Fixture& f, const char* action, const std::string& id,
                             const char* result) {
    std::size_t n = 0;
    for (const auto& r : audit_rows(f, action, id))
        if (r.result == result)
            ++n;
    return n;
}

double d1_escalations(Fixture& f) {
    return f.metrics.counter("yuzu_scim_deprovision_role_refused_with_active_link_total").value();
}

/// A store fault must leave NONE of the refusal signals behind.
void check_no_refusal_signals(Fixture& f, const std::string& id, double denied_before,
                              double d1_before) {
    CHECK(provenance_denied_count(f) == denied_before);
    CHECK(d1_escalations(f) == d1_before);
    CHECK(audit_rows(f, "scim.user.provenance_denied", id).empty());
    CHECK(audit_rows(f, "scim.user.deprovision_role_refused_with_link", id).empty());
    CHECK(events_of(f, "scim.user.deprovision_role_refused_with_link").empty());
}

} // namespace

TEST_CASE("ScimRoutes: a store fault in deactivate()'s provenance or role read answers a "
          "retryable 503, not 404 provenance_denied, and raises no refusal signal (#6836)",
          "[pg][scim][routes][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "petra"}})->body);
    const auto id = created["id"].get<std::string>();
    // A linked identity makes the D1 escalation reachable, so its absence below is meaningful.
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-petra", id));
    const auto denied_before = provenance_denied_count(f);
    const auto d1_before = d1_escalations(f);

    std::unique_ptr<httplib::Response> res;
    std::string expected_detail;
    std::string verb = "scim.user.deactivated";
    std::string guard = "role";
    SECTION("PATCH: auth.users unreadable - the provenance read faults") {
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.patch("/scim/v2/Users/" + id,
                      json{{"Operations", json::array({{{"op", "replace"},
                                                        {"value", {{"active", false}}}}})}});
        fault.repair();
        expected_detail = "store_unavailable: provenance check";
        guard = "provenance";
    }
    SECTION("PATCH: only the role column unreadable - the provenance read passes, the role read "
            "faults mid-handler (the flap)") {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.patch("/scim/v2/Users/" + id,
                      json{{"Operations", json::array({{{"op", "replace"},
                                                        {"value", {{"active", false}}}}})}});
        fault.repair();
        expected_detail = "store_unavailable: role check";
    }
    SECTION("PUT active:false: the role read faults") {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.put("/scim/v2/Users/" + id, {{"userName", "petra"}, {"active", false}});
        fault.repair();
        expected_detail = "store_unavailable: role check";
    }
    SECTION("DELETE of an ACTIVE resource: the role read faults (the D1 delete site)") {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.del("/scim/v2/Users/" + id);
        fault.repair();
        expected_detail = "store_unavailable: role check";
        verb = "scim.user.deleted";
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("authorization store unavailable") != std::string::npos);

    // The caller's own verb carries the failure, keyed by scim_id.
    const auto rows = audit_rows(f, verb, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.starts_with(expected_detail));

    check_no_refusal_signals(f, id, denied_before, d1_before);
    // The outage-proof signal: exactly the failing guard's counter moved, once.
    CHECK(guard_unavailable(f, guard.c_str()) == 1.0);
    CHECK(guard_unavailable(f, guard == "role" ? "provenance" : "role") == 0.0);

    // Nothing mutated: the account is live and the mapping is still there and active.
    CHECK(f.auth_mgr.get_user_role("petra").has_value());
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK(resource->active);
}

TEST_CASE("ScimRoutes: a store fault in the provenance read of an externalId-only PUT or PATCH, "
          "and of a reactivation, answers a retryable 503 (#6836)",
          "[pg][scim][routes][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "quinn"}})->body);
    const auto id = created["id"].get<std::string>();
    const auto denied_before = provenance_denied_count(f);

    std::unique_ptr<httplib::Response> res;
    std::string verb = "scim.user.updated";
    SECTION("PUT with active unchanged (the L3 provenance re-check)") {
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.put("/scim/v2/Users/" + id,
                    {{"userName", "quinn"}, {"active", true}, {"externalId", "ext-1"}});
        fault.repair();
    }
    SECTION("PATCH externalId only") {
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.patch("/scim/v2/Users/" + id,
                      json{{"Operations", json::array({{{"op", "replace"},
                                                        {"path", "externalId"},
                                                        {"value", "ext-2"}}})}});
        fault.repair();
    }
    SECTION("DELETE of an already-INACTIVE resource") {
        REQUIRE(f.scim_store->set_active(id, false));
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.del("/scim/v2/Users/" + id);
        fault.repair();
        verb = "scim.user.deleted";
    }
    SECTION("PUT active:true on an inactive mirror (reactivation)") {
        REQUIRE(f.scim_store->set_active(id, false));
        AuthUsersFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.put("/scim/v2/Users/" + id, {{"userName", "quinn"}, {"active", true}});
        fault.repair();
        verb = "scim.user.reactivated";
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(provenance_denied_count(f) == denied_before);
    CHECK(audit_rows(f, "scim.user.provenance_denied", id).empty());
    const auto rows = audit_rows(f, verb, id);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.starts_with("store_unavailable: provenance check"));
    CHECK(f.auth_mgr.get_user_role("quinn").has_value());
}

TEST_CASE("ScimRoutes: a genuine provenance or role refusal is still 404 and still raises its "
          "signals (#6836 regression guard)",
          "[pg][scim][routes][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rhea"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-rhea", id));
    REQUIRE(f.auth_mgr.update_role("rhea", auth::Role::admin));
    const auto denied_before = provenance_denied_count(f);
    const auto d1_before = d1_escalations(f);

    auto res = f.patch("/scim/v2/Users/" + id,
                       json{{"Operations", json::array({{{"op", "replace"},
                                                         {"value", {{"active", false}}}}})}});
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->get_header_value("Retry-After").empty());
    CHECK(provenance_denied_count(f) == denied_before + 1.0);
    CHECK(d1_escalations(f) == d1_before + 1.0);
    CHECK(audit_rows(f, "scim.user.provenance_denied", id).size() == 1);
    CHECK(f.auth_mgr.get_user_role("rhea").value() == auth::Role::admin);
}

// The role check of the externalId-only PUT/PATCH (the L3 guard) is a DIFFERENT call site from
// deactivate()'s: flipping its `!= GuardVerdict::Ok` to `== Refused` would let the mutation run
// with the role unverified, and no other test would notice.
TEST_CASE("ScimRoutes: a store fault in the ROLE check of an externalId-only PUT or PATCH of an "
          "ACTIVE resource answers 503 and leaves externalId unchanged (#6836)",
          "[pg][scim][routes][store-error]") {
    Fixture f;
    auto created = json::parse(
        f.post("/scim/v2/Users", {{"userName", "tamsin"}, {"externalId", "ext-before"}})->body);
    const auto id = created["id"].get<std::string>();
    const auto denied_before = provenance_denied_count(f);

    std::unique_ptr<httplib::Response> res;
    SECTION("PUT") {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.put("/scim/v2/Users/" + id,
                    {{"userName", "tamsin"}, {"active", true}, {"externalId", "ext-after"}});
        fault.repair();
    }
    SECTION("PATCH") {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.patch("/scim/v2/Users/" + id,
                      json{{"Operations", json::array({{{"op", "replace"},
                                                        {"path", "externalId"},
                                                        {"value", "ext-after"}}})}});
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(provenance_denied_count(f) == denied_before);
    CHECK(guard_unavailable(f, "role") == 1.0);

    const auto rows = audit_rows(f, "scim.user.updated", id);
    REQUIRE(rows.size() == 1); // the failure row only: no success row, the mutation never ran
    CHECK(rows[0].result == "failure");
    CHECK(rows[0].detail.starts_with("store_unavailable: role check"));

    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK(resource->external_id == "ext-before");
}

// The DEFINITIVE side of the three-way split. If `is_store_unavailable` were ever widened to
// UserNotFound / InvalidUsername, these 404s would become a permanent 503 retry loop.
TEST_CASE("ScimRoutes: a DEFINITIVE negative in the provenance or role read is still a 404 "
          "refusal, never a retryable 503 (#6836)",
          "[pg][scim][routes][deprovision]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "uma"}})->body);
    const auto id = created["id"].get<std::string>();
    const auto denied_before = provenance_denied_count(f);

    SECTION("role read: the auth account is already inactive, the mirror still says active "
            "(the #5214 convergence state)") {
        REQUIRE(f.auth_mgr.remove_user_checked("uma") == auth::RemoveUserOutcome::Removed);
    }
    SECTION("provenance read: the auth row is gone entirely (UserNotFound)") {
        exec_sql(f.auth_db.pool(), "DELETE FROM auth.users WHERE username = $1", {"uma"});
    }
    auto res = f.patch("/scim/v2/Users/" + id,
                       json{{"Operations", json::array({{{"op", "replace"},
                                                         {"value", {{"active", false}}}}})}});
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->get_header_value("Retry-After").empty());
    CHECK(provenance_denied_count(f) == denied_before + 1.0);
    CHECK(audit_rows(f, "scim.user.provenance_denied", id).size() == 1);
    CHECK(guard_unavailable(f, "provenance") == 0.0);
    CHECK(guard_unavailable(f, "role") == 0.0);
}

// "A retry repairs it" is the headline claim of the 503: pin it end to end.
TEST_CASE("ScimRoutes: the IdP's retry after a guard store fault completes the deprovision "
          "(#6836)",
          "[pg][scim][routes][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "vera"}})->body);
    const auto id = created["id"].get<std::string>();
    json patch_body{{"Operations", json::array({{{"op", "replace"},
                                                 {"value", {{"active", false}}}}})}};

    std::unique_ptr<httplib::Response> faulted;
    {
        yuzu::test::RoleColumnFault fault{f.auth_db.pool()};
        fault.arm();
        faulted = f.patch("/scim/v2/Users/" + id, patch_body);
        fault.repair();
    }
    REQUIRE(faulted);
    CHECK(faulted->status == 503);
    CHECK(f.auth_mgr.get_user_role("vera").has_value());

    auto retry = f.patch("/scim/v2/Users/" + id, patch_body);
    REQUIRE(retry);
    CHECK(retry->status == 200);
    CHECK_FALSE(f.auth_mgr.get_user_role("vera").has_value()); // deactivated
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK_FALSE(resource->active);
    // One failure row for the faulted attempt, exactly one success row for the completed one.
    CHECK(rows_with_result(f, "scim.user.deactivated", id, "failure") == 1);
    CHECK(rows_with_result(f, "scim.user.deactivated", id, "success") == 1);
    CHECK(provenance_denied_count(f) == 0.0);
}

namespace {

/// A ONE-SHOT flap: `auth.users.provisioning_source` is renamed away when the transaction that
/// DEACTIVATES an account commits (a deferred constraint trigger, the
/// `MembersReadFaultAfterGroupDelete` pattern). The provenance and role reads that precede the
/// deactivation therefore pass, and only a LATER provenance read faults. A plain rename fault
/// cannot do this: it breaks both reads. Inert for every other statement.
class ProvenanceFaultAfterDeactivation : public yuzu::test::SqlFault {
public:
    explicit ProvenanceFaultAfterDeactivation(yuzu::server::pg::PgPool& pool)
        : SqlFault(
              pool,
              "DO $do$ BEGIN "
              "EXECUTE $f$CREATE OR REPLACE FUNCTION public.yuzu_test_after_deactivation() "
              "RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN "
              "EXECUTE 'ALTER TABLE auth.users RENAME COLUMN provisioning_source TO "
              "prov_src_gone'; RETURN NULL; END $b$$f$; "
              "EXECUTE $f$CREATE CONSTRAINT TRIGGER yuzu_test_after_deactivation AFTER UPDATE ON "
              "auth.users DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
              "WHEN (OLD.is_active AND NOT NEW.is_active) "
              "EXECUTE FUNCTION public.yuzu_test_after_deactivation()$f$; "
              "END $do$",
              "DO $do$ BEGIN "
              "DROP TRIGGER IF EXISTS yuzu_test_after_deactivation ON auth.users; "
              "DROP FUNCTION IF EXISTS public.yuzu_test_after_deactivation(); "
              "IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'auth' "
              "AND table_name = 'users' AND column_name = 'prov_src_gone') THEN "
              "ALTER TABLE auth.users RENAME COLUMN prov_src_gone TO provisioning_source; "
              "END IF; END $do$") {}
};

} // namespace

// The post-transition window: PUT ALWAYS re-checks provenance after deactivate(). The 503 is then
// returned for a request whose deactivation already committed (so "the failing guard changed
// nothing" is true, "the request changed nothing" is not). The retry must converge and must not
// deactivate or audit a second time.
TEST_CASE("ScimRoutes: a store fault at the provenance re-check AFTER a PUT's deactivation "
          "committed answers 503, and the retry converges without a second deactivation "
          "(#6836)",
          "[pg][scim][routes][deprovision][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "wren"}})->body);
    const auto id = created["id"].get<std::string>();
    json put_body{{"userName", "wren"}, {"active", false}};

    std::unique_ptr<httplib::Response> res;
    {
        ProvenanceFaultAfterDeactivation fault{f.auth_db.pool()};
        fault.arm();
        res = f.put("/scim/v2/Users/" + id, put_body);
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(guard_unavailable(f, "provenance") == 1.0);
    CHECK(provenance_denied_count(f) == 0.0);

    // The deactivation DID commit before the 503: the account is down and the mirror says so.
    CHECK_FALSE(f.auth_mgr.get_user_role("wren").has_value());
    auto resource = f.scim_store->get_by_scim_id(id);
    REQUIRE(resource.has_value());
    CHECK_FALSE(resource->active);
    // The audit trail tells the truth about both halves.
    CHECK(rows_with_result(f, "scim.user.deactivated", id, "success") == 1);
    const auto updated = audit_rows(f, "scim.user.updated", id);
    REQUIRE(updated.size() == 1);
    CHECK(updated[0].result == "failure");
    CHECK(updated[0].detail.starts_with("store_unavailable: provenance check"));

    // The IdP's retry finds the account already in the requested state and completes.
    auto retry = f.put("/scim/v2/Users/" + id, put_body);
    REQUIRE(retry);
    CHECK(retry->status == 200);
    CHECK(rows_with_result(f, "scim.user.deactivated", id, "success") == 1); // not repeated
    CHECK(rows_with_result(f, "scim.user.updated", id, "success") == 1);
}

// #6836: the ONE role-read classification shared by deprovision_role_ok and the POST-revive role
// re-check. A route-level fault test cannot isolate the revive step (AuthManager::reactivate_user
// re-reads the same row with the same query immediately before it), so the mapping is locked here
// directly, value by value. A new AuthDBError must fail CLOSED (Refused, 404) until
// is_store_unavailable is deliberately widened.
TEST_CASE("ScimRoutes: classify_role_read maps every AuthDB role-read outcome (#6836)",
          "[scim][routes][store-error]") {
    using yuzu::server::AuthDBError;
    using yuzu::server::GuardVerdict;
    using yuzu::server::classify_role_read;
    using Read = std::expected<auth::Role, AuthDBError>;

    CHECK(classify_role_read(Read{auth::Role::user}) == GuardVerdict::Ok);
    CHECK(classify_role_read(Read{auth::Role::admin}) == GuardVerdict::Refused);

    // The only store-fault values: Unavailable (retryable 503).
    for (const auto e : {AuthDBError::QueryFailed, AuthDBError::WriteFailed,
                         AuthDBError::SecretUnavailable, AuthDBError::StoreBusy})
        CHECK(classify_role_read(Read{std::unexpected(e)}) == GuardVerdict::Unavailable);

    // Definitive negatives: Refused (404), never a retry loop.
    for (const auto e : {AuthDBError::UserNotFound, AuthDBError::InvalidUsername,
                         AuthDBError::InvalidCredentials, AuthDBError::UserAlreadyExists})
        CHECK(classify_role_read(Read{std::unexpected(e)}) == GuardVerdict::Refused);

    // Every AuthDBError value is either a store fault (is_store_unavailable) or Refused:
    // the classifier is exactly is_store_unavailable plus the role comparison.
    static_assert(static_cast<unsigned>(AuthDBError::EntropyUnavailable) == 11,
                  "AuthDBError::EntropyUnavailable moved: dev (#6995) pins it at 11");
    static_assert(static_cast<unsigned>(AuthDBError::FactorChanged) == 12 &&
                      static_cast<unsigned>(AuthDBError::RowLockTimeout) == 13,
                  "AuthDBError grew: extend the classify_role_read coverage loop and revisit "
                  "is_store_unavailable");
    // #6995: the loop reaches EntropyUnavailable (11), which is_store_unavailable() accepts, so
    // classify_role_read keeps failing it CLOSED (Unavailable). #6079: and FactorChanged (12), a
    // business outcome that is_store_unavailable() rejects, so it is Refused. No role read can
    // actually return either (only the MFA mint and factor-mutation paths do); this pins the
    // classifier for a future caller.
    for (std::uint8_t v = 0; v <= static_cast<std::uint8_t>(AuthDBError::RowLockTimeout); ++v) {
        const auto e = static_cast<AuthDBError>(v);
        const auto verdict = classify_role_read(Read{std::unexpected(e)});
        CHECK(verdict == (yuzu::server::is_store_unavailable(e) ? GuardVerdict::Unavailable
                                                                : GuardVerdict::Refused));
    }
}

namespace {

/// A name interpolated into fault DDL: restricted to [a-z0-9_-] so a test cannot build a
/// malformed or injected statement.
const std::string& checked_ident(const std::string& s) {
    REQUIRE_FALSE(s.empty());
    for (char c : s)
        REQUIRE(((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'));
    return s;
}

/// A STATEFUL one-shot read fault for the POST-revive role re-check. `AuthManager::reactivate_user`
/// re-reads the reactivated row with the SAME `get_user` query immediately before the revive role
/// check, so no schema-level fault can fail only the second read. This one counts instead:
/// `auth.users` is swapped for a view over the renamed table whose WHERE calls a gate function.
/// A deferred constraint trigger on the real table ARMS the gate when the reactivation commits
/// (`NOT is_active -> is_active`); from then on the gate counts reads of the target username on a
/// SEQUENCE (non-transactional, so a raised read does not roll its own count back) and raises on
/// exactly the 2nd (the revive role check; the 1st is reactivate_user's re-read). Every other
/// read and write, including the guarded undo that follows, passes. Per-test throwaway database
/// only; `repair()` restores the table name.
class ReviveRoleReadFault : public yuzu::test::SqlFault {
public:
    explicit ReviveRoleReadFault(yuzu::server::pg::PgPool& pool, const std::string& target)
        : SqlFault(
              pool,
              "DO $do$ BEGIN "
              "CREATE TABLE public.yuzu_test_revive_ctl (target text NOT NULL, armed boolean NOT "
              "NULL); "
              "INSERT INTO public.yuzu_test_revive_ctl VALUES ('" +
                  checked_ident(target) +
                  "', false); "
                  "CREATE SEQUENCE public.yuzu_test_revive_hits; "
                  "CREATE FUNCTION public.yuzu_test_revive_gate(p_user text) RETURNS boolean "
                  "LANGUAGE plpgsql AS $b$ DECLARE v_target text; v_armed boolean; n bigint; "
                  "BEGIN SELECT target, armed INTO v_target, v_armed FROM "
                  "public.yuzu_test_revive_ctl; "
                  "IF v_armed AND p_user = v_target THEN "
                  "n := nextval('public.yuzu_test_revive_hits'); "
                  "IF n = 2 THEN RAISE EXCEPTION 'yuzu_test: injected role-read fault'; END IF; "
                  "END IF; RETURN true; END $b$; "
                  "CREATE FUNCTION public.yuzu_test_revive_arm() RETURNS trigger LANGUAGE plpgsql "
                  "AS $b$ BEGIN UPDATE public.yuzu_test_revive_ctl SET armed = true; RETURN NULL; "
                  "END $b$; "
                  "ALTER TABLE auth.users RENAME TO users_real; "
                  "CREATE CONSTRAINT TRIGGER yuzu_test_revive_arm AFTER UPDATE ON "
                  "auth.users_real DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
                  "WHEN (NOT OLD.is_active AND NEW.is_active) "
                  "EXECUTE FUNCTION public.yuzu_test_revive_arm(); "
                  "CREATE VIEW auth.users AS SELECT * FROM auth.users_real "
                  "WHERE public.yuzu_test_revive_gate(username); "
                  "END $do$",
              "DO $do$ BEGIN "
              "IF EXISTS (SELECT 1 FROM pg_views WHERE schemaname = 'auth' AND viewname = "
              "'users') THEN DROP VIEW auth.users; END IF; "
              "IF to_regclass('auth.users_real') IS NOT NULL THEN "
              "DROP TRIGGER IF EXISTS yuzu_test_revive_arm ON auth.users_real; "
              "ALTER TABLE auth.users_real RENAME TO users; END IF; "
              "DROP FUNCTION IF EXISTS public.yuzu_test_revive_gate(text); "
              "DROP FUNCTION IF EXISTS public.yuzu_test_revive_arm(); "
              "DROP TABLE IF EXISTS public.yuzu_test_revive_ctl; "
              "DROP SEQUENCE IF EXISTS public.yuzu_test_revive_hits; "
              "END $do$") {}
};

} // namespace

// The route-level pin for the POST-revive role re-check (the step the final reviewer found folding
// a store fault into 404). The undo is the SAME guarded remove_user_checked; the 503 is sent only
// after it succeeded, so the account is known to be down.
TEST_CASE("ScimRoutes: a store fault at the POST-revive role re-check undoes the reactivation "
          "and answers 503, and the retry revives the account (#6836)",
          "[pg][scim][routes][revive][store-error]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rex"}})->body);
    const auto old_id = created["id"].get<std::string>();
    auto del_res = f.del("/scim/v2/Users/" + old_id);
    REQUIRE(del_res);
    REQUIRE(del_res->status == 204); // the tombstone a returning employee's account is in
    const auto denied_before = provenance_denied_count(f);

    std::unique_ptr<httplib::Response> res;
    {
        ReviveRoleReadFault fault{f.auth_db.pool(), "rex"};
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "rex"}});
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("authorization store unavailable") != std::string::npos);

    // Fail closed: the reactivation was undone, no mapping exists, nothing was counted as a denial.
    CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
    CHECK_FALSE(f.scim_store->get_by_username("rex").has_value());
    CHECK(provenance_denied_count(f) == denied_before);
    CHECK(audit_rows(f, "scim.user.provenance_denied", "rex").empty());
    CHECK(guard_unavailable(f, "role") == 1.0);
    CHECK(guard_unavailable(f, "provenance") == 0.0);
    CHECK(compensation_failed(f, "store_failure") == 0.0);

    const auto rows = audit_rows(f, "scim.user.provisioned", "rex");
    std::size_t faults = 0;
    for (const auto& r : rows)
        if (r.result == "failure" &&
            r.detail.starts_with("store_unavailable: revive role check credentials_revoked=true "))
            ++faults;
    CHECK(faults == 1);

    // The IdP's retry (the fault is repaired) revives the account and creates the mapping.
    auto retry = f.post("/scim/v2/Users", {{"userName", "rex"}});
    REQUIRE(retry);
    CHECK(retry->status == 201);
    auto role = f.auth_mgr.get_user_role("rex");
    REQUIRE(role.has_value());
    CHECK(*role == auth::Role::user);
    CHECK(f.scim_store->get_by_username("rex").has_value());
}

// The undo of a revive at the role re-check is followed by the same second credential sweep as the
// externalId pre-check's heal: a sweep that does not persist answers 500 with a `partial` row and
// the account stays down.
TEST_CASE("ScimRoutes: the credential sweep after the revive role-check undo fails closed when it "
          "does not persist",
          "[pg][scim][routes][revive][store-error][sweep]") {
    Fixture f;
    f.use_session_store();
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rex"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);

    std::unique_ptr<httplib::Response> res;
    {
        ReviveRoleReadFault role_fault{f.auth_db.pool(), "rex"};
        role_fault.arm();
        // The fourth session DELETE: the credentials-first revoke, the wipe inside the
        // reactivation, the wipe inside the undo, then the sweep.
        auto delete_fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 4);
        delete_fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "rex"}});
        delete_fault.repair();
        role_fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value()); // the account is down
    const auto rows = audit_rows(f, "scim.user.provisioned", "rex");
    std::size_t partial = 0;
    for (const auto& r : rows)
        if (r.result == "partial" &&
            r.detail.find("post_undo_sweep_not_persisted=true") != std::string::npos)
            ++partial;
    CHECK(partial == 1);
}

// ── The post-undo credential sweep, at every site that runs it ─────────────────────────────────

namespace {

/// Elevates `target` to 'admin' in the same statement that reactivates it, so a revive's pre-check
/// reads role 'user' and the role re-check after the reactivation reads 'admin': the role-refusal
/// arm. RAII-restored.
class ReviveElevatesRoleFault : public yuzu::test::SqlFault {
public:
    explicit ReviveElevatesRoleFault(yuzu::server::pg::PgPool& pool, const std::string& target)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE OR REPLACE FUNCTION public.yuzu_test_elevate_on_revive() "
                   "RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN NEW.role := 'admin'; "
                   "RETURN NEW; END $b$$f$; "
                   "EXECUTE $f$CREATE TRIGGER yuzu_test_elevate_on_revive BEFORE UPDATE ON "
                   "auth.users FOR EACH ROW WHEN (NOT OLD.is_active AND NEW.is_active AND "
                   "NEW.username = '" +
                       checked_ident(target) +
                       "') EXECUTE FUNCTION public.yuzu_test_elevate_on_revive()$f$; END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_elevate_on_revive ON auth.users; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_elevate_on_revive(); END $do$") {}
};

/// Another resource takes `external_id` in the transaction that reactivates `target`, so the
/// externalId pre-check finds no holder and the mapping write after the reactivation does: the
/// externalId-collision undo of a revive. RAII-restored.
class HolderAppearsOnReviveFault : public yuzu::test::SqlFault {
public:
    HolderAppearsOnReviveFault(yuzu::server::pg::PgPool& pool, const std::string& target,
                               const std::string& external_id)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "EXECUTE $f$CREATE OR REPLACE FUNCTION public.yuzu_test_holder_on_revive() "
                   "RETURNS trigger LANGUAGE plpgsql AS $b$ BEGIN "
                   "INSERT INTO scim_store.scim_resources (scim_id, external_id, username) "
                   "VALUES ('yuzu-test-holder', '" +
                       checked_ident(external_id) +
                       "', 'racer') ON CONFLICT DO NOTHING; RETURN NULL; END $b$$f$; "
                       "EXECUTE $f$CREATE TRIGGER yuzu_test_holder_on_revive AFTER UPDATE ON "
                       "auth.users FOR EACH ROW WHEN (NOT OLD.is_active AND NEW.is_active AND "
                       "NEW.username = '" +
                       checked_ident(target) +
                       "') EXECUTE FUNCTION public.yuzu_test_holder_on_revive()$f$; END $do$",
                   "DO $do$ BEGIN "
                   "DROP TRIGGER IF EXISTS yuzu_test_holder_on_revive ON auth.users; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_holder_on_revive(); "
                   "DELETE FROM scim_store.scim_resources WHERE scim_id = 'yuzu-test-holder'; "
                   "END $do$") {}
};

/// `name` provisioned through SCIM, then deprovisioned: a tombstone at role 'user'.
std::string make_tombstone(Fixture& f, const std::string& name) {
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role(name).has_value());
    return id;
}

/// A SCIM account an operator elevated to 'admin', with a live API token, whose mapping is gone.
/// `deactivated` leaves it as a tombstone; otherwise it stays ACTIVE.
void make_elevated_account(Fixture& f, const std::string& name, bool deactivated) {
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", name}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.auth_mgr.update_role(name, auth::Role::admin));
    REQUIRE(f.token_store->create_token("survivor", name).has_value());
    if (deactivated)
        REQUIRE(f.auth_mgr.remove_user(name));
    REQUIRE(f.scim_store->delete_by_scim_id(id).has_value());
    REQUIRE(live_token_rows(f, name) == 1);
}

std::size_t partial_sweep_rows(Fixture& f, const std::string& name) {
    std::size_t n = 0;
    for (const auto& r : audit_rows(f, "scim.user.provisioned", name))
        if (r.result == "partial" &&
            r.detail.find("post_undo_sweep_not_persisted=true") != std::string::npos)
            ++n;
    return n;
}

} // namespace

TEST_CASE("ScimRoutes: refusing an elevated tombstone sweeps the credentials of its inactive "
          "account and leaves an active one alone",
          "[pg][scim][routes][revive][sweep][precheck]") {
    Fixture f;
    SECTION("inactive: the token is revoked and the denial names the sweep") {
        make_elevated_account(f, "hal", /*deactivated=*/true);
        const double before = provenance_denied_count(f);
        const auto res = f.post("/scim/v2/Users", {{"userName", "hal"}});
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(live_token_rows(f, "hal") == 0);
        CHECK(provenance_denied_count(f) == before + 1.0);
        const auto rows = audit_rows(f, "scim.user.provenance_denied", "hal");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail.find("tombstone role is not 'user'") != std::string::npos);
        CHECK(rows[0].detail.find("post_undo_tokens_revoked=1") != std::string::npos);
    }
    SECTION("active: refused loudly, nothing revoked (ADR-2001 D1, #2021)") {
        make_elevated_account(f, "hal", /*deactivated=*/false);
        const auto res = f.post("/scim/v2/Users", {{"userName", "hal"}});
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(live_token_rows(f, "hal") == 1);
        CHECK(f.auth_mgr.get_user_role("hal").value() == auth::Role::admin);
        const auto rows = audit_rows(f, "scim.user.provenance_denied", "hal");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail.find("post_undo") == std::string::npos);
    }
}

TEST_CASE("ScimRoutes: a sweep that does not persist at the elevated-tombstone pre-check still "
          "records the denial, and the retry converges",
          "[pg][scim][routes][revive][sweep][precheck]") {
    Fixture f;
    f.use_session_store();
    make_elevated_account(f, "hal", /*deactivated=*/true);
    const double before = provenance_denied_count(f);
    // The pre-check runs no revoke, so the first session DELETE of the request is the sweep's.
    auto fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 1);
    fault.arm();
    const auto res = f.post("/scim/v2/Users", {{"userName", "hal"}});
    fault.repair();
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("account is deactivated; failed to") != std::string::npos);
    CHECK(res->body.find("of the account") != std::string::npos);
    CHECK(partial_sweep_rows(f, "hal") == 1);
    // The refusal is on record although the answer is a 500, and says the sweep did not persist.
    const auto denied = audit_rows(f, "scim.user.provenance_denied", "hal");
    REQUIRE(denied.size() == 1);
    CHECK(denied[0].detail.find("; credential sweep did not persist") != std::string::npos);
    CHECK(provenance_denied_count(f) == before + 1.0);

    const auto retry = f.post("/scim/v2/Users", {{"userName", "hal"}});
    REQUIRE(retry);
    CHECK(retry->status == 404);
    CHECK(live_token_rows(f, "hal") == 0);
    CHECK(audit_rows(f, "scim.user.provenance_denied", "hal").size() == 2);
}

TEST_CASE("ScimRoutes: a role refusal after the reactivation sweeps and records its suffix; a "
          "sweep that does not persist keeps the denial and the retry converges",
          "[pg][scim][routes][revive][sweep]") {
    Fixture f;
    f.use_session_store();
    make_tombstone(f, "rex");
    SECTION("the sweep persists: 404 with the revoked counts") {
        REQUIRE(f.token_store->create_token("survivor", "rex").has_value());
        yuzu::test::TokenUnrevokeAfterDeactivation unrevoke{f.auth_db.pool(), "rex"};
        unrevoke.arm();
        ReviveElevatesRoleFault elevate{f.auth_db.pool(), "rex"};
        elevate.arm();
        const auto res = f.post("/scim/v2/Users", {{"userName", "rex"}});
        elevate.repair();
        unrevoke.repair();
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
        CHECK(live_token_rows(f, "rex") == 0);
        const auto rows = audit_rows(f, "scim.user.provenance_denied", "rex");
        REQUIRE(rows.size() == 1);
        CHECK(rows[0].detail.find("post_undo_tokens_revoked=1") != std::string::npos);
    }
    SECTION("the sweep does not persist: 500, the denial is still recorded, the retry converges") {
        const double before = provenance_denied_count(f);
        std::unique_ptr<httplib::Response> res;
        {
            // The token a session cached on another replica mints in the window: live again
            // when the deactivation commits, so only a sweep that persists leaves it revoked.
            REQUIRE(f.token_store->create_token("survivor", "rex").has_value());
            yuzu::test::TokenUnrevokeAfterDeactivation unrevoke{f.auth_db.pool(), "rex"};
            unrevoke.arm();
            ReviveElevatesRoleFault elevate{f.auth_db.pool(), "rex"};
            elevate.arm();
            // Revoke, the reactivation's wipe, the undo's wipe, then the sweep.
            auto fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 4);
            fault.arm();
            res = f.post("/scim/v2/Users", {{"userName", "rex"}});
            fault.repair();
            elevate.repair();
            unrevoke.repair();
        }
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("account is deactivated; failed to") != std::string::npos);
        CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
        CHECK(partial_sweep_rows(f, "rex") == 1);
        const auto denied = audit_rows(f, "scim.user.provenance_denied", "rex");
        REQUIRE(denied.size() == 1);
        CHECK(denied[0].detail.find("post-undo sweep did not persist") != std::string::npos);
        CHECK(provenance_denied_count(f) == before + 1.0);

        // The first request leaves the tombstone reading 'admin' and a credential minted in the
        // window live: the retry meets the tombstone at the pre-check, which sweeps again.
        REQUIRE(f.token_store->create_token("late", "rex").has_value());
        REQUIRE(live_token_rows(f, "rex") >= 1);
        const auto retry = f.post("/scim/v2/Users", {{"userName", "rex"}});
        REQUIRE(retry);
        CHECK(retry->status == 404);
        CHECK(live_token_rows(f, "rex") == 0);
        CHECK(audit_rows(f, "scim.user.provenance_denied", "rex").size() == 2);
        CHECK(provenance_denied_count(f) == before + 2.0);
    }
}

TEST_CASE("ScimRoutes: the revive role-read fault's 503 names what the post-undo sweep revoked",
          "[pg][scim][routes][revive][store-error][sweep]") {
    Fixture f;
    make_tombstone(f, "rex");
    REQUIRE(f.token_store->create_token("survivor", "rex").has_value());
    yuzu::test::TokenUnrevokeAfterDeactivation unrevoke{f.auth_db.pool(), "rex"};
    unrevoke.arm();
    std::unique_ptr<httplib::Response> res;
    {
        ReviveRoleReadFault role_fault{f.auth_db.pool(), "rex"};
        role_fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "rex"}});
        role_fault.repair();
    }
    unrevoke.repair();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(live_token_rows(f, "rex") == 0);
    const auto rows = audit_rows(f, "scim.user.provisioned", "rex");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().detail.find("store_unavailable: revive role check") != std::string::npos);
    CHECK(rows.back().detail.find("post_undo_tokens_revoked=1") != std::string::npos);
}

TEST_CASE("ScimRoutes: the sweep after an externalId collision found after the reactivation runs "
          "for a revive, and its failure is a 500",
          "[pg][scim][routes][revive][sweep][compensation]") {
    Fixture f;
    f.use_session_store();
    make_tombstone(f, "rex");
    HolderAppearsOnReviveFault holder{f.auth_db.pool(), "rex", "ext-race"};
    holder.arm();
    SECTION("the sweep persists: 409 with the revoked counts, the account stays down") {
        REQUIRE(f.token_store->create_token("survivor", "rex").has_value());
        yuzu::test::TokenUnrevokeAfterDeactivation unrevoke{f.auth_db.pool(), "rex"};
        unrevoke.arm();
        const auto res = f.post("/scim/v2/Users", {{"userName", "rex"}, {"externalId", "ext-race"}});
        unrevoke.repair();
        REQUIRE(res);
        CHECK(res->status == 409);
        CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
        CHECK(live_token_rows(f, "rex") == 0);
        const auto rows = audit_rows(f, "scim.user.provisioned", "rex");
        REQUIRE_FALSE(rows.empty());
        CHECK(rows.back().result == "denied");
        CHECK(rows.back().detail.find("post_undo_tokens_revoked=1") != std::string::npos);
    }
    SECTION("the sweep does not persist: 500 and a partial row") {
        // Revoke, the reactivation's wipe, the undo's wipe, then the sweep.
        auto fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 4);
        fault.arm();
        const auto res = f.post("/scim/v2/Users", {{"userName", "rex"}, {"externalId", "ext-race"}});
        fault.repair();
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("account is deactivated; failed to") != std::string::npos);
        CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
        CHECK(partial_sweep_rows(f, "rex") == 1);
    }
}

TEST_CASE("ScimRoutes: an unreadable account state at the elevated-tombstone pre-check answers a "
          "retryable 503 and revokes nothing",
          "[pg][scim][routes][revive][sweep][precheck][store-error]") {
    Fixture f;
    make_elevated_account(f, "hal", /*deactivated=*/true);
    const double before = provenance_denied_count(f);
    const double role_before = guard_unavailable(f, "role");
    const double provenance_before = guard_unavailable(f, "provenance");
    std::unique_ptr<httplib::Response> res;
    {
        yuzu::test::IsActiveColumnFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "hal"}});
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(live_token_rows(f, "hal") == 1); // nothing is revoked on a guess
    CHECK(provenance_denied_count(f) == before);
    CHECK(guard_unavailable(f, "role") == role_before + 1);
    CHECK(guard_unavailable(f, "provenance") == provenance_before);
    CHECK(audit_rows(f, "scim.user.provenance_denied", "hal").empty());
    const auto rows = audit_rows(f, "scim.user.provisioned", "hal");
    REQUIRE_FALSE(rows.empty());
    CHECK(rows.back().result == "failure");
    CHECK(rows.back().detail.find("store_unavailable: account state check") != std::string::npos);

    // Once the store answers, the retry meets the refusal and sweeps.
    const auto retry = f.post("/scim/v2/Users", {{"userName", "hal"}});
    REQUIRE(retry);
    CHECK(retry->status == 404);
    CHECK(live_token_rows(f, "hal") == 0);
}

TEST_CASE("ScimRoutes: a role-read fault whose undo completes and whose sweep fails answers 500 "
          "with a partial row and no denial",
          "[pg][scim][routes][revive][store-error][sweep]") {
    Fixture f;
    f.use_session_store();
    make_tombstone(f, "rex");
    const double before = provenance_denied_count(f);
    std::unique_ptr<httplib::Response> res;
    {
        ReviveRoleReadFault role_fault{f.auth_db.pool(), "rex"};
        role_fault.arm();
        // Revoke, the reactivation's wipe, the undo's wipe, then the sweep.
        auto fault = yuzu::test::SessionDeleteFault::NthStatement(f.auth_db.pool(), 4);
        fault.arm();
        res = f.post("/scim/v2/Users", {{"userName", "rex"}});
        fault.repair();
        role_fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 500);
    CHECK(res->body.find("account is deactivated; failed to") != std::string::npos);
    CHECK_FALSE(f.auth_mgr.get_user_role("rex").has_value());
    CHECK(partial_sweep_rows(f, "rex") == 1);
    // A store fault is not a refusal: no denial row, and the denial counter does not move.
    CHECK(audit_rows(f, "scim.user.provenance_denied", "rex").empty());
    CHECK(provenance_denied_count(f) == before);
}

TEST_CASE("ScimStore: a taker that waits for a turn slot wakes when a slot is returned",
          "[pg][scim][store][serialise]") {
    using Clock = std::chrono::steady_clock;
    using Outcome = ScimStore::UserNameTurnOutcome;
    using namespace std::chrono_literals;
    Fixture f;
    const std::size_t cap = (f.auth_db.pool().size() - 1) / 2;
    REQUIRE(cap >= 1);
    std::vector<ScimStore::UserNameTurnResult> held;
    for (std::size_t i = 0; i < cap; ++i) {
        held.push_back(
            f.scim_store->take_username_turn("wake" + std::to_string(i), Clock::now() + 2s));
        REQUIRE(held.back().outcome == Outcome::Held);
    }
    ScimStore::UserNameTurnResult waited;
    Clock::time_point finished{};
    Clock::time_point dropped{};
    std::atomic<bool> done{false};
    std::atomic<bool> started{false};
    {
        yuzu::test::Workers workers([&] { held.clear(); });
        workers.add([&] {
            started.store(true);
            waited = f.scim_store->take_username_turn("wakex", Clock::now() + 20s);
            finished = Clock::now();
            done.store(true);
        });
        for (int i = 0; i < 200 && !started.load(); ++i)
            std::this_thread::sleep_for(10ms);
        REQUIRE(started.load());
        std::this_thread::sleep_for(300ms);
        CHECK_FALSE(done.load()); // still waiting for a slot
        dropped = Clock::now();
        held.pop_back();
        workers.join_all();
    }
    CHECK(waited.outcome == Outcome::Held);
    // Woken by the returned slot, not by running out its 20 second deadline.
    CHECK(finished - dropped < 5s);
}

TEST_CASE("ScimStore: a taker that is polling for a busy name holds no turn slot while it sleeps",
          "[pg][scim][store][serialise]") {
    using Clock = std::chrono::steady_clock;
    using Outcome = ScimStore::UserNameTurnOutcome;
    using namespace std::chrono_literals;
    Fixture f;
    REQUIRE(f.auth_db.pool().size() > 2);
    ScimStore replica_b(f.auth_db.pool());
    REQUIRE(replica_b.is_open());
    auto holder = f.scim_store->take_username_turn("busy", Clock::now() + 2s);
    REQUIRE(holder.outcome == Outcome::Held);

    ScimStore::UserNameTurnResult polled;
    {
        yuzu::test::Workers workers([&] { holder.turn = ScimStore::UserNameTurn{}; });
        workers.add([&] { polled = replica_b.take_username_turn("busy", Clock::now() + 1500ms); });
        std::this_thread::sleep_for(300ms);
        // The poller has been through several polls, and replica B's own budget (as small as one
        // slot) is free for a different name.
        const auto start = Clock::now();
        auto other = replica_b.take_username_turn("other", Clock::now() + 2s);
        CHECK(other.outcome == Outcome::Held);
        CHECK(Clock::now() - start < 1s);
        workers.join_all();
    }
    CHECK(polled.outcome == Outcome::Busy);
    CHECK_FALSE(polled.turn.held());
}

// ── #6835: a SCIM-store fault is a retryable 503 on every verb, never 401 / 404 / 409 ───────────
//
// Three fault shapes, because they bite different code: a WHOLE-POOL outage fails the bearer check
// first (it was a false 401 on every verb); a fault confined to `scim_resources` / `scim_groups`
// lets the bearer check pass and fails the resource / Group LOOKUP (it was a false 404, a false
// "no duplicate" on POST, an empty filter result). The 503 carries Retry-After, writes no
// credential-failure signal and mutates nothing; a genuinely bad token is still 401 and a
// genuinely missing resource still 404.

namespace {

/// `scim_store.scim_groups` moved aside: every Group lookup fails while the bearer check, the
/// Users table and the membership table keep working. RAII-restored.
class ScimGroupsFault : public yuzu::test::SqlFault {
public:
    explicit ScimGroupsFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool, "ALTER TABLE scim_store.scim_groups RENAME TO scim_groups_gone",
                   "ALTER TABLE scim_store.scim_groups_gone RENAME TO scim_groups") {}
};

void check_retryable_503(const std::unique_ptr<httplib::Response>& res, const std::string& what) {
    INFO(what);
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find("store unavailable") != std::string::npos);
    CHECK(json::parse(res->body)["status"] == "503");
}

std::size_t audit_rows_of_action(Fixture& f, const char* action) {
    AuditQuery q;
    q.action = action;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    return rows->size();
}

double auth_failures(Fixture& f) {
    return f.metrics.counter("yuzu_scim_auth_failures_total").value();
}

} // namespace

TEST_CASE("ScimRoutes: a whole-pool outage answers a retryable 503 on EVERY verb, never 401, "
          "writes no credential-failure signal and mutates nothing (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "dora"}})->body);
    const auto uid = user["id"].get<std::string>();
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "g-outage"}})->body);
    const auto gid = group["id"].get<std::string>();
    const auto failures_before = auth_failures(f);
    const auto denied_before = audit_rows_of_action(f, "scim.auth.denied");

    std::vector<std::pair<std::string, std::unique_ptr<httplib::Response>>> answers;
    {
        auto held = drain_fixture_pool(f.auth_db.pool());
        REQUIRE_FALSE(held.empty());
        answers.emplace_back("GET /Users", f.get("/scim/v2/Users"));
        answers.emplace_back("GET /Users/{id}", f.get("/scim/v2/Users/" + uid));
        answers.emplace_back("POST /Users", f.post("/scim/v2/Users", {{"userName", "ezra"}}));
        answers.emplace_back("PUT /Users/{id}",
                             f.put("/scim/v2/Users/" + uid, {{"userName", "dora"}, {"active", true}}));
        answers.emplace_back("PATCH /Users/{id}", f.patch("/scim/v2/Users/" + uid, deactivate_ops()));
        answers.emplace_back("DELETE /Users/{id}", f.del("/scim/v2/Users/" + uid));
        answers.emplace_back("GET /Groups", f.get("/scim/v2/Groups"));
        answers.emplace_back("GET /Groups/{id}", f.get("/scim/v2/Groups/" + gid));
        answers.emplace_back("POST /Groups", f.post("/scim/v2/Groups", {{"displayName", "g2"}}));
        answers.emplace_back("PUT /Groups/{id}",
                             f.put("/scim/v2/Groups/" + gid, {{"displayName", "g-outage"}}));
        answers.emplace_back("PATCH /Groups/{id}",
                             f.patch("/scim/v2/Groups/" + gid,
                                     json{{"Operations", json::array({{{"op", "replace"},
                                                                       {"path", "displayName"},
                                                                       {"value", "g3"}}})}}));
        answers.emplace_back("DELETE /Groups/{id}", f.del("/scim/v2/Groups/" + gid));
    }
    for (const auto& [what, res] : answers)
        check_retryable_503(res, what);

    // The credential-failure signals did not move: an outage is not a credential-guess. NOTE the
    // audit-row count below cannot OBSERVE a write attempt here (the audit store shares the
    // drained pool, so a row would have been lost anyway); the failures-counter check above is the
    // real one in this test, and `ScimTokensFault` below checks the row with the audit store UP.
    CHECK(auth_failures(f) == failures_before);
    CHECK(audit_rows_of_action(f, "scim.auth.denied") == denied_before);
    // The outage-proof signal did: one count per request.
    CHECK(guard_unavailable(f, "bearer") == static_cast<double>(answers.size()));
    CHECK(guard_unavailable(f, "resource") == 0.0);

    // Nothing was mutated, and the same requests work once the pool is back.
    auto after_user = f.get("/scim/v2/Users/" + uid);
    REQUIRE(after_user);
    CHECK(after_user->status == 200);
    CHECK(json::parse(after_user->body)["active"] == true);
    CHECK(f.auth_mgr.get_user_role("dora").has_value());
    auto after_group = f.get("/scim/v2/Groups/" + gid);
    REQUIRE(after_group);
    CHECK(after_group->status == 200);
    CHECK(json::parse(after_group->body)["displayName"] == "g-outage");
}

TEST_CASE("ScimRoutes: a fault confined to the SCIM resource table (the bearer check still "
          "works) answers 503 on every User lookup, not 404 / 409 / an empty list (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto user = json::parse(f.post("/scim/v2/Users", {{"userName", "dora"}})->body);
    const auto uid = user["id"].get<std::string>();
    const auto failures_before = auth_failures(f);

    std::vector<std::pair<std::string, std::unique_ptr<httplib::Response>>> answers;
    {
        ScimResourcesFault fault{f.auth_db.pool()};
        fault.arm();
        answers.emplace_back("GET /Users/{id}", f.get("/scim/v2/Users/" + uid));
        answers.emplace_back("PUT /Users/{id}",
                             f.put("/scim/v2/Users/" + uid, {{"userName", "dora"}, {"active", true}}));
        answers.emplace_back("PATCH /Users/{id}", f.patch("/scim/v2/Users/" + uid, deactivate_ops()));
        answers.emplace_back("DELETE /Users/{id}", f.del("/scim/v2/Users/" + uid));
        // The duplicate check: a fault must NOT read as 'no live mapping' and fall through.
        answers.emplace_back("POST /Users (duplicate check)",
                             f.post("/scim/v2/Users", {{"userName", "dora"}}));
        // The filter: a fault must NOT read as an empty (totalResults 0) list.
        answers.emplace_back("GET /Users?filter=userName",
                             f.get(R"(/scim/v2/Users?filter=userName%20eq%20%22dora%22)"));
        fault.repair();
    }
    for (const auto& [what, res] : answers)
        check_retryable_503(res, what);

    CHECK(guard_unavailable(f, "resource") == static_cast<double>(answers.size()));
    CHECK(guard_unavailable(f, "bearer") == 0.0);
    CHECK(auth_failures(f) == failures_before);

    // Not deprovisioned, not recreated: the account is live and the mapping untouched.
    CHECK(f.auth_mgr.get_user_role("dora").has_value());
    auto resource = f.scim_store->get_by_scim_id(uid);
    REQUIRE(resource.has_value());
    CHECK(resource->active);
    // The mutating attempts are audited as FAILURES under their own verb (the audit store is up
    // here); none of them succeeded. GET and the list filter write no row.
    CHECK(rows_with_result(f, "scim.user.updated", uid, "failure") == 2); // PUT, PATCH
    CHECK(rows_with_result(f, "scim.user.deleted", uid, "failure") == 1);
    CHECK(rows_with_result(f, "scim.user.updated", uid, "success") == 0);
    CHECK(rows_with_result(f, "scim.user.deleted", uid, "success") == 0);
    CHECK(rows_with_result(f, "scim.user.deactivated", uid, "success") == 0);
    for (const auto& r : audit_rows(f, "scim.user.deleted", uid))
        CHECK(r.detail == "store_unavailable: lookup (user lookup (delete))");
    std::size_t create_faults = 0;
    for (const auto& r : audit_rows(f, "scim.user.provisioned", "dora"))
        if (r.result == "failure" && r.detail == "store_unavailable: lookup (user lookup (create))")
            ++create_faults;
    CHECK(create_faults == 1);
    // Exactly the four write attempts were audited (PUT, PATCH, DELETE, POST): the GET and the
    // list filter wrote nothing, and no other verb received a failure row.
    std::size_t all_failures = 0;
    for (const char* action : {"scim.user.provisioned", "scim.user.updated", "scim.user.deleted",
                               "scim.user.deactivated", "scim.user.reactivated"}) {
        AuditQuery q;
        q.action = action;
        auto rows = f.audit_store->query(q);
        REQUIRE(rows.has_value());
        for (const auto& r : *rows)
            if (r.result == "failure")
                ++all_failures;
    }
    CHECK(all_failures == 4);
}

TEST_CASE("ScimRoutes: a fault confined to the SCIM Group table answers 503 on every Group "
          "lookup, not 404 / 409 / an empty list (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto group = json::parse(f.post("/scim/v2/Groups", {{"displayName", "g-outage"}})->body);
    const auto gid = group["id"].get<std::string>();

    std::vector<std::pair<std::string, std::unique_ptr<httplib::Response>>> answers;
    {
        ScimGroupsFault fault{f.auth_db.pool()};
        fault.arm();
        answers.emplace_back("GET /Groups/{id}", f.get("/scim/v2/Groups/" + gid));
        answers.emplace_back("PUT /Groups/{id}",
                             f.put("/scim/v2/Groups/" + gid, {{"displayName", "g-outage"}}));
        answers.emplace_back("PATCH /Groups/{id}",
                             f.patch("/scim/v2/Groups/" + gid,
                                     json{{"Operations", json::array({{{"op", "replace"},
                                                                       {"path", "displayName"},
                                                                       {"value", "g3"}}})}}));
        answers.emplace_back("DELETE /Groups/{id}", f.del("/scim/v2/Groups/" + gid));
        answers.emplace_back("POST /Groups (duplicate check)",
                             f.post("/scim/v2/Groups", {{"displayName", "g-outage"}}));
        answers.emplace_back("GET /Groups?filter=displayName",
                             f.get(R"(/scim/v2/Groups?filter=displayName%20eq%20%22g-outage%22)"));
        fault.repair();
    }
    for (const auto& [what, res] : answers)
        check_retryable_503(res, what);
    CHECK(guard_unavailable(f, "resource") == static_cast<double>(answers.size()));
    // Write attempts are audited as failures under their own Group verb; GET and the filter are
    // not (the audit store is up here, so the counts are real).
    {
        const auto count = [&](const char* action, const char* result) {
            AuditQuery q;
            q.action = action;
            auto rows = f.audit_store->query(q);
            REQUIRE(rows.has_value());
            std::size_t n = 0;
            for (const auto& r : *rows)
                if (r.result == result)
                    ++n;
            return n;
        };
        CHECK(count("scim.group.updated", "failure") == 2); // PUT, PATCH
        CHECK(count("scim.group.deleted", "failure") == 1);
        CHECK(count("scim.group.created", "failure") == 1); // the duplicate check
        CHECK(count("scim.group.updated", "success") == 0);
        CHECK(count("scim.group.deleted", "success") == 0);
    }

    // The Group still exists under its old name.
    auto after = f.get("/scim/v2/Groups/" + gid);
    REQUIRE(after);
    CHECK(after->status == 200);
    CHECK(json::parse(after->body)["displayName"] == "g-outage");
}

TEST_CASE("ScimRoutes: on a healthy store a bad token is still 401 and a missing resource still "
          "404, and neither counts as a store fault (#6835)",
          "[pg][scim][routes][auth][store-error]") {
    Fixture f;
    const auto failures_before = auth_failures(f);
    const auto denied_before = audit_rows_of_action(f, "scim.auth.denied");

    auto bad = f.sink.dispatch("GET", "/scim/v2/Users", "", "application/json",
                               {{"Authorization", "Bearer not-the-token"}});
    REQUIRE(bad);
    CHECK(bad->status == 401);
    CHECK(bad->get_header_value("WWW-Authenticate") == "Bearer");
    CHECK(bad->get_header_value("Retry-After").empty());
    CHECK(auth_failures(f) == failures_before + 1.0);
    CHECK(audit_rows_of_action(f, "scim.auth.denied") == denied_before + 1);

    const std::string missing(32, '0');
    for (const auto& path : {"/scim/v2/Users/" + missing, "/scim/v2/Groups/" + missing}) {
        auto res = f.get(path);
        REQUIRE(res);
        INFO(path);
        CHECK(res->status == 404);
        CHECK(res->get_header_value("Retry-After").empty());
    }
    CHECK(guard_unavailable(f, "bearer") == 0.0);
    CHECK(guard_unavailable(f, "resource") == 0.0);
}

namespace {

/// `scim_store.scim_tokens` moved aside: the bearer check's query FAILS (the lease works), while
/// every other store, including the AUDIT store, stays up. This is the shape that makes
/// "no `scim.auth.denied` row on a store fault" observable, and it exercises the query-failure
/// arm of `validate_token_checked` (the whole-pool test only reaches the lease-timeout arm).
class ScimTokensFault : public yuzu::test::SqlFault {
public:
    explicit ScimTokensFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool, "ALTER TABLE scim_store.scim_tokens RENAME TO scim_tokens_gone",
                   "ALTER TABLE scim_store.scim_tokens_gone RENAME TO scim_tokens") {}
};

/// A stateful read-count fault on `scim_store.scim_groups` for ONE group row: the table is swapped
/// for a view over the renamed table whose WHERE calls a gate function that counts evaluations of
/// `target_id` on a SEQUENCE (non-transactional, so a raised read does not roll its own count
/// back) and raises on exactly the `nth`. A plain rename fault fails the FIRST Group lookup of a
/// request and can never reach the later ones (the in-mutex `current` re-read, the rename
/// duplicate check); this one fails exactly the chosen read. Every other statement passes.
/// Per-test throwaway database only.
class NthGroupReadFault : public yuzu::test::SqlFault {
public:
    NthGroupReadFault(yuzu::server::pg::PgPool& pool, const std::string& target_id, int nth)
        : SqlFault(
              pool,
              "DO $do$ BEGIN "
              "CREATE SEQUENCE public.yuzu_test_grp_hits; "
              "CREATE FUNCTION public.yuzu_test_grp_gate(p_id text) RETURNS boolean LANGUAGE "
              "plpgsql AS $b$ DECLARE n bigint; BEGIN "
              "IF p_id = '" + target_id + "' THEN n := nextval('public.yuzu_test_grp_hits'); "
              "IF n = " + std::to_string(nth) + " THEN RAISE EXCEPTION 'yuzu_test: injected group "
              "read fault'; END IF; END IF; RETURN true; END $b$; "
              "ALTER TABLE scim_store.scim_groups RENAME TO scim_groups_real; "
              "CREATE VIEW scim_store.scim_groups AS SELECT * FROM scim_store.scim_groups_real "
              "WHERE public.yuzu_test_grp_gate(scim_id); "
              "END $do$",
              "DO $do$ BEGIN "
              "IF EXISTS (SELECT 1 FROM pg_views WHERE schemaname = 'scim_store' AND viewname = "
              "'scim_groups') THEN DROP VIEW scim_store.scim_groups; END IF; "
              "IF to_regclass('scim_store.scim_groups_real') IS NOT NULL THEN "
              "ALTER TABLE scim_store.scim_groups_real RENAME TO scim_groups; END IF; "
              "DROP FUNCTION IF EXISTS public.yuzu_test_grp_gate(text); "
              "DROP SEQUENCE IF EXISTS public.yuzu_test_grp_hits; "
              "END $do$") {}
};

} // namespace

TEST_CASE("ScimRoutes: a fault in the SCIM token table (the audit store still up) answers 503 at "
          "bearer validation and writes no scim.auth.denied row (#6835)",
          "[pg][scim][routes][store-error][auth]") {
    Fixture f;
    const auto failures_before = auth_failures(f);
    const auto denied_before = audit_rows_of_action(f, "scim.auth.denied");

    std::unique_ptr<httplib::Response> res;
    {
        ScimTokensFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.get("/scim/v2/Users");
        fault.repair();
    }
    check_retryable_503(res, "GET /Users with the token table unreadable");
    // The query-failure arm of validate_token_checked, with the audit store UP: the absence of a
    // row below is a real observation, not a lost write.
    CHECK(guard_unavailable(f, "bearer") == 1.0);
    CHECK(auth_failures(f) == failures_before);
    CHECK(audit_rows_of_action(f, "scim.auth.denied") == denied_before);

    // The same token works once the table is back (it was never judged bad).
    auto again = f.get("/scim/v2/Users");
    REQUIRE(again);
    CHECK(again->status == 200);
}

TEST_CASE("ScimRoutes: the Group checks that sit AFTER the first lookup (the in-mutex re-read "
          "and the rename duplicate check) answer 503 too, and change nothing (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto g = json::parse(f.post("/scim/v2/Groups", {{"displayName", "g-target"}})->body);
    auto h = json::parse(f.post("/scim/v2/Groups", {{"displayName", "g-other"}})->body);
    const auto gid = g["id"].get<std::string>();
    const auto hid = h["id"].get<std::string>();

    std::unique_ptr<httplib::Response> res;
    std::string expected_site;
    const auto rename_ops = json{{"Operations", json::array({{{"op", "replace"},
                                                              {"path", "displayName"},
                                                              {"value", "g-other"}}})}};
    const auto same_name_ops = json{{"Operations", json::array({{{"op", "replace"},
                                                                 {"path", "displayName"},
                                                                 {"value", "g-target"}}})}};

    SECTION("PUT: the in-mutex 'current' re-read (the 2nd read of the group)") {
        NthGroupReadFault fault{f.auth_db.pool(), gid, 2};
        fault.arm();
        res = f.put("/scim/v2/Groups/" + gid, {{"displayName", "g-target"}});
        fault.repair();
        expected_site = "group lookup (group_replace, current)";
    }
    SECTION("PATCH: the in-mutex 'current' re-read (the 2nd read of the group)") {
        NthGroupReadFault fault{f.auth_db.pool(), gid, 2};
        fault.arm();
        res = f.patch("/scim/v2/Groups/" + gid, same_name_ops);
        fault.repair();
        expected_site = "group lookup (group_patch, current)";
    }
    SECTION("PUT: the rename duplicate check (the 1st read of the OTHER group)") {
        NthGroupReadFault fault{f.auth_db.pool(), hid, 1};
        fault.arm();
        res = f.put("/scim/v2/Groups/" + gid, {{"displayName", "g-other"}});
        fault.repair();
        expected_site = "group lookup (rename, replace)";
    }
    SECTION("PATCH: the rename duplicate check (the 1st read of the OTHER group)") {
        NthGroupReadFault fault{f.auth_db.pool(), hid, 1};
        fault.arm();
        res = f.patch("/scim/v2/Groups/" + gid, rename_ops);
        fault.repair();
        expected_site = "group lookup (rename, patch)";
    }
    check_retryable_503(res, expected_site);
    CHECK(guard_unavailable(f, "resource") == 1.0);

    // The audit detail names the EXACT site: this proves the 503 came from the intended check and
    // not from the first lookup.
    AuditQuery q;
    q.action = "scim.group.updated";
    q.target_id = gid;
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    std::size_t matched = 0;
    for (const auto& r : *rows)
        if (r.result == "failure" && r.detail == "store_unavailable: lookup (" + expected_site + ")")
            ++matched;
    CHECK(matched == 1);

    // Nothing changed: both groups keep their names and a following request is not wedged by the
    // group mutation mutex.
    auto after_g = f.get("/scim/v2/Groups/" + gid);
    REQUIRE(after_g);
    CHECK(after_g->status == 200);
    CHECK(json::parse(after_g->body)["displayName"] == "g-target");
    auto after_h = f.get("/scim/v2/Groups/" + hid);
    REQUIRE(after_h);
    CHECK(json::parse(after_h->body)["displayName"] == "g-other");
    auto follow = f.put("/scim/v2/Groups/" + gid, {{"displayName", "g-target"}});
    REQUIRE(follow);
    CHECK(follow->status == 200);
}

// ── #6835: the POST /Groups no-create-on-membership-503 case, the other membership 503 sites, healthy-store pins ─────────

TEST_CASE("ScimRoutes: POST /Groups whose members cannot be resolved answers 503, creates NO group, "
          "and the IdP's retry then creates it with the member (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto created = f.post("/scim/v2/Users", {{"userName", "gmember"}});
    REQUIRE(created);
    const auto uid = json::parse(created->body)["id"].get<std::string>();
    const json body{{"displayName", "g-nothing-created"},
                    {"members", json::array({json{{"value", uid}}})}};

    std::unique_ptr<httplib::Response> res;
    {
        // Member resolution reads scim_resources; the duplicate-displayName check reads
        // scim_groups, which stays healthy, so the request reaches the member read.
        ScimResourcesFault fault{f.auth_db.pool()};
        fault.arm();
        res = f.post("/scim/v2/Groups", body);
        fault.repair();
    }
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(json::parse(res->body)["detail"] == "membership unavailable");

    // Members are resolved BEFORE the group row is written, so the refused request left nothing
    // behind: no empty group for a retry to meet as a 409 and nothing a concurrent PUT/PATCH could
    // have added a member (and a role) to.
    const auto after = f.scim_store->get_group_by_display_name_checked("g-nothing-created");
    REQUIRE(after.has_value());
    CHECK_FALSE(after->has_value());

    // The failure row says no group was created and carries no group id.
    AuditQuery q;
    q.action = "scim.group.created";
    auto rows = f.audit_store->query(q);
    REQUIRE(rows.has_value());
    std::size_t refused = 0;
    for (const auto& r : *rows)
        if (r.result == "failure" && r.target_id.empty() &&
            r.detail.find("no group was created") != std::string::npos)
            ++refused;
    CHECK(refused == 1);

    // The retry converges and carries the member.
    auto retry = f.post("/scim/v2/Groups", body);
    REQUIRE(retry);
    CHECK(retry->status == 201);
    const auto retried = json::parse(retry->body);
    CHECK(retried["displayName"] == "g-nothing-created");
    REQUIRE(retried.contains("members"));
    CHECK(retried["members"].size() == 1);
}

// hide_membership_table / restore_membership_table live in the block that is compiled out
// under ThreadSanitizer (#438), so this test is too.
#ifndef YUZU_SCIM_TSAN_BUILD
TEST_CASE("ScimRoutes: PUT and PATCH /Groups whose members cannot be resolved, and the filtered "
          "GET whose membership cannot be read, answer 503 with Retry-After (#6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto user_res = f.post("/scim/v2/Users", {{"userName", "gmember2"}});
    REQUIRE(user_res);
    const auto uid = json::parse(user_res->body)["id"].get<std::string>();
    auto group_res = f.post("/scim/v2/Groups", {{"displayName", "g-members"}});
    REQUIRE(group_res);
    const auto gid = json::parse(group_res->body)["id"].get<std::string>();

    SECTION("PUT: member resolution reads the user table") {
        std::unique_ptr<httplib::Response> res;
        {
            ScimResourcesFault fault{f.auth_db.pool()};
            fault.arm();
            res = f.put("/scim/v2/Groups/" + gid,
                        {{"displayName", "g-members"},
                         {"members", json::array({json{{"value", uid}}})}});
            fault.repair();
        }
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
    }
    SECTION("PATCH: member resolution reads the user table") {
        std::unique_ptr<httplib::Response> res;
        {
            ScimResourcesFault fault{f.auth_db.pool()};
            fault.arm();
            res = f.patch("/scim/v2/Groups/" + gid,
                          json{{"Operations",
                                json::array({json{{"op", "add"},
                                                  {"path", "members"},
                                                  {"value", json::array({json{{"value", uid}}})}}})}});
            fault.repair();
        }
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
    }
    SECTION("GET ?filter=displayName: the membership table is unreadable") {
        hide_membership_table(f.auth_db.dsn());
        auto res = f.get(R"(/scim/v2/Groups?filter=displayName%20eq%20%22g-members%22)");
        restore_membership_table(f.auth_db.dsn());
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
    }
    // Nothing was added to the group by any of the faulted requests.
    auto after = f.get("/scim/v2/Groups/" + gid);
    REQUIRE(after);
    CHECK(after->status == 200);
    CHECK(json::parse(after->body)["members"].size() == 0);
}

TEST_CASE("ScimRoutes: POST /Groups whose membership WRITE fails after the group was created answers "
          "500, leaves the empty group, and the retry meets 409 (documented known limit, #6835)",
          "[pg][scim][routes][store-error][outage]") {
    Fixture f;
    auto created = f.post("/scim/v2/Users", {{"userName", "gmember3"}});
    REQUIRE(created);
    const auto uid = json::parse(created->body)["id"].get<std::string>();
    const json body{{"displayName", "g-write-fails"},
                    {"members", json::array({json{{"value", uid}}})}};

    // Member RESOLUTION reads scim_resources (healthy) and the group row is created in
    // scim_groups (healthy); only the member WRITE touches scim_group_members.
    hide_membership_table(f.auth_db.dsn());
    auto res = f.post("/scim/v2/Groups", body);
    restore_membership_table(f.auth_db.dsn());
    REQUIRE(res);
    CHECK(res->status == 500);

    // The group row was created before the membership write failed and is NOT rolled back.
    const auto after = f.scim_store->get_group_by_display_name_checked("g-write-fails");
    REQUIRE(after.has_value());
    CHECK(after->has_value());

    // So the retry meets the duplicate-displayName 409 until the empty group is removed.
    auto retry = f.post("/scim/v2/Groups", body);
    REQUIRE(retry);
    CHECK(retry->status == 409);
}
#endif // YUZU_SCIM_TSAN_BUILD

TEST_CASE("ScimRoutes: on a healthy store the converted lookups still answer their definitive "
          "outcomes: an empty filter hit, a filter hit, a duplicate 409, an unknown id 404 "
          "(#6835)",
          "[pg][scim][routes]") {
    Fixture f;
    // A filter MISS is an empty 200 list, never a 404 or a 503.
    auto miss = f.get(R"(/scim/v2/Users?filter=userName%20eq%20%22nobody%22)");
    REQUIRE(miss);
    CHECK(miss->status == 200);
    CHECK(json::parse(miss->body)["totalResults"] == 0);

    // A Group filter HIT lists the group; a duplicate displayName is a 409.
    auto group_res = f.post("/scim/v2/Groups", {{"displayName", "g-healthy"}});
    REQUIRE(group_res);
    CHECK(group_res->status == 201);
    auto hit = f.get(R"(/scim/v2/Groups?filter=displayName%20eq%20%22g-healthy%22)");
    REQUIRE(hit);
    CHECK(hit->status == 200);
    CHECK(json::parse(hit->body)["totalResults"] == 1);
    auto dup = f.post("/scim/v2/Groups", {{"displayName", "g-healthy"}});
    REQUIRE(dup);
    CHECK(dup->status == 409);
    CHECK(json::parse(dup->body)["scimType"] == "uniqueness");

    // PUT and PATCH of an unknown Group are 404 (only GET and DELETE were pinned before).
    const std::string missing(32, '0');
    auto put = f.put("/scim/v2/Groups/" + missing, {{"displayName", "x"}});
    REQUIRE(put);
    CHECK(put->status == 404);
    auto patch = f.patch("/scim/v2/Groups/" + missing,
                         json{{"Operations", json::array({{{"op", "replace"},
                                                           {"path", "displayName"},
                                                           {"value", "y"}}})}});
    REQUIRE(patch);
    CHECK(patch->status == 404);
}

// ── Reactivation revokes what survived the deprovision ─────────────────────
//
// A token minted while the deprovision was in flight is not revoked by it. The survivor is
// simulated by creating the token after the deactivation committed.

namespace {

struct Survivors {
    std::string slug, oidc, saml, bystander;
};

Survivors mint_survivors(Fixture& f, const std::string& username, const std::string& scim_id) {
    REQUIRE(f.scim_store->upsert_link("https://idp.example.com/", "sub-" + username, scim_id));
    REQUIRE(
        f.scim_store->upsert_saml_link("https://idp.example.com/saml", "nid-" + username, scim_id));
    const auto make = [&](const std::string& principal) {
        auto raw = f.token_store->create_token("survivor", principal);
        REQUIRE(raw.has_value());
        return *raw;
    };
    return {
        make(username),
        make(yuzu::server::oidc::oidc_principal_id("https://idp.example.com/", "sub-" + username)),
        make(yuzu::server::saml::saml_principal_id("https://idp.example.com/saml",
                                                   "nid-" + username)),
        make("bystander")};
}

ApiTokenStore::TokenCheck token_check(Fixture& f, const std::string& raw) {
    return f.token_store->validate_token_checked(raw, ApiTokenStore::TokenReadMode::kAuthoritative)
        .status;
}

json set_active_patch(bool active) {
    return {{"Operations", json::array({{{"op", "replace"}, {"value", {{"active", active}}}}})}};
}

class ApiTokensFault : public yuzu::test::SqlFault {
public:
    explicit ApiTokensFault(yuzu::server::pg::PgPool& pool)
        : SqlFault(pool, "ALTER TABLE api_token_store.api_tokens RENAME TO api_tokens_fault",
                   "ALTER TABLE api_token_store.api_tokens_fault RENAME TO api_tokens") {}
};

} // namespace

TEST_CASE("ScimRoutes: reactivation revokes the tokens of the account and every linked identity",
          "[pg][scim][routes][reactivate][tokens]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rita"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
    const auto s = mint_survivors(f, "rita", id);
    REQUIRE(token_check(f, s.slug) == ApiTokenStore::TokenCheck::kValid);

    std::unique_ptr<httplib::Response> res;
    SECTION("PATCH active:true") {
        res = f.patch("/scim/v2/Users/" + id, set_active_patch(true));
    }
    SECTION("PUT active:true") {
        res = f.put("/scim/v2/Users/" + id, {{"userName", "rita"}, {"active", true}});
    }
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(f.auth_mgr.get_user_role("rita").has_value());
    CHECK(token_check(f, s.slug) != ApiTokenStore::TokenCheck::kValid);
    CHECK(token_check(f, s.oidc) != ApiTokenStore::TokenCheck::kValid);
    CHECK(token_check(f, s.saml) != ApiTokenStore::TokenCheck::kValid);
    CHECK(token_check(f, s.bystander) == ApiTokenStore::TokenCheck::kValid);
}

TEST_CASE("ScimRoutes: PATCH active:true on an already active resource revokes no token",
          "[pg][scim][routes][reactivate][tokens]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "sven"}})->body);
    const auto id = created["id"].get<std::string>();
    const auto s = mint_survivors(f, "sven", id);
    REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(true))->status == 200);
    CHECK(token_check(f, s.slug) == ApiTokenStore::TokenCheck::kValid);
    CHECK(token_check(f, s.oidc) == ApiTokenStore::TokenCheck::kValid);
}

TEST_CASE("ScimRoutes: a POST that revives a deleted account revokes the account's tokens",
          "[pg][scim][routes][revive][tokens]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "tess"}})->body);
    const auto id = created["id"].get<std::string>();
    REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
    auto survivor = f.token_store->create_token("survivor", "tess");
    REQUIRE(survivor.has_value());

    auto res = f.post("/scim/v2/Users", {{"userName", "tess"}});
    REQUIRE(res);
    CHECK(res->status == 201);
    CHECK(token_check(f, *survivor) != ApiTokenStore::TokenCheck::kValid);
    auto rows = f.audit_store->query({});
    REQUIRE(rows.has_value());
    CHECK(std::ranges::any_of(*rows, [](const auto& row) {
        return row.action == "scim.user.provisioned" && row.result == "success" &&
               row.detail.find("api_tokens_revoked=1 ") != std::string::npos;
    }));
}

TEST_CASE("ScimRoutes: an account is not reactivated when its tokens cannot be revoked",
          "[pg][scim][routes][reactivate][revive][tokens]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "uma"}})->body);
    const auto id = created["id"].get<std::string>();

    SECTION("PATCH active:true") {
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        ApiTokensFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = f.patch("/scim/v2/Users/" + id, set_active_patch(true));
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK_FALSE(f.auth_mgr.get_user_role("uma").has_value());
        auto stored = f.scim_store->get_by_scim_id(id);
        REQUIRE(stored.has_value());
        CHECK_FALSE(stored->active);
    }
    SECTION("POST revive") {
        REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
        ApiTokensFault fault{f.auth_db.pool()};
        fault.arm();
        auto res = f.post("/scim/v2/Users", {{"userName", "uma"}});
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK_FALSE(f.auth_mgr.get_user_role("uma").has_value());
        CHECK_FALSE(f.scim_store->get_by_username("uma").has_value());
    }
}

TEST_CASE("ScimRoutes: reactivation fails closed when it cannot revoke first",
          "[pg][scim][routes][reactivate][revive][tokens]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "vera"}})->body);
    const auto id = created["id"].get<std::string>();
    const auto failure_detail = [&](const std::string& action) {
        auto rows = f.audit_store->query({});
        REQUIRE(rows.has_value());
        for (const auto& row : *rows)
            if (row.action == action && row.result == "failure")
                return row.detail;
        return std::string{};
    };
    const auto still_inactive = [&] {
        CHECK_FALSE(f.auth_mgr.get_user_role("vera").has_value());
        auto stored = f.scim_store->get_by_scim_id(id);
        REQUIRE(stored.has_value());
        CHECK_FALSE(stored->active);
    };

    SECTION("the linked identities cannot be read") {
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        SamlLinksFault fault{f.auth_db.pool()};
        fault.arm();
        std::unique_ptr<httplib::Response> res;
        SECTION("PATCH") {
            res = f.patch("/scim/v2/Users/" + id, set_active_patch(true));
        }
        SECTION("PUT") {
            res = f.put("/scim/v2/Users/" + id, {{"userName", "vera"}, {"active", true}});
        }
        REQUIRE(res);
        CHECK(res->status == 500);
        still_inactive();
        CHECK(failure_detail("scim.user.reactivated") == "identity_link_resolution_failed");
    }
    SECTION("the durable session delete does not persist") {
        f.use_session_store();
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        f.wipe_fault.arm();
        auto res = f.patch("/scim/v2/Users/" + id, set_active_patch(true));
        REQUIRE(res);
        CHECK(res->status == 500);
        still_inactive();
        CHECK(failure_detail("scim.user.reactivated").find("sessions_db_error=true") !=
              std::string::npos);
    }
    SECTION("no API token store") {
        test::TestRouteSink bare;
        ScimRoutes routes;
        routes.register_routes(bare, f.scim_store.get(), &f.auth_mgr, f.audit_store.get(), "",
                               /*engine_principal_store=*/nullptr, /*token_store=*/nullptr,
                               f.analytics_store.get());
        const auto send = [&](const char* method, const std::string& path, const json& body) {
            return bare.dispatch(method, path, body.dump(), "application/scim+json",
                                 f.auth_header());
        };
        SECTION("PATCH active:true") {
            REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
            auto res = send("PATCH", "/scim/v2/Users/" + id, set_active_patch(true));
            REQUIRE(res);
            CHECK(res->status == 503);
            still_inactive();
            CHECK(failure_detail("scim.user.reactivated") == "api_token_store_unavailable");
        }
        SECTION("POST revive") {
            REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
            auto res = send("POST", "/scim/v2/Users", {{"userName", "vera"}});
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK_FALSE(f.auth_mgr.get_user_role("vera").has_value());
            CHECK_FALSE(f.scim_store->get_by_username("vera").has_value());
            CHECK(failure_detail("scim.user.provisioned") == "api_token_store_unavailable");
        }
    }
}

// The revoke cannot be undone and a retry revokes nothing, so a request that fails after it is
// the only place its counts can be recorded.
TEST_CASE("ScimRoutes: every failed or denied row after a reactivation revoke records it",
          "[pg][scim][routes][reactivate][revive][tokens][revoke_evidence]") {
    Fixture f;
    const auto create = [&](const json& body) {
        auto res = f.post("/scim/v2/Users", body);
        REQUIRE(res);
        REQUIRE(res->status == 201);
        return json::parse(res->body)["id"].get<std::string>();
    };
    const auto details = [&](const std::string& action, const std::string& result) {
        auto rows = f.audit_store->query({});
        REQUIRE(rows.has_value());
        std::vector<std::string> out;
        for (const auto& row : *rows)
            if (row.action == action && row.result == result)
                out.push_back(row.detail);
        return out;
    };
    const auto names_the_revoke = [](const std::string& detail) {
        return detail.find("credentials_revoked=true api_tokens_revoked=1 ") != std::string::npos &&
               detail.find(" revoked_principals=wren") != std::string::npos;
    };
    const auto id = create({{"userName", "wren"}});

    SECTION("PATCH active:true, the mirror write fails after the account is reactivated") {
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        REQUIRE(f.token_store->create_token("survivor", "wren").has_value());
        yuzu::test::SqlFault fault{
            f.auth_db.pool(),
            "ALTER TABLE scim_store.scim_resources ADD CONSTRAINT yuzu_test_no_active "
            "CHECK (NOT active) NOT VALID",
            "ALTER TABLE scim_store.scim_resources DROP CONSTRAINT yuzu_test_no_active"};
        fault.arm();
        auto res = f.patch("/scim/v2/Users/" + id, set_active_patch(true));
        REQUIRE(res);
        CHECK(res->status == 500);
        fault.repair();
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(true))->status == 200);

        const auto failed = details("scim.user.reactivated", "failure");
        REQUIRE(failed.size() == 1); // the retry did not replace it
        CHECK(failed[0].find("mirror write failed") != std::string::npos);
        CHECK(names_the_revoke(failed[0]));
    }
    SECTION("PUT active:true, the mirror write fails after the account is reactivated") {
        const json put_on{{"userName", "wren"}, {"active", true}};
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        REQUIRE(f.token_store->create_token("survivor", "wren").has_value());
        yuzu::test::SqlFault fault{
            f.auth_db.pool(),
            "ALTER TABLE scim_store.scim_resources ADD CONSTRAINT yuzu_test_no_active "
            "CHECK (NOT active) NOT VALID",
            "ALTER TABLE scim_store.scim_resources DROP CONSTRAINT yuzu_test_no_active"};
        fault.arm();
        auto res = f.put("/scim/v2/Users/" + id, put_on);
        REQUIRE(res);
        CHECK(res->status == 500);
        fault.repair();
        REQUIRE(f.put("/scim/v2/Users/" + id, put_on)->status == 200);

        const auto failed = details("scim.user.reactivated", "failure");
        REQUIRE(failed.size() == 1); // the retry did not replace it
        CHECK(failed[0].find("mirror write failed") != std::string::npos);
        CHECK(names_the_revoke(failed[0]));
    }
    SECTION("PATCH active:true with externalId, the later role re-check refuses") {
        REQUIRE(f.patch("/scim/v2/Users/" + id, set_active_patch(false))->status == 200);
        REQUIRE(f.token_store->create_token("survivor", "wren").has_value());
        // The account is granted admin as the mirror turns active: after reactivate() returned.
        yuzu::test::SqlFault function{
            f.auth_db.pool(),
            "CREATE FUNCTION scim_store.yuzu_test_elevate() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN UPDATE auth.users SET role = 'admin' WHERE username = NEW.username; "
            "RETURN NEW; END $$",
            "DROP FUNCTION scim_store.yuzu_test_elevate()"};
        function.arm();
        yuzu::test::SqlFault trigger{
            f.auth_db.pool(),
            "CREATE TRIGGER yuzu_test_elevate AFTER UPDATE ON scim_store.scim_resources "
            "FOR EACH ROW WHEN (NEW.active AND NOT OLD.active) "
            "EXECUTE FUNCTION scim_store.yuzu_test_elevate()",
            "DROP TRIGGER yuzu_test_elevate ON scim_store.scim_resources"};
        trigger.arm();
        auto res = f.patch(
            "/scim/v2/Users/" + id,
            json{{"Operations",
                  json::array({{{"op", "replace"},
                                {"value", {{"active", true}, {"externalId", "ext-late"}}}}})}});
        REQUIRE(res);
        CHECK(res->status == 404);
        const auto denied = details("scim.user.provenance_denied", "denied");
        REQUIRE(denied.size() == 1);
        CHECK(names_the_revoke(denied[0]));
    }
    SECTION("POST revive with an externalId another resource holds") {
        create({{"userName", "xavi"}, {"externalId", "ext-held"}});
        REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
        const auto survivor = f.token_store->create_token("survivor", "wren");
        REQUIRE(survivor.has_value());
        auto res = f.post("/scim/v2/Users", {{"userName", "wren"}, {"externalId", "ext-held"}});
        REQUIRE(res);
        CHECK(res->status == 409);
        const auto denied = details("scim.user.provisioned", "denied");
        REQUIRE(denied.size() == 1);
        CHECK(denied[0].find("externalId already mapped") != std::string::npos);
        // The reactivation's revoke never runs for a request that is refused, so the row names
        // none. The account is down and the sweep after the refusal revokes what a tombstone
        // still holds: the token is revoked and the row ends with the sweep's count.
        CHECK_FALSE(names_the_revoke(denied[0]));
        CHECK(denied[0].find("post_undo_tokens_revoked=1") != std::string::npos);
        CHECK_FALSE(f.token_store->validate_token(*survivor).has_value());
    }
    SECTION("POST active:false over a removed account names each key once") {
        REQUIRE(f.del("/scim/v2/Users/" + id)->status == 204);
        REQUIRE(f.token_store->create_token("survivor", "wren").has_value());
        auto res = f.post("/scim/v2/Users", {{"userName", "wren"}, {"active", false}});
        REQUIRE(res);
        CHECK(res->status == 201);
        const auto ok = details("scim.user.provisioned", "success");
        const auto it = std::ranges::find_if(ok, [](const std::string& d) {
            return d.find("revival_api_tokens_revoked=1 ") != std::string::npos;
        });
        REQUIRE(it != ok.end());
        CHECK(it->starts_with("api_tokens_revoked=0 "));
        CHECK(it->find(" api_tokens_revoked=") == std::string::npos);
        CHECK(it->find(" revival_revoked_principals=wren") != std::string::npos);
    }
}

namespace {

/// A ONE-SHOT fault on a SELECT of `scim_store.scim_resources`: the table is renamed aside and a
/// view of the old name filters it through a STABLE function Postgres evaluates once per
/// statement, before the scan. The function raises on exactly the `nth` SELECT since `arm()` and
/// lets every other statement through, so a case can fail ONE specific read of a request. Writes
/// still reach the real table. RAII: restored on destruction, also when a REQUIRE unwinds.
class ScimResourceNthSelectFault : public yuzu::test::SqlFault {
public:
    ScimResourceNthSelectFault(yuzu::server::pg::PgPool& pool, int nth)
        : SqlFault(pool,
                   "DO $do$ BEGIN "
                   "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_real; "
                   "CREATE SEQUENCE public.yuzu_test_nth_sel_seq; "
                   "EXECUTE $f$CREATE FUNCTION public.yuzu_test_nth_sel_gate() RETURNS boolean "
                   "STABLE LANGUAGE plpgsql AS $b$ BEGIN "
                   "IF current_query() ~* '^\\s*select' AND "
                   "nextval('public.yuzu_test_nth_sel_seq') = " + std::to_string(nth) +
                   " THEN RAISE EXCEPTION 'yuzu_test_scim_select'; END IF; "
                   "RETURN true; END $b$$f$; "
                   "EXECUTE $f$CREATE VIEW scim_store.scim_resources AS SELECT * FROM "
                   "scim_store.scim_resources_real WHERE public.yuzu_test_nth_sel_gate()$f$; "
                   "END $do$",
                   "DO $do$ BEGIN "
                   "DROP VIEW IF EXISTS scim_store.scim_resources; "
                   "IF to_regclass('scim_store.scim_resources_real') IS NOT NULL THEN "
                   "ALTER TABLE scim_store.scim_resources_real RENAME TO scim_resources; "
                   "END IF; "
                   "DROP FUNCTION IF EXISTS public.yuzu_test_nth_sel_gate(); "
                   "DROP SEQUENCE IF EXISTS public.yuzu_test_nth_sel_seq; "
                   "END $do$") {}
};

} // namespace

TEST_CASE("ScimRoutes: POST revive whose linked identities cannot be read answers 500, audits "
          "the failure and leaves the account inactive; the retry revives it",
          "[pg][scim][routes][revive][adr2001]") {
    Fixture f;
    auto created = json::parse(f.post("/scim/v2/Users", {{"userName", "rhea"}})->body);
    REQUIRE(f.del("/scim/v2/Users/" + created["id"].get<std::string>())->status == 204);
    REQUIRE_FALSE(f.auth_mgr.get_user_role("rhea").has_value()); // the tombstone

    {
        // Two SELECTs of scim_resources by username, in this order: the POST's uniqueness read
        // (the first) answers; `resolve_deprovision_principals_for_username`, which finds the
        // scim_id before the revive reads the link tables (the second), fails. nth=2 depends on that
        // order: a new scim_resources read ahead of the revive changes which read it hits.
        ScimResourceNthSelectFault fault{f.auth_db.pool(), /*nth=*/2};
        fault.arm();
        auto res = f.post("/scim/v2/Users", {{"userName", "rhea"}});
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->body.find("failed to resolve linked identities") != std::string::npos);
    }
    CHECK_FALSE(f.auth_mgr.get_user_role("rhea").has_value()); // still inactive
    bool saw = false;
    for (const auto& r : audit_rows(f, "scim.user.provisioned", "rhea"))
        saw = saw || (r.result == "failure" && r.detail == "identity_link_resolution_failed");
    CHECK(saw);

    // With the read answering again, the same request revives the account.
    auto retry = f.post("/scim/v2/Users", {{"userName", "rhea"}});
    REQUIRE(retry);
    CHECK(retry->status == 201);
    CHECK(f.auth_mgr.get_user_role("rhea").has_value());
}
