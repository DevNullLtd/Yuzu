/**
 * test_rest_inventory_real_gate_authz.cpp -- the four generic inventory reads on REST v1
 * (POST /api/v1/inventory/query, GET /api/v1/inventory/tables,
 * GET /api/v1/inventory/{agent_id}/{plugin}, POST /api/v1/inventory/evaluate) over the REAL
 * AuthRoutes fleet-read gate, a real Postgres RbacStore, ManagementGroupStore, ApiTokenStore,
 * AuditStore and InventoryStore.
 *
 * Why a separate file and not ReadsHarness in test_rest_inventory_reads.cpp: that harness stands
 * a fake gate that admits every caller unrestricted, so it cannot show that a management-group
 * caller is confined, that the scope is applied BEFORE limit and offset (a page is full of the
 * caller's own rows), or which denial row a service-scoped token leaves. Pattern:
 * test_rest_guardian_baselines_real_gate_authz.cpp.
 *
 * Disclosed fake: the audit SEAM only (`audit_fn` persists to the real AuditStore). The gate,
 * session resolution, stores and handlers are real.
 *
 * The routes' posture (ruled): Inventory:Read through the admit-then-filter fleet-read gate; a
 * service-scoped token is refused deny-first (before the gate) on all four routes with the audit
 * action `inventory.generic.access_denied`; the gate's scope is the store's pushdown, so a device
 * outside the scope reads exactly like one that has reported nothing. Engine principals reach
 * these routes through the same gate; their cases live at the chokepoint
 * (test_engine_principal_integration.cpp, the `require_fleet_read` engine cases).
 *
 * Mutations each case kills are stated in a comment on the case.
 */

#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "inventory_store.hpp"
#include "pg/pg_pool.hpp"
#include "rest_api_v1.hpp"
#include "tag_store.hpp"
#include "test_response_execution_authz_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <initializer_list>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;
using nlohmann::json;

namespace {

yuzu::test::PgTestTemplate inv_rest_tpl{"s3_inventory_rest_authz", [](const std::string& dsn) {
    pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    RbacStore rbac{pool};
    InventoryStore inventory{pool};
    AuditStore audit{pool};
    TagStore tags{pool};
    if (!rbac.is_open() || !inventory.is_open() || !audit.is_open() || !tags.is_open())
        throw std::runtime_error("s3_inventory_rest_authz template: a store failed to migrate");
}};

using Keys = std::vector<std::string>;

// Foreign rows are NEWER than bob's, so a post-filter over a capped or paged read would hand bob a
// short (or empty) page. The newest-first order is collected_at DESC, agent_id, plugin.
//   carl-agent  net 503, hw 502      (not in any of bob's groups)
//   alice-agent net 501, hw 500      (alice's group; not bob's)
//   bob-agent-2 hw 102               (bob's group)
//   bob-agent   net 101, hw 100      (bob's group)
const Keys kFleetOrder{"carl-agent/net",  "carl-agent/hw", "alice-agent/net", "alice-agent/hw",
                       "bob-agent-2/hw", "bob-agent/net", "bob-agent/hw"};
const Keys kBobOrder{"bob-agent-2/hw", "bob-agent/net", "bob-agent/hw"};

enum class Wire {
    Real,         // production wiring: perm_fn = require_permission, fleet_read_fn = require_fleet_read
    Unwired,      // fleet_read_fn left empty
    DegradedRbac, // the gate is built over an AuthRoutes with no management-group store
};

struct Rig {
    yuzu::test::ResponseExecutionAuthzPgRig rig;
    pg::PgPool audit_pool;
    AuditStore audit_store;
    TagStore tags;
    InventoryStore inventory;
    std::unique_ptr<AuthRoutes> auth;
    // Only for Wire::DegradedRbac: the same stores minus the management-group store.
    std::unique_ptr<AuthRoutes> degraded_auth;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink; // declared AFTER the route owner it registers

    int gate_calls{0}; // how many times the fleet-read gate was entered

    Rig(const std::string& dsn, Wire wire = Wire::Real, InventoryStore* store_override = nullptr)
        : rig{dsn}, audit_pool{{.conninfo = dsn, .size = 2}}, audit_store{audit_pool},
          tags{rig.pool}, inventory{rig.pool} {
        REQUIRE(audit_store.is_open());
        REQUIRE(tags.is_open());
        REQUIRE(inventory.is_open());

        // gary: GLOBAL Inventory:Read. bob: Read only through his management group. erin: Read
        // through a group with no members (an engaged, empty scope). dave: nothing.
        REQUIRE(rig.rbac.create_role({"InventoryReaderRest", "", false, 0}).has_value());
        REQUIRE(rig.rbac.set_permission({"InventoryReaderRest", "Inventory", "Read", "allow"})
                    .has_value());
        REQUIRE(rig.rbac.assign_role({"user", "gary", "InventoryReaderRest"}).has_value());
        REQUIRE(rig.mgmt.add_member(rig.bob_group, "bob-agent-2").has_value());
        REQUIRE(rig.mgmt.assign_role({rig.bob_group, "user", "bob", "InventoryReaderRest"})
                    .has_value());
        const auto erin_group = rig.make_group("Erin-empty");
        REQUIRE(rig.mgmt.assign_role({erin_group, "user", "erin", "InventoryReaderRest"})
                    .has_value());
        for (const char* u : {"gary", "dave", "erin"})
            REQUIRE(rig.auth_mgr.upsert_user(u, "correct-horse-battery-staple", auth::Role::user));

        auth = std::make_unique<AuthRoutes>(rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(),
                                            &audit_store, &rig.mgmt, &tags, nullptr,
                                            rig.oidc_mu, rig.oidc_provider);
        degraded_auth = std::make_unique<AuthRoutes>(
            rig.cfg, rig.auth_mgr, &rig.rbac, rig.api_tokens.get(), &audit_store,
            /*mgmt_group_store=*/nullptr, &tags, nullptr, rig.oidc_mu, rig.oidc_provider);
        seed();
        register_routes(wire, store_override ? store_override : &inventory);
    }

    void register_routes(Wire wire, InventoryStore* store) {
        auto auth_fn = [this](const httplib::Request& req,
                              httplib::Response& res) -> std::optional<auth::Session> {
            return auth->require_auth(req, res);
        };
        // Production's perm_fn is exactly `require_permission` (server.cpp).
        auto perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            return auth->require_permission(req, res, type, op);
        };
        auto audit_fn = [this](const httplib::Request& req, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            httplib::Response scratch;
            auto session = auth->require_auth(req, scratch);
            AuditEvent ev;
            ev.principal = session ? session->username : std::string{};
            ev.action = action;
            ev.result = result;
            ev.target_type = target_type;
            ev.target_id = target_id;
            ev.detail = detail;
            return audit_store.log(ev);
        };
        // Production's fleet_read_fn wraps `require_fleet_read` (server.cpp).
        AuthRoutes* gate_owner = wire == Wire::DegradedRbac ? degraded_auth.get() : auth.get();
        yuzu::test::ResponseExecutionAuthzPgRig::FleetReadFn fleet_read_fn;
        if (wire != Wire::Unwired) {
            fleet_read_fn = [this, gate_owner](const httplib::Request& req, httplib::Response& res,
                                               const std::string& type,
                                               const std::string& op) -> authz::FleetReadGate {
                ++gate_calls;
                auto result = gate_owner->require_fleet_read(req, res, type, op);
                if (!result)
                    return {};
                return {true, result->visible_for_query()};
            };
        }
        api.register_routes(sink, auth_fn, perm_fn, audit_fn, &rig.rbac, &rig.mgmt,
                            /*token_store=*/nullptr, /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr, /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr, /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr, &tags, &audit_store,
                            /*tag_push_fn=*/{}, store,
                            /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr, /*license_store=*/nullptr,
                            /*gs_store=*/nullptr, /*metrics_registry=*/nullptr,
                            /*session_revoke_fn=*/{}, /*execution_event_bus=*/nullptr,
                            /*result_set_store=*/nullptr, /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/{}, /*guardian_push_fn=*/{}, /*dex_perf_fn=*/{},
                            /*network_api=*/nullptr, /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr, /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr, /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr, /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr, /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr, /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{}, fleet_read_fn);
    }

    void seed() {
        const auto put = [&](const char* agent, const char* plugin, std::int64_t at) {
            inventory.upsert(agent, plugin,
                             std::string(R"({"m":"MARK-)") + agent + "-" + plugin + R"("})", at);
        };
        put("bob-agent", "hw", 100);
        put("bob-agent", "net", 101);
        put("bob-agent-2", "hw", 102);
        put("alice-agent", "hw", 500);
        put("alice-agent", "net", 501);
        put("carl-agent", "hw", 502);
        put("carl-agent", "net", 503);
    }

    std::string mint(const std::string& user, const std::string& service = {}) {
        const auto expires = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count() +
                             3600;
        auto t = rig.api_tokens->create_token("s3-inventory-rest", user, expires, service);
        REQUIRE(t.has_value());
        return *t;
    }

    struct Resp {
        int status{0};
        std::string body;
        json j;
    };
    Resp call(const std::string& token, const std::string& method, const std::string& path,
              const std::string& body = {}) {
        std::unordered_map<std::string, std::string> hdrs;
        if (!token.empty())
            hdrs = {{"Authorization", "Bearer " + token}};
        auto res = sink.dispatch(method, path, body, "application/json", hdrs);
        REQUIRE(res);
        return {res->status, res->body, json::parse(res->body, nullptr, false)};
    }
    Resp query(const std::string& token, const std::string& body = "{}") {
        return call(token, "POST", "/api/v1/inventory/query", body);
    }
    Resp tables(const std::string& token) {
        return call(token, "GET", "/api/v1/inventory/tables");
    }
    Resp single(const std::string& token, const std::string& agent, const std::string& plugin) {
        return call(token, "GET", "/api/v1/inventory/" + agent + "/" + plugin);
    }
    Resp evaluate(const std::string& token, const std::string& extra = {}) {
        const std::string body =
            R"({"conditions":[{"plugin":"hw","field":"m","op":"contains","value":"MARK"}])" +
            extra + "}";
        return call(token, "POST", "/api/v1/inventory/evaluate", body);
    }

    std::vector<AuditEvent> audit_rows(const std::string& action) {
        std::vector<AuditEvent> out;
        AuditQuery q;
        q.action = action;
        q.limit = 1000;
        auto rows = audit_store.query(q);
        REQUIRE(rows.has_value());
        for (const auto& row : *rows)
            if (row.action == action)
                out.push_back(row);
        return out;
    }
};

// "agent/plugin" of every record in a response's `data`, in served order.
Keys keys_of(const json& body) {
    Keys out;
    for (const auto& r : body.at("data"))
        out.push_back(r.at("agent_id").get<std::string>() + "/" + r.at("plugin").get<std::string>());
    return out;
}

// Agents an evaluate matched, sorted (the route returns one row per matching record).
Keys matched_agents(const json& body) {
    Keys out;
    for (const auto& r : body.at("data"))
        if (r.at("match").get<bool>())
            out.push_back(r.at("agent_id").get<std::string>());
    std::sort(out.begin(), out.end());
    return out;
}

bool has_none_of(const std::string& body, std::initializer_list<const char*> needles) {
    return std::none_of(needles.begin(), needles.end(),
                        [&](const char* n) { return body.find(n) != std::string::npos; });
}

const std::initializer_list<const char*> kForeign = {"MARK-alice-agent", "MARK-carl-agent",
                                                      "alice-agent", "carl-agent"};

// The error object with the per-request correlation id removed: two refusals of the same kind
// must be byte-identical apart from it.
json error_shape(const json& body) {
    json e = body.at("error");
    e.erase("correlation_id");
    return e;
}

} // namespace

// Kills: (3) passing nullopt instead of the gate scope to the store on query, tables or single.
TEST_CASE("inventory REST (real gate): a global Inventory:Read caller reads the whole generic "
          "store",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    const auto gary = r.mint("gary");

    auto q = r.query(gary);
    REQUIRE(q.status == 200);
    CHECK(keys_of(q.j) == kFleetOrder);

    auto t = r.tables(gary);
    REQUIRE(t.status == 200);
    // hw: bob-agent, bob-agent-2, alice-agent, carl-agent. net: bob-agent, alice-agent, carl-agent.
    std::vector<std::pair<std::string, int>> counts;
    for (const auto& row : t.j.at("data"))
        counts.emplace_back(row.at("plugin").get<std::string>(), row.at("agent_count").get<int>());
    std::sort(counts.begin(), counts.end());
    CHECK(counts == std::vector<std::pair<std::string, int>>{{"hw", 4}, {"net", 3}});

    CHECK(r.single(gary, "alice-agent", "hw").status == 200);
    CHECK(matched_agents(r.evaluate(gary).j) ==
          Keys{"alice-agent", "bob-agent", "bob-agent-2", "carl-agent"});
}

// Kills (each mutation was applied alone to production, this case went red, then it was reverted):
//   - GET /api/v1/inventory/tables with the scope replaced by nullopt: the per-plugin
//     agent_count check (hw 2 / net 1) fails.
//   - GET /api/v1/inventory/{agent}/{plugin} with the scope replaced by nullopt: the out-of-scope
//     named device answers 200 instead of the same 404 as an absent one.
//   - POST /api/v1/inventory/evaluate with the scope replaced by nullopt: the group-only caller
//     matches foreign devices, and a named foreign device is no longer empty.
// An empty-set short circuit flipped to nullopt is killed by the erin case below.
TEST_CASE("inventory REST (real gate): a group-only caller reads exactly its own devices on all "
          "four routes",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    // Positive control: bob's grant is REAL (it reaches his group's device) and is NOT global, so
    // the filtered 200s below are confinement and not a missing or global grant.
    REQUIRE(r.rig.rbac.check_scoped_permission("bob", "Inventory", "Read", "bob-agent",
                                               &r.rig.mgmt));
    REQUIRE_FALSE(r.rig.rbac.check_permission("bob", "Inventory", "Read"));

    auto q = r.query(bob);
    REQUIRE(q.status == 200);
    CHECK(keys_of(q.j) == kBobOrder);
    CHECK(has_none_of(q.body, kForeign));

    auto t = r.tables(bob);
    REQUIRE(t.status == 200);
    // Counts are over bob's devices only: hw = bob-agent + bob-agent-2, net = bob-agent. The
    // fleet counts are 4 and 3.
    std::vector<std::pair<std::string, int>> counts;
    for (const auto& row : t.j.at("data"))
        counts.emplace_back(row.at("plugin").get<std::string>(), row.at("agent_count").get<int>());
    std::sort(counts.begin(), counts.end());
    CHECK(counts == std::vector<std::pair<std::string, int>>{{"hw", 2}, {"net", 1}});
    CHECK(has_none_of(t.body, kForeign));

    CHECK(r.single(bob, "bob-agent", "hw").status == 200);
    CHECK(has_none_of(r.single(bob, "bob-agent", "hw").body, kForeign));

    // A named device outside the scope reads exactly like one that does not exist.
    auto foreign = r.single(bob, "alice-agent", "hw");
    auto absent = r.single(bob, "ghost-agent", "hw");
    CHECK(foreign.status == 404);
    CHECK(absent.status == 404);
    CHECK(error_shape(foreign.j) == error_shape(absent.j));
    CHECK(has_none_of(foreign.body, kForeign));

    // evaluate: bob's own devices only, and a named foreign device matches nothing.
    CHECK(matched_agents(r.evaluate(bob).j) == Keys{"bob-agent", "bob-agent-2"});
    auto named_foreign = r.evaluate(bob, R"(,"agent_id":"alice-agent")");
    REQUIRE(named_foreign.status == 200);
    CHECK(matched_agents(named_foreign.j).empty());
    CHECK(has_none_of(named_foreign.body, kForeign));

    // Reads are unaudited on success, and a named out-of-scope device writes no denial row.
    CHECK(r.audit_rows("inventory.generic.access_denied").empty());
}

// Kills: moving the confinement from the store query to a post-filter (the page would be short:
// the six foreign rows sort ahead of bob's and fill every early page).
TEST_CASE("inventory REST (real gate): a confined page is FULL after confinement and the pages "
          "concatenate to exactly the caller's rows",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    const auto bob = r.mint("bob");

    Keys all;
    for (int offset = 0; offset < 3; ++offset) {
        auto page = r.query(bob, R"({"limit":1,"offset":)" + std::to_string(offset) + "}");
        REQUIRE(page.status == 200);
        const auto got = keys_of(page.j);
        REQUIRE(got.size() == 1); // never an empty page while bob still has rows
        all.push_back(got.front());
        CHECK(page.j.at("offset") == offset);
        CHECK(page.j.at("next_offset") == offset + 1);
        CHECK(has_none_of(page.body, kForeign));
    }
    CHECK(all == kBobOrder);

    // A limit of 2 reads page 1 full (2 rows) and page 2 with the remainder (1 row).
    auto p1 = r.query(bob, R"({"limit":2,"offset":0})");
    auto p2 = r.query(bob, R"({"limit":2,"offset":2})");
    CHECK(keys_of(p1.j) == Keys{"bob-agent-2/hw", "bob-agent/net"});
    CHECK(keys_of(p2.j) == Keys{"bob-agent/hw"});
}

// Kills: the empty-set short circuit flipped to nullopt, and the scope replaced by nullopt on
// tables, evaluate or the single read (each applied alone: erin's empty `tables` and `evaluate`
// and her 404 on the single read go red, because the nullopt reads the whole fleet).
TEST_CASE("inventory REST (real gate): a caller whose group has no members reads nothing, never "
          "the fleet and never a 403",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    const auto erin = r.mint("erin");

    auto q = r.query(erin);
    REQUIRE(q.status == 200);
    CHECK(q.j.at("data").empty());
    auto t = r.tables(erin);
    REQUIRE(t.status == 200);
    CHECK(t.j.at("data").empty());
    CHECK(r.single(erin, "bob-agent", "hw").status == 404);
    auto e = r.evaluate(erin);
    REQUIRE(e.status == 200);
    CHECK(e.j.at("data").empty());
}

TEST_CASE("inventory REST (real gate): no grant at all is a 403 on all four routes and reads "
          "nothing",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    const auto dave = r.mint("dave");

    for (const auto& res : {r.query(dave), r.tables(dave), r.single(dave, "bob-agent", "hw"),
                            r.evaluate(dave)}) {
        CHECK(res.status == 403);
        CHECK(has_none_of(res.body, {"MARK-", "bob-agent"}));
    }
}

// Kills: removing the deny-first call from POST /api/v1/inventory/evaluate (applied alone: the
// evaluate refusal becomes a 200, because the gate ADMITS a narrowed token); the same removal on
// query, tables or the single read; moving the call after the gate (gate_calls would be
// non-zero); a swapped argument order in the call (the row would carry the wrong action or
// target_type, both asserted below for all four routes).
TEST_CASE("inventory REST (real gate): a service-scoped token is refused deny-first on all four "
          "routes and each refusal is one inventory.generic.access_denied row",
          "[inventory_reads][authz][audit][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    // gary holds a global Inventory:Read grant: the token is refused anyway, because it is scoped.
    const auto scoped = r.mint("gary", "printers");

    const auto results = {r.query(scoped), r.tables(scoped), r.single(scoped, "bob-agent", "hw"),
                          r.evaluate(scoped)};
    for (const auto& res : results) {
        CHECK(res.status == 403);
        REQUIRE(res.j.is_object());
        REQUIRE(res.j.contains("error"));
        CHECK(res.j["error"].contains("correlation_id"));
        // No grant would admit this token, so the body names no permission to ask for.
        CHECK_FALSE(res.j["error"].contains("permission"));
        CHECK(res.body.find("Inventory:Read") == std::string::npos);
        CHECK(has_none_of(res.body, {"MARK-"}));
    }
    // Deny-first: the fleet-read gate was never entered.
    CHECK(r.gate_calls == 0);

    auto denied = r.audit_rows("inventory.generic.access_denied");
    REQUIRE(denied.size() == 4);
    for (const auto& row : denied) {
        CHECK(row.result == "denied");
        CHECK(row.target_type == "Inventory");
        CHECK(row.target_id.empty());
        CHECK(row.principal == "gary");
    }
    // The refusal is not also audited under the permission gate's own action.
    CHECK(r.audit_rows("auth.permission_required").empty());

    // A service token whose minter holds NOTHING is refused the same way, deny-first.
    const auto dave_scoped = r.mint("dave", "printers");
    CHECK(r.query(dave_scoped).status == 403);
    CHECK(r.gate_calls == 0);
}

// RBAC off keeps the legacy open read: every authenticated session reads, unconfined.
TEST_CASE("inventory REST (real gate): with RBAC enforcement off an authenticated caller reads "
          "the generic store unconfined",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn()};
    r.rig.rbac.set_rbac_enabled(false);
    const auto dave = r.mint("dave");

    auto q = r.query(dave);
    REQUIRE(q.status == 200);
    CHECK(keys_of(q.j) == kFleetOrder);
    // A service-scoped token is STILL refused deny-first with RBAC off.
    CHECK(r.query(r.mint("dave", "printers")).status == 403);
}

// A permission lookup that cannot be answered is a retryable 503, never a 403 (which reads as
// "you have no grant") and never an empty 200.
TEST_CASE("inventory REST (real gate): a degraded RBAC read is a 503 with retry_after_ms on all "
          "four routes",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn(), Wire::DegradedRbac};
    const auto bob = r.mint("bob");

    for (const auto& res : {r.query(bob), r.tables(bob), r.single(bob, "bob-agent", "hw"),
                            r.evaluate(bob)}) {
        CHECK(res.status == 503);
        REQUIRE(res.j.is_object());
        CHECK(res.j.at("error").at("retry_after_ms") == 5000);
        CHECK_FALSE(res.j.contains("data"));
        CHECK(has_none_of(res.body, {"MARK-"}));
    }
}

TEST_CASE("inventory REST (real gate): an unwired fleet-read gate is a 503 with retry_after_ms "
          "and no store read",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    Rig r{db.dsn(), Wire::Unwired};
    const auto gary = r.mint("gary");

    for (const auto& res : {r.query(gary), r.tables(gary), r.single(gary, "bob-agent", "hw"),
                            r.evaluate(gary)}) {
        CHECK(res.status == 503);
        REQUIRE(res.j.is_object());
        CHECK(res.j.at("error").at("message") == "service unavailable");
        CHECK(res.j.at("error").at("retry_after_ms") == 5000);
        CHECK_FALSE(res.j.contains("data"));
        CHECK(has_none_of(res.body, {"MARK-"}));
    }
}

// A store that cannot be read is a retryable 503 even for the caller the gate admitted, never an
// empty 200 or a 404.
TEST_CASE("inventory REST (real gate): a degraded inventory store is a 503 with retry_after_ms "
          "for an admitted caller",
          "[inventory_reads][authz][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inv_rest_tpl);
    // A size-1 pool whose only connection the test holds: the store is open, but every read times
    // out waiting for a connection, which is the store's degrade answer.
    pg::PgPool tiny{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(tiny.valid());
    InventoryStore degraded{tiny};
    REQUIRE(degraded.is_open());
    Rig r{db.dsn(), Wire::Real, &degraded};
    auto held = tiny.acquire();
    REQUIRE(held);
    const auto gary = r.mint("gary");
    const auto bob = r.mint("bob");

    for (const auto& token : {gary, bob}) {
        for (const auto& res : {r.query(token), r.tables(token), r.single(token, "bob-agent", "hw"),
                                r.evaluate(token)}) {
            CHECK(res.status == 503);
            REQUIRE(res.j.is_object());
            CHECK(res.j.at("error").at("retry_after_ms") == 5000);
            CHECK_FALSE(res.j.contains("data"));
        }
    }
}
