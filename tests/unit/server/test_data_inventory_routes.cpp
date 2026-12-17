/// @file test_data_inventory_routes.cpp
/// HTTP-level coverage for the 3-route generic plugin-data Inventory API
/// (Issue 7.17, #2542 PR-11) — driven in-process through TestRouteSink (no
/// httplib acceptor, #438), mirroring test_custom_properties_routes.cpp's /
/// test_schedule_routes.cpp's Harness shape.
///
/// The gate here is a FAKE (`fleet_read_fn` and the service-scoped deny closure are lambdas), so
/// these cases pin the module's own contract: the order of the two closures, the arguments the
/// deny closure receives, that an unwired closure is a 503, and that the gate's scope reaches the
/// store. The REAL gate over real stores is test_rest_inventory_real_gate_authz.cpp.
///
/// Split by whether a case needs a live Postgres-backed `InventoryStore` (it
/// has no virtual seam — `Deps::store` is a concrete pointer): every
/// gate-denial pin and the null/closed-store 503 degrade run WITHOUT
/// Postgres (each returns before the handler would dereference
/// `deps.store`); the happy-path round-trips for all 3 routes are `[pg]`,
/// against the shared `"inventory"` PgTestTemplate (same key/schema as
/// test_inventory_store.cpp — the registry replay-verifies the resulting
/// schema, not the setup lambda's literal text).

#include "data_inventory_routes.hpp"
#include "test_route_sink.hpp"

#include "inventory_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;

namespace {

/// All providers injected and re-read per call, mirroring
/// test_custom_properties_routes.cpp's Harness shape. `store` defaults to
/// null — every case that must NOT need Postgres leaves it null and relies
/// on the route returning 503 before it would be dereferenced.
///
/// Declaration order: `sink` LAST (CLAUDE.md / test_route_sink.hpp
/// convention) — its registered handlers capture `this` and hold pointers
/// into this struct's other members, so those members must outlive it.
struct Harness {
    InventoryStore* store{nullptr};

    // Fake fleet-read gate: `gate_allow` false answers 403; otherwise it admits with `scope`.
    bool gate_allow{true};
    authz::VisibleSet scope{}; // nullopt = unrestricted
    std::string last_gate_type, last_gate_op;
    int gate_calls{0};

    // Fake service-scoped deny closure: `deny_token` true refuses the call (403) like the real one.
    bool deny_token{false};
    int deny_calls{0};
    std::string last_deny_action, last_deny_message, last_deny_target_type, last_deny_target_id;
    // Order of the two closures across one request ("deny" then "gate").
    std::vector<std::string> order;

    bool wire_gate{true};
    bool wire_deny{true};

    yuzu::server::test::TestRouteSink sink;

    void wire() {
        data_inventory::Deps deps;
        deps.store = store;
        if (wire_gate) {
            deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                        const std::string& type,
                                        const std::string& op) -> authz::FleetReadGate {
                ++gate_calls;
                order.emplace_back("gate");
                last_gate_type = type;
                last_gate_op = op;
                if (!gate_allow) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403,"message":"denied"}})",
                                    "application/json");
                    return {};
                }
                return {.admitted = true, .scope = scope};
            };
        }
        if (wire_deny) {
            deps.deny_service_scoped_fn = [this](const httplib::Request&, httplib::Response& res,
                                                 const std::string& action,
                                                 const std::string& message,
                                                 const std::string& target_type,
                                                 const std::string& target_id) {
                ++deny_calls;
                order.emplace_back("deny");
                last_deny_action = action;
                last_deny_message = message;
                last_deny_target_type = target_type;
                last_deny_target_id = target_id;
                if (!deny_token)
                    return false;
                res.status = 403;
                res.set_content(R"({"error":{"code":403,"message":"service-scoped"}})",
                                "application/json");
                return true;
            };
        }
        data_inventory::register_data_inventory_routes(sink, deps);
    }
};

// Each case runs against all three routes.
const std::vector<std::pair<std::string, std::string>> kRoutes{
    {"GET", "/api/inventory/tables"},
    {"GET", "/api/inventory/agent-1/some_plugin"},
    {"POST", "/api/inventory/query"},
};

std::unique_ptr<httplib::Response> hit(Harness& h, const std::string& method,
                                       const std::string& path) {
    return method == "GET" ? h.sink.Get(path) : h.sink.Post(path, "{}");
}

} // namespace

// ── Registration shape ────────────────────────────────────────────────────

TEST_CASE("data_inventory_routes: registers exactly 3 routes",
          "[server][routes][data_inventory_routes]") {
    Harness h;
    h.wire();
    CHECK(h.sink.route_count() == 3);
}

// ── Gate pinning (no Postgres needed) ───────────────────────────────────────

TEST_CASE("data_inventory_routes: all 3 routes gate on Inventory:Read through the fleet-read "
          "gate",
          "[server][routes][data_inventory_routes]") {
    for (const auto& [method, path] : kRoutes) {
        INFO(path);
        Harness h;
        h.wire();
        auto r = hit(h, method, path);
        REQUIRE(r);
        CHECK(h.gate_calls == 1);
        CHECK(h.last_gate_type == "Inventory");
        CHECK(h.last_gate_op == "Read");
    }
}

// Kills: swapping the deny closure's arguments for the versioned helper's order (the audit row
// would carry the wrong action or target type); dropping the deny call; running the gate first.
TEST_CASE("data_inventory_routes: a service-scoped token is refused deny-first, with the "
          "closure's (action, message, target_type, target_id) arguments spelled out",
          "[server][routes][data_inventory_routes][security]") {
    for (const auto& [method, path] : kRoutes) {
        INFO(path);
        Harness h;
        h.deny_token = true;
        h.wire();
        auto r = hit(h, method, path);
        REQUIRE(r);
        CHECK(r->status == 403);
        CHECK(h.deny_calls == 1);
        CHECK(h.last_deny_action == "inventory.generic.access_denied");
        CHECK(h.last_deny_message == "service-scoped tokens may not read the generic inventory");
        CHECK(h.last_deny_target_type == "Inventory");
        CHECK(h.last_deny_target_id.empty());
        // Deny-first: the fleet-read gate (which ADMITS a narrowed token) was never entered.
        CHECK(h.gate_calls == 0);
    }
    // For an ordinary caller the order is deny, then gate.
    Harness h;
    h.wire();
    REQUIRE(h.sink.Get("/api/inventory/tables"));
    CHECK(h.order == std::vector<std::string>{"deny", "gate"});
}

TEST_CASE("data_inventory_routes: a gate denial 403s before the store is touched "
          "(null store, no crash)",
          "[server][routes][data_inventory_routes]") {
    Harness h;
    h.gate_allow = false;
    h.wire();

    for (const auto& [method, path] : kRoutes) {
        INFO(path);
        auto r = hit(h, method, path);
        REQUIRE(r);
        CHECK(r->status == 403);
    }
}

// An unwired closure is a misconfigured call site: a 503, never an unrestricted read. Either
// closure missing refuses, and neither case reaches the other closure or the store.
TEST_CASE("data_inventory_routes: an unwired gate or deny closure is a 503, never an "
          "unrestricted read",
          "[server][routes][data_inventory_routes][security]") {
    SECTION("fleet-read gate unwired") {
        for (const auto& [method, path] : kRoutes) {
            INFO(path);
            Harness h;
            h.wire_gate = false;
            h.wire();
            auto r = hit(h, method, path);
            REQUIRE(r);
            CHECK(r->status == 503);
            CHECK(r->body.find("service unavailable") != std::string::npos);
            CHECK(h.deny_calls == 0);
        }
    }
    SECTION("service-scoped deny closure unwired") {
        for (const auto& [method, path] : kRoutes) {
            INFO(path);
            Harness h;
            h.wire_deny = false;
            h.wire();
            auto r = hit(h, method, path);
            REQUIRE(r);
            CHECK(r->status == 503);
            CHECK(r->body.find("service unavailable") != std::string::npos);
            CHECK(h.gate_calls == 0);
        }
    }
}

TEST_CASE("data_inventory_routes: a null store answers 503 on every route without crashing",
          "[server][routes][data_inventory_routes]") {
    Harness h; // store stays null
    h.wire();

    auto r1 = h.sink.Get("/api/inventory/tables");
    REQUIRE(r1);
    CHECK(r1->status == 503);

    auto r2 = h.sink.Get("/api/inventory/agent-1/some_plugin");
    REQUIRE(r2);
    CHECK(r2->status == 503);

    auto r3 = h.sink.Post("/api/inventory/query", "{}");
    REQUIRE(r3);
    CHECK(r3->status == 503);
}

// ── PG-backed: real InventoryStore ──────────────────────────────────────────

namespace {

// Shares the "inventory" key with test_inventory_store.cpp's own template
// (identical resulting schema — the registry replay-verifies against the
// fingerprint, not the setup lambda's literal text).
yuzu::test::PgTestTemplate data_inventory_tpl{
    "inventory", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        InventoryStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("inventory template: store failed to migrate");
    }};

struct PgHarness {
    std::optional<yuzu::test::PostgresTestDb> db;
    std::optional<yuzu::server::pg::PgPool> pool;
    std::unique_ptr<InventoryStore> store;

    // The fake gate admits every caller with this scope (nullopt = unrestricted).
    authz::VisibleSet scope{};

    yuzu::server::test::TestRouteSink sink; // LAST — see file header.

    PgHarness() {
        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        db.emplace(data_inventory_tpl);
        REQUIRE(db->available());
        pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = db->dsn(), .size = 4});
        REQUIRE(pool->valid());
        store = std::make_unique<InventoryStore>(*pool);
        REQUIRE(store->is_open());

        data_inventory::Deps deps;
        deps.store = store.get();
        deps.fleet_read_fn = [this](const httplib::Request&, httplib::Response&,
                                    const std::string&,
                                    const std::string&) -> authz::FleetReadGate {
            return {.admitted = true, .scope = scope};
        };
        deps.deny_service_scoped_fn = [](const httplib::Request&, httplib::Response&,
                                         const std::string&, const std::string&,
                                         const std::string&, const std::string&) { return false; };
        data_inventory::register_data_inventory_routes(sink, deps);
    }
};

} // namespace

TEST_CASE("GET /api/inventory/tables: happy path lists a reported plugin",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    h.store->upsert("agent-1", "software_inventory", R"({"a":1})", 100);

    auto res = h.sink.Get("/api/inventory/tables");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["tables"].size() == 1);
    CHECK(body["tables"][0]["plugin"] == "software_inventory");
    CHECK(body["tables"][0]["agent_count"] == 1);
}

TEST_CASE("GET /api/inventory/:agent_id/:plugin: happy path returns the stored blob, "
          "and a genuinely-absent pair is 404",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    h.store->upsert("agent-2", "os_info", R"({"build":"abc123"})", 200);

    auto res = h.sink.Get("/api/inventory/agent-2/os_info");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["agent_id"] == "agent-2");
    CHECK(body["plugin"] == "os_info");
    CHECK(body["data"]["build"] == "abc123");

    auto missing = h.sink.Get("/api/inventory/agent-nope/os_info");
    REQUIRE(missing);
    CHECK(missing->status == 404);
}

TEST_CASE("GET /api/inventory/:agent_id/:plugin: a typed source's stray generic row is 404, "
          "never served under Infrastructure:Read (ADR-0070 D12)",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    // As an older server's gateway path would have written it: device_ci's serial
    // belongs behind Inventory:Read in its own store, never in this generic read.
    h.store->upsert("agent-2", "device_ci", R"({"serial":"abc123"})", 200);
    {
        // The row really is there (upsert returns void): counted in SQL, since the
        // store's own reads exclude typed sources.
        auto lease = h.pool->acquire();
        REQUIRE(lease);
        auto seeded = yuzu::server::pg::exec_params(
            lease.get(),
            "SELECT 1 FROM inventory_store.inventory_data "
            "WHERE agent_id = 'agent-2' AND plugin = 'device_ci'",
            std::vector<std::string>{});
        REQUIRE(seeded.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(seeded.get()) == 1);
    }

    auto res = h.sink.Get("/api/inventory/agent-2/device_ci");
    REQUIRE(res);
    CHECK(res->status == 404);
    CHECK(res->body.find("abc123") == std::string::npos);

    auto tables = h.sink.Get("/api/inventory/tables");
    REQUIRE(tables);
    CHECK(tables->status == 200);
    CHECK(tables->body.find("device_ci") == std::string::npos);
}

TEST_CASE("POST /api/inventory/query: happy path filters by agent_id",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    h.store->upsert("agent-3", "software_inventory", R"({"x":1})", 300);
    h.store->upsert("agent-4", "software_inventory", R"({"y":2})", 301);

    auto res = h.sink.Post("/api/inventory/query", R"({"agent_id":"agent-3"})");
    REQUIRE(res);
    CHECK(res->status == 200);
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["results"].size() == 1);
    CHECK(body["results"][0]["agent_id"] == "agent-3");
    CHECK(body["result_truncated_by_cap"] == false);
    // #4496: emitted unconditionally (0 when nothing was excluded), same
    // convention as `count`/`result_truncated_by_cap` on this route.
    CHECK(body["results_excluded_by_poison"] == 0);
}

// A NUL or another byte below 0x20 cannot be bound by the store. Without the shared refusal an
// UNRESTRICTED caller's id reaches the store and the route answers a degraded 503 for a permanent
// error. The legacy routes keep their own body shape (code + message + meta, no retry hint).
// Kills: removing `validate_request_ids` from the single-record handler or from the query handler:
// each answers a non-400.
TEST_CASE("data_inventory_routes: an agent_id or plugin with a NUL or control byte is a 400, "
          "before any store read",
          "[server][routes][data_inventory_routes][rest][pg][security]") {
    PgHarness h;
    h.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    const std::string agent_msg = "agent_id must be at most 256 bytes with no byte below 0x20";
    const std::string plugin_msg = "plugin must not contain a byte below 0x20";
    const auto check_400 = [&](const std::unique_ptr<httplib::Response>& res,
                               const std::string& message) {
        REQUIRE(res);
        CHECK(res->status == 400);
        const auto j = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j.at("error").at("code") == 400);
        CHECK(j.at("error").at("message") == message);
        CHECK(j.at("meta").at("api_version") == "v1");
        CHECK_FALSE(j.at("error").contains("retry_after_ms"));
    };

    for (const char* esc : {R"(\u0000)", R"(\u001f)", R"(\n)"}) {
        INFO(esc);
        check_400(h.sink.Post("/api/inventory/query", std::string(R"({"agent_id":"ab)") + esc +
                                                          R"(cd"})"),
                  agent_msg);
        check_400(h.sink.Post("/api/inventory/query", std::string(R"({"plugin":"ab)") + esc +
                                                          R"(cd"})"),
                  plugin_msg);
    }
    for (const char byte : {'\0', '\x1f', '\x01'}) {
        const std::string id = std::string("ab") + byte + "cd";
        INFO(static_cast<int>(byte));
        check_400(h.sink.Get("/api/inventory/" + id + "/src_a"), agent_msg);
        check_400(h.sink.Get("/api/inventory/agent-a/" + id), plugin_msg);
    }
    check_400(h.sink.Get("/api/inventory/" + std::string(257, 'a') + "/src_a"), agent_msg);

    // A normal id still reads; an absent one is a 404, not a 400.
    auto ok = h.sink.Post("/api/inventory/query", R"({"agent_id":"agent-a","plugin":"src_a"})");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.sink.Get("/api/inventory/agent-a/src_a")->status == 200);
    CHECK(h.sink.Get("/api/inventory/ghost/src_a")->status == 404);
}

TEST_CASE("POST /api/inventory/query: since and until are presence-tracked and until of zero and "
          "malformed bounds are a 400 (#4644)",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    h.store->upsert("agent-1", "bound_src", R"({"x":1})", 100);
    h.store->upsert("agent-2", "bound_src", R"({"x":2})", 200);
    h.store->upsert("agent-3", "bound_src", R"({"x":3})", 300);

    const auto rows = [&h](const std::string& extra) -> std::size_t {
        auto res = h.sink.Post("/api/inventory/query",
                               R"({"plugin":"bound_src")" + extra + "}");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        return body["results"].size();
    };
    CHECK(rows("") == 3);
    CHECK(rows(R"(,"since":0)") == 3); // a literal 0 lower bound matches what omitting it matches
    CHECK(rows(R"(,"since":200)") == 2);
    CHECK(rows(R"(,"until":200)") == 2);
    CHECK(rows(R"(,"since":200,"until":200)") == 1);

    for (const char* bad : {R"({"until":0})", R"({"until":-5})", R"({"since":-1})",
                            R"({"since":"1"})", R"({"until":null})", R"({"since":1.5})",
                            R"({"since":0,"until":0})"}) {
        INFO(bad);
        auto res = h.sink.Post("/api/inventory/query", bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto body = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK(body["error"]["code"] == 400);
    }
    auto zero = h.sink.Post("/api/inventory/query", R"({"until":0})");
    REQUIRE(zero);
    CHECK(json::parse(zero->body)["error"]["message"] ==
          "until must be a positive epoch second or omitted");
}

TEST_CASE("POST /api/inventory/query: a body that is valid JSON but not an object is 400, not a 500 "
          "(#4644)",
          "[server][routes][data_inventory_routes][numeric_params][rest][pg]") {
    PgHarness h;
    for (const char* bad : {"[]", "null", "5", R"("x")", "true"}) {
        INFO(bad);
        auto res = h.sink.Post("/api/inventory/query", bad);
        REQUIRE(res);
        CHECK(res->status == 400);
    }
}

TEST_CASE("POST /api/inventory/query: limit is read as 64 bits and a wrapped, zero, negative or "
          "non-integer value is not silently a different page size (#4644)",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    h.store->upsert("agent-1", "limit_src", R"({"x":1})", 100);
    h.store->upsert("agent-2", "limit_src", R"({"x":2})", 200);
    h.store->upsert("agent-3", "limit_src", R"({"x":3})", 300);

    const auto rows = [&h](const std::string& limit) -> std::size_t {
        auto res = h.sink.Post("/api/inventory/query",
                               R"({"plugin":"limit_src","limit":)" + limit + "}");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        auto body = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        return body["results"].size();
    };
    CHECK(rows("2") == 2);
    // 4294967297 wrapped to 1 through the int read and answered one row.
    CHECK(rows("4294967297") == 3);
    CHECK(rows("18446744073709551615") == 3);

    for (const char* bad : {R"({"limit":0})", R"({"limit":-1})", R"({"limit":"5"})",
                            R"({"limit":5.5})", R"({"limit":null})", R"({"limit":true})"}) {
        INFO(bad);
        auto res = h.sink.Post("/api/inventory/query", bad);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto body = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        CHECK(body["error"]["code"] == 400);
    }
}

TEST_CASE("POST /api/inventory/query: invalid JSON body is a 400",
          "[server][routes][data_inventory_routes][rest][pg]") {
    PgHarness h;
    auto res = h.sink.Post("/api/inventory/query", "not json");
    REQUIRE(res);
    CHECK(res->status == 400);
}

// ── #2437-class depth guard (C7/C8) ─────────────────────────────────────────
//
// data_json is a generic ADR-0016 sync-framework blob written verbatim off
// the wire (see the write-side guard, gateway_service_impl.cpp's
// ProxyInventory) with no depth check until that fix shipped - a row seeded
// directly (as here, bypassing the now-guarded write path, matching this
// branch's established pattern for proving a read-side guard independently)
// or written before that fix, still reaches these reads. Reachability-proxy
// depth (35 > kMcpMaxJsonDepth's 32), never the real ~100,000-level attack
// depth.

namespace {
const std::string kPoisonedJson = std::string(35, '[') + std::string(35, ']');
} // namespace

TEST_CASE("GET /api/inventory/:agent_id/:plugin: a poisoned data_json is excluded as a clean "
          "404, never a 200 with a poisoned dump",
          "[server][routes][data_inventory_routes][rest][pg][security]") {
    PgHarness h;
    h.store->upsert("agent-poisoned", "custom_source", kPoisonedJson, 400);

    // Confirm the seed actually landed with the poisoned bytes intact before
    // exercising the route below - otherwise a skipped/failed upsert would
    // let this test pass for the wrong reason (a genuinely-absent row is
    // also a 404).
    auto seeded = h.store->get("agent-poisoned", "custom_source", std::nullopt);
    REQUIRE(seeded.has_value());
    REQUIRE(seeded->has_value());
    CHECK((*seeded)->data_json == kPoisonedJson);

    auto res = h.sink.Get("/api/inventory/agent-poisoned/custom_source");
    REQUIRE(res);
    CHECK(res->status == 404); // same shape as a genuinely-absent record, never a crash/200
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(body["error"]["code"] == 404);
}

// #4496: this test predates the `results_excluded_by_poison` signal - it
// originally only proved the exclusion was silent-but-safe (no crash, `count`
// consistent). It now also proves the caller can TELL a record was excluded,
// which #4496 exists to fix (the response otherwise looks identical to "no
// poisoned records existed").
TEST_CASE("POST /api/inventory/query: a poisoned record is excluded, a healthy matching "
          "record is still returned, and count stays consistent with the exclusion",
          "[server][routes][data_inventory_routes][rest][pg][security]") {
    PgHarness h;
    h.store->upsert("agent-poisoned2", "custom_source", kPoisonedJson, 500);
    h.store->upsert("agent-healthy", "custom_source", R"({"ok":true})", 501);

    // Same false-green trap as the GET test above: confirm both rows actually
    // seeded with their intended bytes before relying on the query route's
    // count/exclusion behavior to prove anything.
    auto poisoned_seed = h.store->get("agent-poisoned2", "custom_source", std::nullopt);
    REQUIRE(poisoned_seed.has_value());
    REQUIRE(poisoned_seed->has_value());
    CHECK((*poisoned_seed)->data_json == kPoisonedJson);
    auto healthy_seed = h.store->get("agent-healthy", "custom_source", std::nullopt);
    REQUIRE(healthy_seed.has_value());
    REQUIRE(healthy_seed->has_value());
    CHECK((*healthy_seed)->data_json == R"({"ok":true})");

    auto res = h.sink.Post("/api/inventory/query", R"({"plugin":"custom_source"})");
    REQUIRE(res);
    CHECK(res->status == 200); // no crash, no 5xx from the poisoned row
    auto body = json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    REQUIRE(body["results"].size() == 1);
    CHECK(body["results"][0]["agent_id"] == "agent-healthy");
    CHECK(body["count"] == 1); // consistent with the exclusion, not silently wrong
    // #4496: the signal this test was missing before - without it, this
    // response is byte-for-byte identical to "no poisoned record existed".
    CHECK(body["results_excluded_by_poison"] == 1);
}

// Kills: the gate's scope replaced by nullopt on any one handler (applied alone to production
// code): tables counts the hidden device, query returns its rows, the single read serves it.
// Kills: confinement moved to a post-filter (the limit-1 page would be empty: the hidden rows are
// newer and sort first). The REAL gate (group-only caller, RBAC states) is
// test_rest_inventory_real_gate_authz.cpp; this case pins that the scope reaches the store.
TEST_CASE("data_inventory_routes: the gate's scope is the store's pushdown on all 3 routes",
          "[server][routes][data_inventory_routes][rest][pg][security]") {
    PgHarness h;
    h.store->upsert("agent-vis", "p1", R"({"m":"visible"})", 100);
    h.store->upsert("agent-hid", "p1", R"({"m":"HIDDEN-p1"})", 300);
    h.store->upsert("agent-hid", "p2", R"({"m":"HIDDEN-p2"})", 301);

    const auto agents_of = [](const std::string& body) {
        std::vector<std::string> out;
        const auto j = json::parse(body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        for (const auto& r : j.at("results"))
            out.push_back(r.at("agent_id").get<std::string>());
        return out;
    };

    SECTION("an engaged scope reads only its own devices") {
        h.scope = authz::VisibleSet{std::unordered_set<std::string>{"agent-vis"}};
        auto q = h.sink.Post("/api/inventory/query", "{}");
        REQUIRE(q);
        REQUIRE(q->status == 200);
        CHECK(agents_of(q->body) == std::vector<std::string>{"agent-vis"});
        CHECK(q->body.find("HIDDEN") == std::string::npos);

        // A full page after confinement, though the hidden rows sort ahead of the visible one.
        auto paged = h.sink.Post("/api/inventory/query", R"({"limit":1})");
        REQUIRE(paged);
        CHECK(agents_of(paged->body) == std::vector<std::string>{"agent-vis"});

        auto t = h.sink.Get("/api/inventory/tables");
        REQUIRE(t);
        REQUIRE(t->status == 200);
        const auto tj = json::parse(t->body);
        REQUIRE(tj.at("tables").size() == 1);
        CHECK(tj.at("tables")[0].at("plugin") == "p1");
        CHECK(tj.at("tables")[0].at("agent_count") == 1);

        CHECK(h.sink.Get("/api/inventory/agent-vis/p1")->status == 200);
        // A hidden device reads exactly like one that does not exist.
        auto hidden = h.sink.Get("/api/inventory/agent-hid/p1");
        auto ghost = h.sink.Get("/api/inventory/agent-ghost/p1");
        REQUIRE(hidden);
        REQUIRE(ghost);
        CHECK(hidden->status == 404);
        CHECK(hidden->body == ghost->body);
    }
    SECTION("a present-empty scope reads nothing, never the fleet") {
        h.scope = authz::VisibleSet{std::unordered_set<std::string>{}};
        auto q = h.sink.Post("/api/inventory/query", "{}");
        REQUIRE(q);
        CHECK(agents_of(q->body).empty());
        auto t = h.sink.Get("/api/inventory/tables");
        REQUIRE(t);
        CHECK(json::parse(t->body).at("tables").empty());
        CHECK(h.sink.Get("/api/inventory/agent-hid/p1")->status == 404);
    }
    SECTION("an unrestricted gate reads the whole store") {
        auto q = h.sink.Post("/api/inventory/query", "{}");
        REQUIRE(q);
        CHECK(agents_of(q->body).size() == 3);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Wiring tripwire: every case above proves register_data_inventory_routes'
// OWN handlers are correct, but nothing above reads server.cpp — a future
// edit that drops the production `register_data_inventory_routes(...)` call
// at server.cpp's registration site would leave every case above green
// while the real server 404s all 3 routes. Mirrors
// test_schedule_routes.cpp's tripwire.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("data_inventory_routes: wiring -- server.cpp still calls "
          "register_data_inventory_routes",
          "[server][routes][data_inventory_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    CHECK(src.find("register_data_inventory_routes(") != std::string::npos);
}
