// test_rest_inventory_reads.cpp - HTTP-level tests for the three generic inventory reads on the
// REST v1 surface: POST /api/v1/inventory/query, GET /api/v1/inventory/tables and
// GET /api/v1/inventory/{agent_id}/{plugin}.
//
// The routes read through the shared model (`inventory_model.hpp`) behind the fleet-read gate; the
// harness gate here admits unrestricted. The real gate and the real scope are exercised in
// test_rest_inventory_real_gate_authz.cpp; this file proves request parsing, the
// response projection (keyset `cursor` / `next_cursor`, truthful `pagination`, poison exclusion) and the
// store-degrade mapping, driven in-process through TestRouteSink (no socket).

#include "rest_api_v1.hpp"
#include "inventory_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "../test_helpers.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;
using yuzu::server::pg::PgPool;

namespace {

// Shares the "inventory" key with test_inventory_store.cpp (identical migrated schema).
yuzu::test::PgTestTemplate reads_tpl{"inventory", [](const std::string& dsn) {
                                         PgPool pool{{.conninfo = dsn, .size = 1}};
                                         InventoryStore store{pool};
                                         if (!store.is_open())
                                             throw std::runtime_error(
                                                 "inventory template: store failed to migrate");
                                     }};

// Nested deeper than the shared depth bound (32): the store holds it, a read must not serve it.
const std::string kPoisoned = std::string(40, '[') + std::string(40, ']');

struct ReadsHarness {
    bool perm_allow{true};
    yuzu::MetricsRegistry metrics;
    RestApiV1 api;
    yuzu::server::test::TestRouteSink sink; // LAST: its handlers capture `this`

    explicit ReadsHarness(InventoryStore* store) {
        auto auth_fn = [](const httplib::Request&,
                          httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "admin";
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) -> bool {
            if (!perm_allow) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto audit_fn = [](const httplib::Request&, const std::string&, const std::string&,
                           const std::string&, const std::string&, const std::string&) -> bool {
            return true;
        };
        // The fleet-read gate admits unrestricted (std::nullopt scope) unless `perm_allow` is
        // off, when it writes a 403 and refuses. The real gate and the scope it hands the store
        // are exercised in test_rest_inventory_real_gate_authz.cpp.
        auto fleet_read_fn = [this](const httplib::Request&, httplib::Response& res,
                                    const std::string&,
                                    const std::string&) -> authz::FleetReadGate {
            if (!perm_allow) {
                res.status = 403;
                return {};
            }
            return {true, std::nullopt};
        };
        api.register_routes(sink, auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/nullptr, /*mgmt_store=*/nullptr, /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr, /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr, /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr, /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr, /*audit_store=*/nullptr, /*tag_push_fn=*/{},
                            store, /*product_pack_store=*/nullptr, /*sw_deploy_store=*/nullptr,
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

    // POST /api/v1/inventory/query; returns the parsed body and the status.
    json query(const std::string& body, int& status) {
        auto res = sink.Post("/api/v1/inventory/query", body);
        REQUIRE(res);
        status = res->status;
        return json::parse(res->body, nullptr, false);
    }
    json get(const std::string& path, int& status) {
        auto res = sink.Get(path);
        REQUIRE(res);
        status = res->status;
        return json::parse(res->body, nullptr, false);
    }
};

// "agent/plugin" of every record in a response's `data`, in served order: exact-list assertions.
std::vector<std::string> keys(const json& body) {
    std::vector<std::string> out;
    for (const auto& r : body.at("data"))
        out.push_back(r.at("agent_id").get<std::string>() + "/" + r.at("plugin").get<std::string>());
    return out;
}
using Keys = std::vector<std::string>;

// A row with `bytes` of non-JSON text, written in SQL so the store's own size limits on ingest do
// not apply. Not valid JSON, so it is served as a JSON string.
void insert_big(PgPool& pool, const std::string& agent, const std::string& plugin,
                std::int64_t bytes, std::int64_t collected_at) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(
        lease.get(),
        "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, collected_at) "
        "VALUES ($1, $2, repeat('x', $3::int), $4::bigint)",
        std::vector<std::string>{agent, plugin, std::to_string(bytes), std::to_string(collected_at)});
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

// One migrated database, a 4-connection pool and an open store for each PG case.
struct PgRig {
    yuzu::test::PostgresTestDb db;
    std::optional<PgPool> pool;
    std::optional<InventoryStore> store;
    explicit PgRig(yuzu::test::PgTestTemplate& tpl) : db(tpl) {
        REQUIRE(db.available());
        pool.emplace(PgPool::Options{.conninfo = db.dsn(), .size = 4});
        REQUIRE(pool->valid());
        store.emplace(*pool);
        REQUIRE(store->is_open());
    }
};

#define REQUIRE_PG_RIG(rig)                                                                        \
    if (yuzu::test::pg_admin_dsn_env() == nullptr) {                                               \
        SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");                            \
    }                                                                                              \
    PgRig rig{reads_tpl}


} // namespace

// -- No-PG branches ------------------------------------------------------------------------------

TEST_CASE("REST inventory reads: a denied permission check reaches the wire and reads nothing",
          "[rest][inventory_reads]") {
    ReadsHarness h{/*store=*/nullptr};
    h.perm_allow = false;
    for (const auto& [method, path, body] :
         {std::tuple<std::string, std::string, std::string>{"GET", "/api/v1/inventory/tables", ""},
          {"GET", "/api/v1/inventory/agent-a/src_a", ""},
          {"POST", "/api/v1/inventory/query", "{}"}}) {
        INFO(method << " " << path);
        auto res = h.sink.dispatch(method, path, body);
        REQUIRE(res);
        CHECK(res->status == 403);
    }
}

TEST_CASE("REST inventory reads: an absent store is a 503 without a retry hint on every route",
          "[rest][inventory_reads]") {
    ReadsHarness h{/*store=*/nullptr};
    for (const auto& [method, path, body] :
         {std::tuple<std::string, std::string, std::string>{"GET", "/api/v1/inventory/tables", ""},
          {"GET", "/api/v1/inventory/agent-a/src_a", ""},
          {"POST", "/api/v1/inventory/query", "{}"}}) {
        INFO(method << " " << path);
        auto res = h.sink.dispatch(method, path, body);
        REQUIRE(res);
        CHECK(res->status == 503);
        const auto j = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j.at("error").at("code") == 503);
        CHECK(j.at("error").at("message") == "inventory store not available");
        // A wiring fault is not transient: no retry advice, and never a data key.
        CHECK(j.at("error").at("retry_after_ms").is_null());
        CHECK_FALSE(j.contains("data"));
    }
}

// -- POST /api/v1/inventory/query: parsing -------------------------------------------------------

TEST_CASE("REST inventory query: a wrong-typed or out-of-range argument is a 400 with the field "
          "named, never a 500 and never a widened read",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    ReadsHarness h{&*rig.store};
    int status = 0;

    struct Bad {
        const char* body;
        const char* message;
    };
    for (const Bad& bad : {
             Bad{R"({"agent_id":123})", "agent_id must be a string"},
             Bad{R"({"agent_id":["a"]})", "agent_id must be a string"},
             Bad{R"({"agent_id":null})", "agent_id must be a string"},
             Bad{R"({"plugin":5})", "plugin must be a string"},
             Bad{R"({"plugin":{"a":1}})", "plugin must be a string"},
             Bad{R"({"limit":0})", "limit must be at least 1"},
             Bad{R"({"limit":-1})", "limit must be at least 1"},
             Bad{R"({"limit":"5"})", "limit must be a JSON integer"},
             Bad{R"({"limit":5.5})", "limit must be a JSON integer"},
             Bad{R"({"limit":null})", "limit must be a JSON integer"},
             Bad{R"({"cursor":5})", "cursor must be a string"},
             Bad{R"({"cursor":null})", "cursor must be a string"},
             Bad{R"({"cursor":["i1"]})", "cursor must be a string"},
             Bad{R"({"cursor":""})", "cursor is not valid; restart from the first page"},
             Bad{R"({"cursor":"not-a-cursor"})", "cursor is not valid; restart from the first page"},
         }) {
        INFO(bad.body);
        auto j = h.query(bad.body, status);
        CHECK(status == 400);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j.at("error").at("code") == 400);
        CHECK(j.at("error").at("message") == bad.message);
        CHECK_FALSE(j.contains("data"));
    }
    // since/until keep their presence-tracked rules (unchanged), and a non-object body is a 400.
    for (const char* bad : {R"({"until":0})", R"({"since":-1})", R"({"since":"1"})", "[]", "null"}) {
        INFO(bad);
        h.query(bad, status);
        CHECK(status == 400);
    }
}

TEST_CASE("REST inventory query: limit clamps above 1000, and there is no offset",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    rig.store->upsert("agent-b", "src_a", R"({"n":2})", 200);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto j = h.query(R"({"limit":5000})", status);
    REQUIRE(status == 200);
    CHECK(j.at("pagination").at("page_size") == 1000); // clamped, not refused
    CHECK(keys(j) == Keys{"agent-a/src_a", "agent-b/src_a"});

    // The integer offset is gone: it reads as an unknown key, the response has no offset field
    // and no `next_offset`, and the first page is served.
    j = h.query(R"({"offset":1})", status);
    REQUIRE(status == 200);
    CHECK(keys(j) == Keys{"agent-a/src_a", "agent-b/src_a"});
    CHECK_FALSE(j.contains("offset"));
    CHECK_FALSE(j.contains("next_offset"));
    CHECK(j.at("next_cursor").is_null());
}

// -- POST /api/v1/inventory/query: response shape and paging --------------------------------------

TEST_CASE("REST inventory query: the default response reports limit, next_cursor and the "
          "exclusion counters",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 300);
    rig.store->upsert("agent-b", "src_a", R"({"n":2})", 200);
    rig.store->upsert("agent-c", "src_a", R"({"n":3})", 100);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto j = h.query(R"({"plugin":"src_a"})", status);
    REQUIRE(status == 200);
    CHECK(keys(j) == Keys{"agent-a/src_a", "agent-b/src_a", "agent-c/src_a"});
    // Exact record shape, `data` a JSON value (not a string).
    CHECK(j.at("data").at(0) == json::parse(R"({"agent_id":"agent-a","plugin":"src_a","data":{"n":1},"collected_at":300})"));
    // `pagination` describes THIS page; a keyset page has no row index, so there is no `start`.
    CHECK(j.at("pagination") == json::parse(R"({"total":3,"page_size":100})"));
    CHECK_FALSE(j.contains("offset"));
    CHECK(j.at("next_cursor").is_null()); // 3 of a possible 100: nothing follows
    CHECK(j.at("results_excluded_by_poison") == 0);
    CHECK_FALSE(j.contains("results_excluded_by_size")); // present only when nonzero
    CHECK(j.at("result_truncated_by_cap") == false);
    CHECK(j.at("meta") == json::parse(R"({"api_version":"v1"})"));
}

TEST_CASE("REST inventory query: next_cursor pages through the records, including a page that "
          "is exactly full",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    // Key order a1 ... a5 is the reverse of newest first (a5 was collected last).
    for (int i = 1; i <= 5; ++i)
        rig.store->upsert("agent-a" + std::to_string(i), "src_p", R"({"n":)" + std::to_string(i) + "}",
                          i * 100);
    ReadsHarness h{&*rig.store};
    int status = 0;
    // The request body for a page: the same filters on every page, plus the previous cursor.
    const auto page = [&](int limit, const json& cursor = nullptr) {
        json body{{"plugin", "src_p"}, {"limit", limit}};
        if (!cursor.is_null())
            body["cursor"] = cursor;
        return h.query(body.dump(), status);
    };

    SECTION("five records at limit two: pages of 2, 2, 1") {
        auto p1 = page(2);
        REQUIRE(status == 200);
        CHECK(keys(p1) == Keys{"agent-a1/src_p", "agent-a2/src_p"});
        CHECK(p1.at("pagination") == json::parse(R"({"total":2,"page_size":2})"));
        REQUIRE(p1.at("next_cursor").is_string());

        auto p2 = page(2, p1.at("next_cursor"));
        REQUIRE(status == 200);
        CHECK(keys(p2) == Keys{"agent-a3/src_p", "agent-a4/src_p"});
        CHECK(p2.at("pagination") == json::parse(R"({"total":2,"page_size":2})"));
        REQUIRE(p2.at("next_cursor").is_string());
        CHECK(p2.at("next_cursor") != p1.at("next_cursor"));

        auto p3 = page(2, p2.at("next_cursor"));
        REQUIRE(status == 200);
        CHECK(keys(p3) == Keys{"agent-a5/src_p"});
        CHECK(p3.at("pagination") == json::parse(R"({"total":1,"page_size":2})"));
        CHECK(p3.at("next_cursor").is_null()); // short page: the end
    }
    SECTION("page N is exactly full: the cursor still leads on, the following page is empty") {
        auto p1 = page(4);
        REQUIRE(status == 200);
        CHECK(keys(p1) == Keys{"agent-a1/src_p", "agent-a2/src_p", "agent-a3/src_p", "agent-a4/src_p"});
        auto p2 = page(1, p1.at("next_cursor"));
        REQUIRE(status == 200);
        CHECK(keys(p2) == Keys{"agent-a5/src_p"});
        // Exactly full (limit 1, one row left): a cursor is issued, and it ends in an empty page.
        REQUIRE(p2.at("next_cursor").is_string());
        auto past = page(1, p2.at("next_cursor"));
        REQUIRE(status == 200);
        CHECK(keys(past).empty());
        CHECK(past.at("pagination") == json::parse(R"({"total":0,"page_size":1})"));
        CHECK(past.at("next_cursor").is_null());
    }
    SECTION("concatenated pages equal the one-shot read") {
        std::vector<std::string> paged;
        json cursor = nullptr;
        for (int guard = 0; guard < 10; ++guard) {
            auto pg = page(2, cursor);
            REQUIRE(status == 200);
            for (auto& k : keys(pg))
                paged.push_back(k);
            if (pg.at("next_cursor").is_null())
                break;
            cursor = pg.at("next_cursor");
        }
        auto all = h.query(R"({"plugin":"src_p"})", status);
        REQUIRE(status == 200);
        CHECK(paged == keys(all));
        CHECK(paged.size() == 5);
    }
    SECTION("a cursor presented with different filters, and a tampered one, are a 400") {
        auto p1 = page(2);
        REQUIRE(status == 200);
        const auto cursor = p1.at("next_cursor").get<std::string>();
        for (const json& body : {json{{"plugin", "other"}, {"cursor", cursor}},
                                 json{{"plugin", "src_p"}, {"agent_id", "agent-a1"}, {"cursor", cursor}},
                                 json{{"plugin", "src_p"}, {"since", 1}, {"cursor", cursor}},
                                 json{{"cursor", cursor}}}) {
            INFO(body.dump());
            auto j = h.query(body.dump(), status);
            CHECK(status == 400);
            CHECK(j.at("error").at("message").get<std::string>().find("does not match this query") !=
                  std::string::npos);
            CHECK_FALSE(j.contains("data"));
        }
        // A cursor with its last character changed, one cut short and one grown past the bound.
        std::string flipped = cursor;
        flipped.back() = flipped.back() == 'A' ? 'B' : 'A';
        for (const std::string& bad :
             {flipped, cursor.substr(0, cursor.size() - 3), cursor + "AAAA", std::string("i1:x:y"),
              std::string(3000, 'A')}) {
            INFO(bad.substr(0, 40));
            auto j = h.query(json{{"plugin", "src_p"}, {"cursor", bad}}.dump(), status);
            CHECK(status == 400);
            CHECK_FALSE(j.contains("data"));
        }
    }
    SECTION("a second spelling of the same position is a 400") {
        auto p1 = page(2);
        REQUIRE(status == 200);
        const auto cursor = p1.at("next_cursor").get<std::string>();
        // The last character of an unpadded base64url payload whose length is not a multiple of
        // four carries unused bits: every setting of them decodes to the same bytes.
        const auto payload_chars = cursor.size() - cursor.rfind(':') - 1;
        REQUIRE((payload_chars % 4 == 2 || payload_chars % 4 == 3));
        const unsigned slack = payload_chars % 4 == 2 ? 15u : 3u;
        const std::string alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        const auto last = alphabet.find(cursor.back());
        REQUIRE(last != std::string::npos);
        REQUIRE((last & slack) == 0);
        for (unsigned bits = 1; bits <= slack; ++bits) {
            std::string other = cursor;
            other.back() = alphabet[last | bits];
            INFO(other);
            auto j = h.query(json{{"plugin", "src_p"}, {"cursor", other}}.dump(), status);
            CHECK(status == 400);
            CHECK_FALSE(j.contains("data"));
        }
    }
    SECTION("limit may change between pages, the filters may not") {
        auto p1 = page(2);
        REQUIRE(status == 200);
        auto p2 = page(1, p1.at("next_cursor"));
        REQUIRE(status == 200);
        CHECK(keys(p2) == Keys{"agent-a3/src_p"});
    }
}

TEST_CASE("REST inventory query: a walk meets every row that stays once, however it is "
          "re-reported or re-created",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    for (int i = 1; i <= 6; ++i)
        rig.store->upsert("agent-a" + std::to_string(i), "src_w", "{}", i * 100);
    ReadsHarness h{&*rig.store};
    int status = 0;
    std::vector<std::string> walked;
    json cursor = nullptr;
    for (int guard = 0; guard < 10; ++guard) {
        json body{{"plugin", "src_w"}, {"limit", 2}};
        if (!cursor.is_null())
            body["cursor"] = cursor;
        auto pg = h.query(body.dump(), status);
        REQUIRE(status == 200);
        for (auto& k : keys(pg))
            walked.push_back(k);
        if (guard == 0) {
            // After page 1 (a1, a2): delete a3 (just ahead), re-report a5 (ahead) and a1 (behind),
            // delete and re-create a6 with an older time, and add a0 behind the position.
            REQUIRE(rig.store->delete_agent("agent-a3"));
            rig.store->upsert("agent-a5", "src_w", R"({"v":2})", 10'000);
            rig.store->upsert("agent-a1", "src_w", R"({"v":2})", 10'000);
            REQUIRE(rig.store->delete_agent("agent-a6"));
            rig.store->upsert("agent-a6", "src_w", R"({"v":2})", 1);
            rig.store->upsert("agent-a0", "src_w", "{}", 10'000);
        }
        if (pg.at("next_cursor").is_null())
            break;
        cursor = pg.at("next_cursor");
    }
    CHECK(walked == std::vector<std::string>{"agent-a1/src_w", "agent-a2/src_w", "agent-a4/src_w",
                                             "agent-a5/src_w", "agent-a6/src_w"});
}

TEST_CASE("REST inventory query: a byte-capped page reports the cursor it actually reached",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    // Three 3.5 MB rows: two fit the 8 MiB response budget, the third does not.
    insert_big(*rig.pool, "agent-1", "big_src", 3'500'000, 300);
    insert_big(*rig.pool, "agent-2", "big_src", 3'500'000, 200);
    insert_big(*rig.pool, "agent-3", "big_src", 3'500'000, 100);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto p1 = h.query(R"({"plugin":"big_src","limit":10})", status);
    REQUIRE(status == 200);
    CHECK(keys(p1) == Keys{"agent-1/big_src", "agent-2/big_src"});
    CHECK(p1.at("result_truncated_by_cap") == true);
    // The page stopped at 2 of the 3 selected: the cursor names the second row, not the third.
    REQUIRE(p1.at("next_cursor").is_string());
    CHECK(p1.at("pagination") == json::parse(R"({"total":2,"page_size":10})"));

    auto p2 = h.query(json{{"plugin", "big_src"}, {"limit", 10}, {"cursor", p1.at("next_cursor")}}.dump(),
                      status);
    REQUIRE(status == 200);
    CHECK(keys(p2) == Keys{"agent-3/big_src"});
    CHECK(p2.at("next_cursor").is_null());
}

// Kills: a truncated page whose last row no cursor can name being served as complete (the flag
// dropped), or with `next_cursor` absent or invented.
TEST_CASE("REST inventory query: a row stored before the ingest bound that no cursor can name is "
          "served as truncated with a null next_cursor",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    // Direct insert: upsert() refuses a plugin name this long.
    insert_big(*rig.pool, "agent-0ld", std::string(1600, 'p'), 4, 200); // first in key order
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto j = h.query(R"({"limit":1})", status);
    REQUIRE(status == 200);
    CHECK(j.at("data").size() == 1);
    CHECK(j.at("result_truncated_by_cap") == true);
    REQUIRE(j.contains("next_cursor"));
    CHECK(j.at("next_cursor").is_null());
}

// Kills: the cursor page dropping `until` (rows later than the window appear) or `since` (the one
// row collected before the window, which sorts inside the last page, appears), or the clamped limit
// not applying to a page that carries a cursor.
TEST_CASE("REST inventory query: a walk keeps since, until and the clamped limit on the cursor page",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    {
        auto lease = rig.pool->acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(lease.get(),
                                               "INSERT INTO inventory_store.inventory_data "
                                               "(agent_id, plugin, data_json, collected_at) "
                                               "SELECT 'agent-' || lpad(g::text, 4, '0'), 'src_w', "
                                               "'{}', g FROM generate_series(1, 2010) AS g "
                                               "UNION ALL SELECT 'agent-2004x', 'src_w', '{}', 1",
                                               std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    ReadsHarness h{&*rig.store};
    int status = 0;
    json body{{"since", 3}, {"until", 2005}, {"limit", 5000}};

    auto p1 = h.query(body.dump(), status);
    REQUIRE(status == 200);
    CHECK(p1.at("data").size() == 1000); // clamped from 5000
    CHECK(p1.at("data").at(0).at("collected_at") == 3);
    REQUIRE(p1.at("next_cursor").is_string());
    body["cursor"] = p1.at("next_cursor");
    auto p2 = h.query(body.dump(), status);
    REQUIRE(status == 200);
    CHECK(p2.at("data").size() == 1000); // still clamped
    CHECK(p2.at("data").at(0).at("collected_at") == 1003);
    REQUIRE(p2.at("next_cursor").is_string());
    body["cursor"] = p2.at("next_cursor");
    auto p3 = h.query(body.dump(), status);
    REQUIRE(status == 200);
    CHECK(keys(p3) == Keys{"agent-2003/src_w", "agent-2004/src_w", "agent-2005/src_w"});
    CHECK(p3.at("next_cursor").is_null());
}

TEST_CASE("REST inventory query: a single record over the size cap is counted and stepped past",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    insert_big(*rig.pool, "agent-huge", "big_src", 8'388'609, 300);
    rig.store->upsert("agent-small", "big_src", R"({"n":1})", 200);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto p1 = h.query(R"({"plugin":"big_src","limit":10})", status);
    REQUIRE(status == 200);
    CHECK(keys(p1).empty());
    CHECK(p1.at("result_truncated_by_cap") == true);
    CHECK(p1.at("results_excluded_by_size") == 1);
    // An EMPTY page still carries a cursor, naming the row it stepped past: progress, never a
    // cursor that returns the same empty page again.
    REQUIRE(p1.at("next_cursor").is_string());

    auto p2 = h.query(json{{"plugin", "big_src"}, {"limit", 10}, {"cursor", p1.at("next_cursor")}}.dump(),
                      status);
    REQUIRE(status == 200);
    CHECK(keys(p2) == Keys{"agent-small/big_src"});
    CHECK_FALSE(p2.contains("results_excluded_by_size"));
    CHECK(p2.at("next_cursor").is_null());
}

TEST_CASE("REST inventory query: poisoned records are excluded and counted, and the page they "
          "shorten still pages correctly",
          "[rest][inventory_reads][pg][security]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-0", "src_x", kPoisoned, 400); // first in key order: leads every page
    rig.store->upsert("agent-a", "src_x", R"({"n":1})", 300);
    rig.store->upsert("agent-b", "src_x", R"({"n":2})", 200);
    ReadsHarness h{&*rig.store};
    int status = 0;

    SECTION("everything fits one page") {
        auto j = h.query(R"({"plugin":"src_x"})", status);
        REQUIRE(status == 200);
        CHECK(keys(j) == Keys{"agent-a/src_x", "agent-b/src_x"}); // agent-0 never served
        CHECK(j.at("results_excluded_by_poison") == 1);
        CHECK(j.at("pagination").at("total") == 2);
        CHECK(j.dump().find("[[[[") == std::string::npos);
        CHECK(j.at("next_cursor").is_null());
    }
    SECTION("a full page shortened by a poisoned row continues past it") {
        // limit 2 selects agent-0 and agent-a; agent-0 is excluded, so the page holds one record
        // but the store consumed two positions: the cursor names agent-a, so the next page starts
        // at agent-b.
        auto p1 = h.query(R"({"plugin":"src_x","limit":2})", status);
        REQUIRE(status == 200);
        CHECK(keys(p1) == Keys{"agent-a/src_x"});
        CHECK(p1.at("results_excluded_by_poison") == 1);
        CHECK(p1.at("pagination") == json::parse(R"({"total":1,"page_size":2})"));
        REQUIRE(p1.at("next_cursor").is_string());

        auto p2 = h.query(json{{"plugin", "src_x"}, {"limit", 2}, {"cursor", p1.at("next_cursor")}}.dump(),
                          status);
        REQUIRE(status == 200);
        CHECK(keys(p2) == Keys{"agent-b/src_x"});
        CHECK(p2.at("results_excluded_by_poison") == 0);
        CHECK(p2.at("next_cursor").is_null());
    }
    SECTION("a page of ONLY poisoned rows is empty yet carries a cursor, and the walk ends") {
        // limit 1 selects agent-0 alone: the page is empty, the cursor names agent-0, and the
        // client must keep going rather than stop on an empty page.
        auto p1 = h.query(R"({"plugin":"src_x","limit":1})", status);
        REQUIRE(status == 200);
        CHECK(keys(p1).empty());
        CHECK(p1.at("results_excluded_by_poison") == 1);
        REQUIRE(p1.at("next_cursor").is_string());
        std::vector<std::string> walked;
        json cursor = p1.at("next_cursor");
        for (int guard = 0; guard < 10 && !cursor.is_null(); ++guard) {
            auto pg = h.query(json{{"plugin", "src_x"}, {"limit", 1}, {"cursor", cursor}}.dump(), status);
            REQUIRE(status == 200);
            for (auto& k : keys(pg))
                walked.push_back(k);
            cursor = pg.at("next_cursor");
        }
        CHECK(walked == Keys{"agent-a/src_x", "agent-b/src_x"});
        CHECK(cursor.is_null());
    }
}

// -- GET /api/v1/inventory/{agent_id}/{plugin} ---------------------------------------------------

TEST_CASE("REST inventory get: a stored record is served as a JSON value, absent and poisoned "
          "records are the same 404",
          "[rest][inventory_reads][pg][security]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1,"tags":["x"]})", 300);
    rig.store->upsert("agent-t", "src_t", "plain text, not JSON", 250);
    rig.store->upsert("agent-p", "src_p", kPoisoned, 400);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto found = h.get("/api/v1/inventory/agent-a/src_a", status);
    REQUIRE(status == 200);
    CHECK(found.at("data") == json::parse(R"({"agent_id":"agent-a","plugin":"src_a","data":{"n":1,"tags":["x"]},"collected_at":300})"));
    CHECK(found.at("meta") == json::parse(R"({"api_version":"v1"})"));

    auto text = h.get("/api/v1/inventory/agent-t/src_t", status);
    REQUIRE(status == 200);
    CHECK(text.at("data").at("data") == "plain text, not JSON"); // non-JSON text is a JSON string

    auto absent = h.get("/api/v1/inventory/agent-a/no_such", status);
    CHECK(status == 404);
    CHECK(absent.at("error").at("code") == 404);
    CHECK(absent.at("error").at("message") == "no inventory data found");

    // The poisoned row exists in the store but is not served: the same 404 as an absent record.
    auto poisoned = h.get("/api/v1/inventory/agent-p/src_p", status);
    CHECK(status == 404);
    CHECK(poisoned.at("error").at("code") == 404);
    CHECK(poisoned.at("error").at("message") == "no inventory data found");
    CHECK_FALSE(poisoned.contains("data"));
}

// -- GET /api/v1/inventory/tables ----------------------------------------------------------------

TEST_CASE("REST inventory tables: the list is exact", "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    rig.store->upsert("agent-b", "src_a", R"({"n":2})", 300);
    rig.store->upsert("agent-a", "src_b", R"({"n":3})", 200);
    ReadsHarness h{&*rig.store};
    int status = 0;

    auto j = h.get("/api/v1/inventory/tables", status);
    REQUIRE(status == 200);
    CHECK(j.at("pagination").at("total") == 2);
    std::map<std::string, json> by_plugin;
    for (const auto& t : j.at("data"))
        by_plugin[t.at("plugin").get<std::string>()] = t;
    REQUIRE(by_plugin.size() == 2);
    CHECK(by_plugin.at("src_a") == json::parse(R"({"plugin":"src_a","agent_count":2,"last_collected":300})"));
    CHECK(by_plugin.at("src_b") == json::parse(R"({"plugin":"src_b","agent_count":1,"last_collected":200})"));
}

// -- A store degrade -----------------------------------------------------------------------------

TEST_CASE("REST inventory reads: a store degrade is a 503 with an honest retry hint on every "
          "route, never an empty 200 or a 404",
          "[rest][inventory_reads][pg][security]") {
    if (yuzu::test::pg_admin_dsn_env() == nullptr)
        SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
    yuzu::test::PostgresTestDb db{reads_tpl};
    REQUIRE(db.available());
    // A size-1 pool whose only connection the test holds: the store is open, but every read times
    // out waiting for a connection, which is the store's degrade answer.
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    InventoryStore store{pool};
    REQUIRE(store.is_open());
    store.upsert("agent-a", "src_a", R"({"n":1})", 100);
    ReadsHarness h{&store};
    auto held = pool.acquire();
    REQUIRE(held);

    for (const auto& [method, path, body] :
         {std::tuple<std::string, std::string, std::string>{"GET", "/api/v1/inventory/tables", ""},
          {"GET", "/api/v1/inventory/agent-a/src_a", ""},
          {"POST", "/api/v1/inventory/query", R"({"plugin":"src_a"})"}}) {
        INFO(method << " " << path);
        auto res = h.sink.dispatch(method, path, body);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "5");
        const auto j = json::parse(res->body, nullptr, false);
        REQUIRE_FALSE(j.is_discarded());
        CHECK(j.at("error").at("code") == 503);
        CHECK(j.at("error").at("message") == "inventory store degraded");
        CHECK(j.at("error").at("retry_after_ms") == 5000);
        CHECK(j.at("error").at("remediation") == "retry the request");
        CHECK_FALSE(j.contains("data"));
    }
}

// -- The stored text reaches the client untouched --------------------------------------------------

namespace {

// A blob a DOM round-trip would change: a duplicate key, an integer beyond 64 bits, an exponent
// spelling, a trailing zero, a non-ASCII character and an escaped NUL (the two characters
// backslash-u, never a NUL byte).
const std::string kFidelityBlob =
    R"({"x":1,"x":2,"n":123456789012345678901234567890,"e":1E2,"f":1.50,"u":"é\u0000","z":[0.10,1e-7]})";

// `{"agent_id":..,"plugin":..,"data":<stored text>,"collected_at":N}`: the substring a record holds.
std::string record_text(const std::string& agent, const std::string& plugin,
                        const std::string& stored, std::int64_t at) {
    return R"({"agent_id":")" + agent + R"(","plugin":")" + plugin + R"(","data":)" + stored +
           R"(,"collected_at":)" + std::to_string(at) + "}";
}

} // namespace

// Kills: re-serialising the stored text through a DOM on either route (the duplicate key collapses,
// the big integer becomes a double, 1E2 becomes 100.0): the byte comparison goes red. The check is
// on the raw response substring, never on a parsed value.
TEST_CASE("REST inventory reads: a stored blob is served byte for byte on query and on get",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_f", kFidelityBlob, 300);
    ReadsHarness h{&*rig.store};

    auto q = h.sink.Post("/api/v1/inventory/query", R"({"plugin":"src_f"})");
    REQUIRE(q);
    REQUIRE(q->status == 200);
    CHECK(q->body.find(record_text("agent-a", "src_f", kFidelityBlob, 300)) != std::string::npos);
    CHECK(json::parse(q->body, nullptr, false).is_object()); // and the whole response still parses

    auto g = h.sink.Get("/api/v1/inventory/agent-a/src_f");
    REQUIRE(g);
    REQUIRE(g->status == 200);
    CHECK(g->body.find(record_text("agent-a", "src_f", kFidelityBlob, 300)) != std::string::npos);
    CHECK(json::parse(g->body, nullptr, false).is_object());
}

TEST_CASE("REST inventory reads: whitespace around a stored blob is trimmed, nothing inside is",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_w", "  \n{ \"a\" :  [1,\n 2] }\t\n", 300);
    ReadsHarness h{&*rig.store};
    auto g = h.sink.Get("/api/v1/inventory/agent-a/src_w");
    REQUIRE(g);
    REQUIRE(g->status == 200);
    CHECK(g->body.find(record_text("agent-a", "src_w", "{ \"a\" :  [1,\n 2] }", 300)) !=
          std::string::npos);
}

// Kills: a key-count bound coming back (the 5,000-key blob would be excluded from the page and
// answer 404 on get), and a DOM parse (a 5,000-key object would no longer be byte-identical).
TEST_CASE("REST inventory reads: a blob with many keys is served, never excluded or a 404",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    std::string wide = "{";
    for (int i = 0; i < 5000; ++i)
        wide += (i ? ",\"k" : "\"k") + std::to_string(i) + "\":1";
    wide += "}";
    rig.store->upsert("agent-w", "src_w", wide, 300);
    ReadsHarness h{&*rig.store};

    auto q = h.sink.Post("/api/v1/inventory/query", R"({"plugin":"src_w"})");
    REQUIRE(q);
    REQUIRE(q->status == 200);
    CHECK(q->body.find(record_text("agent-w", "src_w", wide, 300)) != std::string::npos);
    const auto j = json::parse(q->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    CHECK(j.at("results_excluded_by_poison") == 0);
    CHECK(j.at("pagination").at("total") == 1);

    auto g = h.sink.Get("/api/v1/inventory/agent-w/src_w");
    REQUIRE(g);
    CHECK(g->status == 200);
    CHECK(g->body.find(record_text("agent-w", "src_w", wide, 300)) != std::string::npos);
}

TEST_CASE("REST inventory reads: text that is not JSON is served as a JSON string, valid or not "
          "as a whole",
          "[rest][inventory_reads][pg]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-t", "src_t", "not json {\"a\":\"q\\\"\"", 300);
    rig.store->upsert("agent-u", "src_u", "{\"a\":1} trailing", 200);
    ReadsHarness h{&*rig.store};
    auto q = h.sink.Post("/api/v1/inventory/query", R"({"limit":10})");
    REQUIRE(q);
    REQUIRE(q->status == 200);
    const auto j = json::parse(q->body, nullptr, false);
    REQUIRE_FALSE(j.is_discarded());
    REQUIRE(j.at("data").size() == 2);
    CHECK(j.at("data").at(0).at("data") == "not json {\"a\":\"q\\\"\"");
    CHECK(j.at("data").at(1).at("data") == "{\"a\":1} trailing");
}

// -- A request id carrying a control byte is a 400 before any store read ----------------------------

// A NUL cannot be bound by the store. Without the shared refusal an UNRESTRICTED caller's NUL
// reaches the store and the route answers a degraded 503 with a retry hint for a permanent error.
// Kills: removing `validate_request_ids` from parse_query_args (query), from the single-record
// handler (get) or from evaluate: each answers 503, not 400.
TEST_CASE("REST inventory reads: an agent_id or plugin with a NUL or control byte is a 400 with "
          "the shared message, on query, get and evaluate",
          "[rest][inventory_reads][pg][security]") {
    REQUIRE_PG_RIG(rig);
    rig.store->upsert("agent-a", "src_a", R"({"n":1})", 100);
    ReadsHarness h{&*rig.store};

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
        CHECK(j.at("error").at("retry_after_ms").is_null()); // permanent: never a retry hint
        CHECK_FALSE(j.contains("data"));
    };

    // JSON escapes carry the control bytes in a body (a raw control byte is not valid JSON).
    for (const char* esc : {R"(\u0000)", R"(\u001f)", R"(\n)"}) {
        INFO(esc);
        check_400(h.sink.Post("/api/v1/inventory/query", std::string(R"({"agent_id":"ab)") + esc +
                                                              R"(cd"})"),
                  agent_msg);
        check_400(h.sink.Post("/api/v1/inventory/query", std::string(R"({"plugin":"ab)") + esc +
                                                              R"(cd"})"),
                  plugin_msg);
        check_400(h.sink.Post("/api/v1/inventory/evaluate",
                              std::string(R"({"conditions":[],"agent_id":"ab)") + esc + R"(cd"})"),
                  agent_msg);
    }
    // Path segments carry the raw bytes.
    for (const char byte : {'\0', '\x1f', '\x01'}) {
        const std::string id = std::string("ab") + byte + "cd";
        INFO(static_cast<int>(byte));
        check_400(h.sink.Get("/api/v1/inventory/" + id + "/src_a"), agent_msg);
        check_400(h.sink.Get("/api/v1/inventory/agent-a/" + id), plugin_msg);
    }
    // An agent_id over 256 bytes is refused on the same rule.
    check_400(h.sink.Get("/api/v1/inventory/" + std::string(257, 'a') + "/src_a"), agent_msg);

    // A normal id still reads, and so does an absent one (a 404, not a 400).
    auto ok = h.sink.Post("/api/v1/inventory/query", R"({"agent_id":"agent-a","plugin":"src_a"})");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(h.sink.Get("/api/v1/inventory/agent-a/src_a")->status == 200);
    CHECK(h.sink.Get("/api/v1/inventory/ghost/src_a")->status == 404);
}
