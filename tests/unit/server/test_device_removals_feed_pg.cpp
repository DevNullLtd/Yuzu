/// @file test_device_removals_feed_pg.cpp
/// The device removals feed over a REAL `DeviceInventoryStore`: decommission a seeded device with
/// `delete_agent`, then read its tombstone back through `GET /api/v1/inventory/removals` (the route
/// the store closures of server.cpp feed, driven in-process through TestRouteSink). The fake-store
/// unit cases live in test_device_removals_page_model.cpp and test_mcp_tools_hardware.cpp; this file
/// proves the wired seam: the tombstone the write path appends is the row the keyset read serves,
/// the watermark and `complete_since` come from the database clock, and a walk over a real table is
/// complete, ordered by `seq` and free of duplicates.
///
/// Needs YUZU_TEST_POSTGRES_DSN (SKIPs without it).

#include "device_inventory_store.hpp"
#include "device_removals_page_model.hpp"
#include "hardware_routes.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "revocation_source_service.hpp" // AdminDecision (the route's administrator decision)
#include "test_route_sink.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <memory>

#include <chrono>
#include <cstdint>
#include <optional>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using json = nlohmann::json;
using yuzu::server::pg::PgPool;

namespace {

yuzu::test::PgTestTemplate removals_feed_tpl{"removals_feed", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    DeviceInventoryStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("removals feed template: store failed to migrate");
}};

// One CI record stored under `id`, so the decommission has a device_ci row to delete.
void seed_ci(DeviceInventoryStore& store, const std::string& id) {
    DeviceCiRecord r;
    r.agent_id = id;
    r.hostname = "host-" + id;
    r.manufacturer = "Acme";
    r.model = "M1";
    r.serial = "SN-" + id;
    r.blob_version = 1; // the 22-field (v1) record: no section rows are needed
    r.first_seen = 100;
    r.last_seen = 200;
    r.content_hash = DeviceInventoryStore::canonical_hash(r);
    REQUIRE_FALSE(r.content_hash.empty());
    REQUIRE(store.apply_device_ci(id, r.content_hash, std::optional<DeviceCiRecord>{r}, 1) ==
            InventoryIngestOutcome::kStored);
}

std::int64_t db_now(PgPool& pool) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = yuzu::server::pg::exec_params(
        lease.get(), "SELECT EXTRACT(EPOCH FROM clock_timestamp())::bigint", std::vector<std::string>{});
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return std::stoll(PQgetvalue(res.get(), 0, 0));
}

// A freshly migrated store's `removals_complete_since` is the seed (creation time minus 300 s): a
// STORED value that does not move with the clock, so a case can use it directly as a `removed_since`.
std::optional<std::int64_t> pin_complete_since(PgPool&, DeviceInventoryStore& store) {
    return store.removals_complete_since();
}

// The route over the real store: the same four closures server.cpp builds, an admit-everyone
// global-read gate and an audit sink that records the detail it was given.
struct Feed {
    DeviceInventoryStore& store;
    std::vector<std::string> audit_rows;    // action|result|type|id
    std::vector<std::string> audit_details; // detail, parallel
    HardwareRoutes routes;
    // The sink is declared AFTER the route owner whose `this` its handlers capture.
    test::TestRouteSink sink;

    explicit Feed(DeviceInventoryStore& s) : store(s) {
        HardwareRoutes::Deps deps;
        deps.auth_fn = [](const httplib::Request&, httplib::Response&) {
            return std::optional<auth::Session>(auth::Session{});
        };
        deps.scoped_perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                                 const std::string&, const std::string&) { return true; };
        deps.fleet_read_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                                const std::string&) {
            authz::FleetReadGate g;
            g.admitted = true;
            g.scope = std::nullopt; // global read (the default is deny-all)
            return g;
        };
        deps.audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& tid, const std::string& d) {
            audit_rows.push_back(a + "|" + r + "|" + tt + "|" + tid);
            audit_details.push_back(d);
            return true;
        };
        deps.removals_reader = [this](const DeviceRemovalQuery& q) { return store.list_device_removals(q); };
        deps.removals_complete_since_fn = [this]() { return store.removals_complete_since(); };
        deps.removals_watermark_fn = [this]() { return store.removals_watermark(); };
        deps.removals_epoch_fn = [this]() { return store.database_epoch(); };
        // The operator epoch bump route: the same closure server.cpp builds, an admit-everyone
        // administrator decision (the gate itself is covered in test_removals_epoch_bump.cpp).
        deps.removals_epoch_bump_fn = [this]() { return store.bump_removals_epoch(); };
        deps.admin_fn = [](const auth::Session&, bool) {
            return revocation_source::AdminDecision{revocation_source::AdminDecision::Outcome::kAdmin, {}, {}};
        };
        // The step-up closure is required (a null one refuses): an always-satisfied one here.
        deps.step_up_fn = [](const httplib::Request&, httplib::Response&, const auth::Session&,
                             const std::string&) { return true; };
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        routes.register_routes(sink, deps);
    }

    // POST /api/v1/inventory/removals/epoch-bump with the acknowledgement; returns the new epoch.
    std::string bump() {
        auto res = sink.Post("/api/v1/inventory/removals/epoch-bump",
                             R"({"acknowledge_consumers_rebaseline":true})");
        REQUIRE(res);
        REQUIRE(res->status == 200);
        return json::parse(res->body)["data"]["epoch"].get<std::string>();
    }

    std::unique_ptr<httplib::Response> get(const std::string& query) {
        auto res = sink.Get("/api/v1/inventory/removals" + query);
        REQUIRE(res);
        return res;
    }
};

std::vector<std::string> ids_of(const json& data) {
    std::vector<std::string> out;
    for (const auto& r : data["removals"])
        out.push_back(r["agent_id"].get<std::string>());
    return out;
}

} // namespace

TEST_CASE("removals feed over a real store: a decommission is served back as a tombstone",
          "[pg][removals][route]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    seed_ci(store, "agent-gone");
    seed_ci(store, "agent-kept");

    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);

    const std::int64_t before = db_now(pool);
    REQUIRE(store.delete_agent("agent-gone"));
    const std::int64_t after = db_now(pool);

    const auto res = feed.get("?removed_since=" + std::to_string(*complete_since));
    REQUIRE(res->status == 200);
    CHECK(res->get_header_value("Cache-Control") == "no-store");
    const json body = json::parse(res->body);
    CHECK(body["meta"]["api_version"] == "v1");
    const json& data = body["data"];
    REQUIRE(data["removals"].size() == 1);
    CHECK(data["removals"][0]["agent_id"] == "agent-gone");
    CHECK(data["removals"][0].size() == 2); // agent_id and removed_at, nothing else
    CHECK(data["removals"][0]["removed_at"].get<std::int64_t>() >= before);
    CHECK(data["removals"][0]["removed_at"].get<std::int64_t>() <= after);
    CHECK(data["next_cursor"].is_null());
    CHECK(data["complete_since"] == *complete_since);
    // The first page carries the watermark: the database clock minus the 300 s margin.
    REQUIRE(data.contains("next_removed_since"));
    CHECK(data["next_removed_since"].get<std::int64_t>() >= before - 300 - 10);
    CHECK(data["next_removed_since"].get<std::int64_t>() >= data["complete_since"].get<std::int64_t>());
    CHECK(data["next_removed_since"].get<std::int64_t>() <= after - 300 + 10);

    // One fail-closed audit row for the served page, no device id in it.
    REQUIRE(feed.audit_rows.size() == 1);
    CHECK(feed.audit_rows[0] == "inventory.devices.removals|success|Inventory|fleet");
    CHECK(feed.audit_details[0] == "device removals (REST): rows=1");
}

TEST_CASE("removals feed over a real store: a device with no CI row still leaves a signal, and a retry repeats",
          "[pg][removals][route]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);

    // Never synced CI (an agent whose hardware section did not arrive): the tombstone is still
    // appended, so the CMDB can erase the installed software it holds.
    REQUIRE(store.delete_agent("software-only"));
    REQUIRE(store.delete_agent("software-only")); // a retried cascade appends another row

    const auto res = feed.get("?removed_since=" + std::to_string(*complete_since));
    INFO(res->body);
    REQUIRE(res->status == 200);
    const json data = json::parse(res->body)["data"];
    CHECK(ids_of(data) == std::vector<std::string>{"software-only", "software-only"});
}

TEST_CASE("removals feed over a real store: a walk with a small limit is complete, ordered and duplicate-free",
          "[pg][removals][route]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);

    // Ids chosen so byte order, locale order and seq order all differ: the feed is in seq order.
    const std::vector<std::string> removed = {"zeta", "Alpha", "mid-1", "beta", "Mid-2"};
    for (const auto& id : removed)
        REQUIRE(store.delete_agent(id));

    std::vector<std::string> seen;
    std::string cursor;
    int pages = 0;
    do {
        std::string q = "?removed_since=" + std::to_string(*complete_since) + "&limit=2";
        if (!cursor.empty())
            q += "&cursor=" + cursor;
        const auto res = feed.get(q);
        REQUIRE(res->status == 200);
        const json data = json::parse(res->body)["data"];
        for (const auto& id : ids_of(data))
            seen.push_back(id);
        // The watermark rides the FIRST page only.
        CHECK(data.contains("next_removed_since") == (pages == 0));
        cursor = data["next_cursor"].is_null() ? std::string{} : data["next_cursor"].get<std::string>();
        REQUIRE(++pages <= 4);
    } while (!cursor.empty());
    CHECK(seen == removed); // seq order, each once
    CHECK(pages == 3);      // 2 + 2 + 1

    // The cursor is bound to removed_since: the same token with another value is refused.
    const auto first = feed.get("?removed_since=" + std::to_string(*complete_since) + "&limit=2");
    const std::string token = json::parse(first->body)["data"]["next_cursor"].get<std::string>();
    const auto mismatch = feed.get("?removed_since=" + std::to_string(*complete_since + 1) +
                                   "&limit=2&cursor=" + token);
    CHECK(mismatch->status == 400);
    CHECK(json::parse(mismatch->body)["error"]["message"] == "invalid cursor; restart from the first page");
}

TEST_CASE("removals feed over a real store: removed_since older than complete_since is the terminal refusal",
          "[pg][removals][route][complete_since]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    REQUIRE(*complete_since > 1000);
    Feed feed(store);
    REQUIRE(store.delete_agent("agent-x"));

    const auto old = feed.get("?removed_since=" + std::to_string(*complete_since - 1));
    CHECK(old->status == 400);
    const json err = json::parse(old->body)["error"];
    CHECK(err["message"] == device_removals_page::removed_since_too_old_message(*complete_since));
    CHECK(err["retry_after_ms"].is_null()); // terminal: retrying unchanged cannot succeed
    CHECK(feed.audit_rows.empty());         // a refused argument writes no audit row

    // Exactly at complete_since is served; a value in the future past the skew is a 400 too.
    CHECK(feed.get("?removed_since=" + std::to_string(*complete_since))->status == 200);
    CHECK(feed.get("?removed_since=" + std::to_string(db_now(pool) + 3600))->status == 400);
    CHECK(feed.get("")->status == 400); // removed_since is required
}

// The sliding-claim regression: a watermark handed out by a first page must be accepted by the NEXT
// pull, right after the store was created and again after the database clock has moved on. A claim that
// followed the clock (database clock minus 300 s, read back at pull time) would sit above the
// watermark kept from an earlier pull and refuse it.
TEST_CASE("removals feed over a real store: a kept next_removed_since is accepted by later pulls and "
          "complete_since does not slide",
          "[pg][removals][route][complete_since]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    Feed feed(store);
    const auto first = feed.get("?removed_since=" + std::to_string(db_now(pool)));
    REQUIRE(first->status == 200);
    const json d1 = json::parse(first->body)["data"];
    const auto since1 = d1["complete_since"].get<std::int64_t>();
    const auto kept = d1["next_removed_since"].get<std::int64_t>();
    CHECK(kept >= since1);
    CHECK(since1 <= db_now(pool) - 300 + 10);

    // Right away, and after the database clock moved on twice, the kept value is served and the claim
    // is exactly what it was.
    for (int i = 0; i < 3; ++i) {
        if (i > 0) {
            auto lease = pool.acquire();
            REQUIRE(lease);
            REQUIRE(yuzu::server::pg::exec_params(lease.get(), "SELECT pg_sleep(2)",
                                                  std::vector<std::string>{})
                        .status() == PGRES_TUPLES_OK);
        }
        const auto res = feed.get("?removed_since=" + std::to_string(kept));
        REQUIRE(res->status == 200);
        const json d = json::parse(res->body)["data"];
        CHECK(d["complete_since"].get<std::int64_t>() == since1);
        CHECK(d["next_removed_since"].get<std::int64_t>() >= kept);
    }
}

// Exactly at the claim is served, one second older is the terminal refusal, and a pass of the prune
// raises the claim so the boundary moves with it.
TEST_CASE("removals feed over a real store: the too-old boundary moves with a prune pass",
          "[pg][removals][route][complete_since]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    Feed feed(store);
    // A store old enough for a prune cutoff to pass its seed: the stored claim is far in the past.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(),
                    "UPDATE device_inventory_store.retention_meta SET value = '1000000000' "
                    "WHERE key = 'removals_complete_since'",
                    std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    const auto before = *store.removals_complete_since();
    CHECK(before == 1'000'000'000);
    CHECK(feed.get("?removed_since=" + std::to_string(before))->status == 200);
    // An expired tombstone and a surviving one; the first pass is the part-6 decline, the second prunes.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(),
                    "INSERT INTO device_inventory_store.device_removal (agent_id, removed_at) VALUES "
                    "('expired', EXTRACT(EPOCH FROM clock_timestamp())::bigint - 100 * 86400), "
                    "('recent', EXTRACT(EPOCH FROM clock_timestamp())::bigint - 86400)",
                    std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    CHECK(store.run_retention_prune_removals() == 0);
    CHECK(store.run_retention_prune_removals() == 1);
    const auto after = *store.removals_complete_since();
    CHECK(after > before);
    CHECK(feed.get("?removed_since=" + std::to_string(after))->status == 200);
    const auto old = feed.get("?removed_since=" + std::to_string(after - 1));
    CHECK(old->status == 400);
    CHECK(json::parse(old->body)["error"]["message"] ==
          device_removals_page::removed_since_too_old_message(after));
}

// The restore / failover detector, end to end over a real database: every page names the epoch, a kept
// epoch is accepted while the database is the same one, and the same pull is the terminal 400 once the
// removal table is another table (what restoring a dump into this cluster does). The cursor carries the
// epoch too, so a walk that spans the change is refused even by a consumer that sends no epoch.
TEST_CASE("removals feed over a real store: every page names the epoch, a wrong epoch is refused, a recreated "
          "table changes it",
          "[pg][removals][route][epoch]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);
    for (const char* id : {"a", "b", "c"})
        REQUIRE(store.delete_agent(id));
    const std::string since = "?removed_since=" + std::to_string(*complete_since);

    // The first page names the epoch, and it is the store's own.
    const auto first = feed.get(since + "&limit=2");
    REQUIRE(first->status == 200);
    const json d1 = json::parse(first->body)["data"];
    REQUIRE(d1.contains("epoch"));
    const std::string epoch = d1["epoch"].get<std::string>();
    CHECK(epoch == store.database_epoch().value_or(""));
    CHECK(std::regex_match(epoch, std::regex("^e1:[0-9a-f]{16}$")));
    const std::string cursor = d1["next_cursor"].get<std::string>();

    // The kept epoch is accepted on the first page and on the cursor page, which names it too.
    CHECK(feed.get(since + "&epoch=" + epoch)->status == 200);
    const auto second = feed.get(since + "&limit=2&epoch=" + epoch + "&cursor=" + cursor);
    REQUIRE(second->status == 200);
    CHECK(json::parse(second->body)["data"]["epoch"] == epoch);

    // A wrong epoch is the terminal 400 with the shared text and no audit row.
    feed.audit_rows.clear();
    const auto wrong = feed.get(since + "&epoch=e1:0000000000000000");
    CHECK(wrong->status == 400);
    const json err = json::parse(wrong->body)["error"];
    CHECK(err["message"] == std::string(device_removals_page::kEpochMismatchMessage));
    CHECK(err["retry_after_ms"].is_null());
    CHECK(feed.audit_rows.empty());
    // A malformed one is its own 400, and none is served unprotected.
    CHECK(feed.get(since + "&epoch=nonsense")->status == 400);
    CHECK(feed.get(since)->status == 200);

    // The removal table is replaced (a dump restored into this cluster): another epoch.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        for (const char* sql :
             {"DROP TABLE device_inventory_store.device_removal",
              "CREATE TABLE device_inventory_store.device_removal (seq BIGINT GENERATED ALWAYS AS IDENTITY "
              "PRIMARY KEY, agent_id TEXT NOT NULL, removed_at BIGINT NOT NULL)",
              "INSERT INTO device_inventory_store.device_removal (agent_id, removed_at) VALUES "
              "('a', EXTRACT(EPOCH FROM clock_timestamp())::bigint), ('z', EXTRACT(EPOCH FROM clock_timestamp())::bigint), "
              "('y', EXTRACT(EPOCH FROM clock_timestamp())::bigint)"})
            REQUIRE(yuzu::server::pg::exec_params(lease.get(), sql, std::vector<std::string>{}).status() ==
                    PGRES_COMMAND_OK);
    }
    const auto after = store.database_epoch();
    REQUIRE(after.has_value());
    CHECK(*after != epoch);

    // The kept epoch is now refused, with and without a cursor.
    const auto stale = feed.get(since + "&epoch=" + epoch);
    CHECK(stale->status == 400);
    CHECK(json::parse(stale->body)["error"]["message"] == std::string(device_removals_page::kEpochMismatchMessage));
    // The cursor minted before the change is refused with the SAME answer even with no epoch parameter:
    // its seq numbers no longer name the rows they did.
    const auto old_cursor = feed.get(since + "&limit=2&cursor=" + cursor);
    CHECK(old_cursor->status == 400);
    CHECK(json::parse(old_cursor->body)["error"]["message"] ==
          std::string(device_removals_page::kEpochMismatchMessage));
    // A fresh first page works and names the new epoch: the consumer re-baselines.
    const auto fresh = feed.get(since);
    REQUIRE(fresh->status == 200);
    CHECK(json::parse(fresh->body)["data"]["epoch"] == *after);
    CHECK(feed.get(since + "&epoch=" + *after)->status == 200);
}

// The operator epoch bump, end to end: a call to the route is the whole action. After it a kept epoch is
// the terminal 400, a cursor from before it is refused with the same answer even with no epoch
// parameter, and a first page without an epoch is served and names the new one.
TEST_CASE("removals feed over a real store: the operator epoch bump route refuses a kept epoch and a "
          "fresh first page names the new one",
          "[pg][removals][route][epoch][epoch-bump]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);
    for (const char* id : {"a", "b", "c"})
        REQUIRE(store.delete_agent(id));
    const std::string since = "?removed_since=" + std::to_string(*complete_since);

    const auto first = feed.get(since + "&limit=2");
    REQUIRE(first->status == 200);
    const json d1 = json::parse(first->body)["data"];
    const std::string epoch = d1["epoch"].get<std::string>();
    const std::string cursor = d1["next_cursor"].get<std::string>();
    CHECK(feed.get(since + "&epoch=" + epoch)->status == 200);

    // An administrator calls the route (no server restart, no hand-run SQL).
    const std::string bumped = feed.bump();
    const auto after = store.database_epoch();
    REQUIRE(after.has_value());
    CHECK(*after != epoch);
    CHECK(*after == bumped);

    // The kept epoch is refused, with the shared text and no audit row; so is the old cursor, with no epoch.
    feed.audit_rows.clear();
    const auto stale = feed.get(since + "&epoch=" + epoch);
    CHECK(stale->status == 400);
    CHECK(json::parse(stale->body)["error"]["message"] == std::string(device_removals_page::kEpochMismatchMessage));
    const auto old_cursor = feed.get(since + "&limit=2&cursor=" + cursor);
    CHECK(old_cursor->status == 400);
    CHECK(json::parse(old_cursor->body)["error"]["message"] ==
          std::string(device_removals_page::kEpochMismatchMessage));
    CHECK(feed.audit_rows.empty());

    // A first page without an epoch is served, names the new epoch, and that epoch is accepted.
    const auto fresh = feed.get(since);
    REQUIRE(fresh->status == 200);
    CHECK(json::parse(fresh->body)["data"]["epoch"] == *after);
    CHECK(feed.get(since + "&epoch=" + *after)->status == 200);

    // Calling the route again is harmless and moves the epoch again (one more re-baseline).
    const std::string rebumped = feed.bump();
    const auto again = store.database_epoch();
    REQUIRE(again.has_value());
    CHECK(*again != *after);
    CHECK(*again == rebumped);
    CHECK(feed.get(since + "&epoch=" + *after)->status == 400);
    CHECK(feed.get(since + "&epoch=" + *again)->status == 200);
}

TEST_CASE("removals feed over a real store: a failed epoch read is a 503 and nothing is served",
          "[pg][removals][route][epoch][degraded]") {
    YUZU_REQUIRE_PG_DB_TPL(db, removals_feed_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(pool.valid());
    DeviceInventoryStore store{pool};
    REQUIRE(store.is_open());
    const auto complete_since = pin_complete_since(pool, store);
    REQUIRE(complete_since);
    Feed feed(store);
    REQUIRE(store.delete_agent("a"));
    // No removal table: the epoch cannot be formed, so the route answers 503 and serves no tombstone
    // (the reads that follow it would fail too, but the epoch is read first).
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "DROP TABLE device_inventory_store.device_removal",
                                              std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    const auto res = feed.get("?removed_since=" + std::to_string(*complete_since));
    CHECK(res->status == 503);
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(res->body.find("\"a\"") == std::string::npos);
}
