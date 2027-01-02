// InventoryStore tests (ADR-0037): the generic per-source blob store's
// Postgres migration. Covers the authoritative read contract (degrade vs
// genuinely-absent vs found/empty), fail-soft ingest, delete_agent's
// empty-id guard, and the Postgres schema-migration-runner upgrade path
// (published v2 -> v6, repairing an incomplete v3 state, dropping
// backfill_state at v5, adding the paged-order index at v6).
//
// No legacy-SQLite backfill test coverage: `InventoryStore::migrate_from_sqlite()` itself was
// retired (chore/retire-migrate-from-sqlite-batch-a, #3623, ADR-0037 Update, 2026-09-03) -- no
// production fleet has ever run a pre-Postgres build, so the one-time first-boot backfill never
// had real legacy data to protect. `server.cpp` now runs `legacy_sqlite_probe::warn_if_legacy_rows`
// over `inventory_data` instead. `delete_agent` no longer erases anything from a legacy file
// either; the kept schema-migration-runner test below now asserts `backfill_state`'s ABSENCE at
// v5 instead of using migrate_from_sqlite as a stamp mechanism.

#include <catch2/catch_test_macros.hpp>

#include "inventory_model.hpp" // project_page / decode_cursor (the cursor walk)
#include "inventory_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "typed_inventory_sources.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <stdexcept>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using yuzu::server::InventoryAgentScope;
using yuzu::server::InventoryPageInfo;
using yuzu::server::InventoryQuery;
using yuzu::server::InventoryRecord;
using yuzu::server::InventoryKeyWalk;
using yuzu::server::InventoryRowKey;
using yuzu::server::InventoryStore;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {
// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every
// store-behaviour test clones an already-migrated database instead of
// re-running the migrations.
yuzu::test::PgTestTemplate inventory_tpl{"inventory", [](const std::string& dsn) {
                                             PgPool pool{{.conninfo = dsn, .size = 1}};
                                             InventoryStore store{pool};
                                             if (!store.is_open())
                                                 throw std::runtime_error(
                                                     "inventory template: store failed to migrate");
                                         }};

// One migrated clone and persistent pool for this file. Every case resets both
// mutable tables, avoiding repeated CREATE DATABASE and backend startup costs
// on the contended [pg] shard while preserving case isolation.
struct InventoryShared {
    yuzu::test::PostgresTestDb db{inventory_tpl};
    std::optional<PgPool> pool;
    InventoryShared() {
        REQUIRE(db.available());
        pool.emplace(PgPool::Options{.conninfo = db.dsn(), .size = 4});
        REQUIRE(pool->valid());
        db.keep_until_run_end([this]() noexcept { pool.reset(); });
    }
};

InventoryShared& inventory_shared() {
    static InventoryShared shared;
    return shared;
}

void inventory_reset() {
    auto lease = inventory_shared().pool->acquire();
    REQUIRE(lease);
    auto trunc =
        pg::exec_params(lease.get(),
                        "TRUNCATE inventory_store.inventory_data RESTART IDENTITY CASCADE",
                        std::vector<std::string>{});
    REQUIRE(trunc.status() == PGRES_COMMAND_OK);
}

#define INVENTORY_SHARED(store, pool)                                                              \
    if (yuzu::test::pg_admin_dsn_env() == nullptr) {                                               \
        SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");                            \
    }                                                                                              \
    inventory_reset();                                                                             \
    [[maybe_unused]] PgPool& pool = *inventory_shared().pool;                                      \
    InventoryStore store{pool};                                                                    \
    REQUIRE(store.is_open())

// Rows for one plugin, counted in SQL rather than through the store's reads,
// which exclude typed sources (ADR-0070 D12).
std::int64_t raw_row_count(PgPool& pool, const std::string& plugin) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(lease.get(),
                               "SELECT COUNT(*) FROM inventory_store.inventory_data "
                               "WHERE plugin = $1",
                               std::vector<std::string>{plugin});
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return std::stoll(PQgetvalue(res.get(), 0, 0));
}

// Wall-clock now, mirroring the store's internal `now_secs()` — used only to
// bound assertions on the store's own clamping, never to construct fixture
// data that would itself need clamping.
std::int64_t test_now_secs() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// "agent/plugin" keys of a result, in returned order: exact-set assertions compare these lists,
// never a count.
std::vector<std::string> keys_of(const std::vector<InventoryRecord>& rows) {
    std::vector<std::string> out;
    out.reserve(rows.size());
    for (const auto& r : rows)
        out.push_back(r.agent_id + "/" + r.plugin);
    return out;
}

// The keyset position that names `r`.
yuzu::server::InventoryRowKey key_of(const InventoryRecord& r) {
    return yuzu::server::InventoryRowKey{r.agent_id, r.plugin};
}

InventoryAgentScope scope_of(std::initializer_list<const char*> ids) {
    std::vector<std::string> v;
    for (const char* id : ids)
        v.emplace_back(id);
    return v;
}

// One row with a `bytes`-long blob, written in SQL so a multi-MiB fixture never crosses the
// upsert path.
void seed_blob(PgPool& pool, const std::string& agent, const std::string& plugin, int bytes,
               std::int64_t collected_at) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(lease.get(),
                               "INSERT INTO inventory_store.inventory_data "
                               "(agent_id, plugin, data_json, collected_at) "
                               "VALUES ($1, $2, repeat('x', $3::int), $4::bigint)",
                               std::vector<std::string>{agent, plugin, std::to_string(bytes),
                                                        std::to_string(collected_at)});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}

} // namespace

TEST_CASE("InventoryStore degrades (not empty) on a broken pool", "[inventory]") {
    // No live PG needed: an unreachable conninfo → the store never opens, and
    // every read reports a degrade, never a silent empty.
    PgPool pool{{.conninfo = "host=127.0.0.1 port=1 connect_timeout=1 dbname=x user=x", .size = 1}};
    InventoryStore store{pool};
    REQUIRE(!store.is_open());

    CHECK(!store.list_tables(std::nullopt).has_value());
    CHECK(!store.query({}, std::nullopt).has_value());
    CHECK(!store.get_agent_inventory("a", std::nullopt).has_value());

    // An engaged, EMPTY scope (deny-all) on a store that never opened is still a degrade: the
    // empty-set short circuit must not turn a failure into a quiet empty answer.
    const yuzu::server::InventoryAgentScope deny_all = std::vector<std::string>{};
    CHECK(!store.list_tables(deny_all).has_value());
    CHECK(!store.query({}, deny_all).has_value());
    CHECK(!store.get_agent_inventory("a", deny_all).has_value());
    CHECK(!store.get("a", "p", deny_all).has_value());

    // Governance M1: the `truncated` out-param must be reset on the early
    // degrade return, not left at whatever the caller pre-set it to — a
    // stale `true` here would wrongly tell a from-inventory-query caller
    // "capped, refuse to materialise" on top of the already-reported degrade.
    bool truncated = true;
    CHECK(!store.query({}, std::nullopt, &truncated).has_value());
    CHECK_FALSE(truncated);
    auto g = store.get("a", "p", std::nullopt);
    CHECK(!g.has_value());
    CHECK(g.error() == yuzu::server::InventoryReadError::kDegraded);
    // A typed source name on a broken store is a degrade too, never "absent": the
    // read filter must not turn a failure into a quiet 404 (chaos CH-3).
    auto typed = store.get("a", "device_ci", std::nullopt);
    CHECK(!typed.has_value());
    CHECK(typed.error() == yuzu::server::InventoryReadError::kDegraded);
    CHECK_FALSE(store.delete_agent("a"));       // ingest/delete: fail-soft, false, no crash
    CHECK(!store.purge_typed_sources_batch(10));
    // CH-2: a failing pass reports failure (never throws), counts it once, removes nothing,
    // and leaves the reads filtered/degraded rather than empty-looking.
    yuzu::MetricsRegistry purge_metrics;
    store.set_metrics(&purge_metrics);
    InventoryStore::TypedPurgeOptions fast;
    fast.pause = fast.backoff = std::chrono::milliseconds{0};
    const auto failed = store.drain_typed_sources(fast);
    CHECK(failed.status == InventoryStore::TypedPurgeStatus::kFailed);
    CHECK(failed.rows == 0);
    CHECK_FALSE(failed.cause.empty());
    CHECK(purge_metrics.counter("yuzu_inventory_typed_purge_failures_total").value() == 1.0);
    CHECK(purge_metrics.counter("yuzu_inventory_typed_purge_rows_total").value() == 0.0);
    CHECK(!store.get_agent_inventory("a", std::nullopt).has_value());
    store.upsert("a", "p", "{}", 1);            // fail-soft: does not throw
}

TEST_CASE("InventoryStore upsert/get/query/list_tables round-trip", "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);

    store.upsert("agent-1", "hardware_info", R"({"n":1})", 1000);
    store.upsert("agent-1", "os_info", R"({"n":2})", 1000);
    store.upsert("agent-2", "hardware_info", R"({"n":3})", 2000);

    SECTION("get: found, absent, degrade-free") {
        auto found = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(found.has_value());
        REQUIRE(found->has_value());
        CHECK((*found)->data_json == R"({"n":1})");
        CHECK((*found)->collected_at == 1000);

        auto absent = store.get("agent-1", "no-such-plugin", std::nullopt);
        REQUIRE(absent.has_value());      // not a degrade
        CHECK_FALSE(absent->has_value()); // genuinely no row
    }

    SECTION("upsert replaces an existing (agent_id, plugin) row") {
        store.upsert("agent-1", "hardware_info", R"({"n":99})", 5000);
        auto found = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(found.has_value());
        REQUIRE(found->has_value());
        CHECK((*found)->data_json == R"({"n":99})");
        CHECK((*found)->collected_at == 5000);
    }

    SECTION("query filters by agent_id and plugin") {
        InventoryQuery q;
        q.agent_id = "agent-1";
        auto by_agent = store.query(q, std::nullopt);
        REQUIRE(by_agent.has_value());
        CHECK(by_agent->size() == 2);

        InventoryQuery q2;
        q2.plugin = "hardware_info";
        auto by_plugin = store.query(q2, std::nullopt);
        REQUIRE(by_plugin.has_value());
        CHECK(by_plugin->size() == 2);
    }

    SECTION("since and until are presence-tracked: since 0 matches unset, until 0 matches nothing "
            "(#4644)") {
        const auto rows = [&store](const InventoryQuery& q) {
            auto r = store.query(q, std::nullopt);
            REQUIRE(r.has_value());
            return r->size();
        };
        InventoryQuery none;
        CHECK_FALSE(none.since.has_value());
        CHECK_FALSE(none.until.has_value());
        CHECK(rows(none) == 3);
        InventoryQuery since_zero;
        since_zero.since = 0; // literal bound at the epoch: every collected_at is positive
        CHECK(rows(since_zero) == 3);
        InventoryQuery since_2000;
        since_2000.since = 2000; // inclusive lower bound
        CHECK(rows(since_2000) == 1);
        InventoryQuery until_1000;
        until_1000.until = 1000; // inclusive upper bound
        CHECK(rows(until_1000) == 2);
        // A literal `until = 0` is a bound at the epoch, not "unbounded": the REST edge refuses
        // it, and the store must not quietly widen it to every row.
        InventoryQuery until_zero;
        until_zero.until = 0;
        CHECK(rows(until_zero) == 0);
    }

    SECTION("get_agent_inventory returns all of one agent's rows") {
        auto rows = store.get_agent_inventory("agent-1", std::nullopt);
        REQUIRE(rows.has_value());
        CHECK(rows->size() == 2);
    }

    SECTION("list_tables aggregates per-plugin agent counts") {
        auto tables = store.list_tables(std::nullopt);
        REQUIRE(tables.has_value());
        bool found_installed = false;
        for (const auto& t : *tables) {
            if (t.plugin == "hardware_info") {
                found_installed = true;
                CHECK(t.agent_count == 2); // agent-1 + agent-2
            }
        }
        CHECK(found_installed);
    }

    SECTION("upsert rejects a blank agent_id/plugin (GDPR orphan guard, IS5/UP-7)") {
        store.upsert("", "hardware_info", R"({"x":1})", 1000);
        store.upsert("agent-blank-plugin", "  ", R"({"x":1})", 1000);
        auto blank_id = store.get("", "hardware_info", std::nullopt);
        REQUIRE(blank_id.has_value());
        CHECK_FALSE(blank_id->has_value()); // never written
        auto blank_plugin = store.get_agent_inventory("agent-blank-plugin", std::nullopt);
        REQUIRE(blank_plugin.has_value());
        CHECK(blank_plugin->empty());
    }

    SECTION("upsert never lets an older report overwrite a newer row (stale guard, IS6/UP-8)") {
        // agent-1/installed_software is already seeded at collected_at=1000.
        store.upsert("agent-1", "hardware_info", R"({"n":"older"})", 500); // older: rejected
        auto after_older = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(after_older.has_value());
        REQUIRE(after_older->has_value());
        CHECK((*after_older)->data_json == R"({"n":1})");
        CHECK((*after_older)->collected_at == 1000);

        store.upsert("agent-1", "hardware_info", R"({"n":"same-instant"})",
                     1000); // equal: still updates
        auto after_equal = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(after_equal.has_value());
        REQUIRE(after_equal->has_value());
        CHECK((*after_equal)->data_json == R"({"n":"same-instant"})");

        store.upsert("agent-1", "hardware_info", R"({"n":"newer"})", 2000); // newer: updates
        auto after_newer = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(after_newer.has_value());
        REQUIRE(after_newer->has_value());
        CHECK((*after_newer)->data_json == R"({"n":"newer"})");
        CHECK((*after_newer)->collected_at == 2000);
    }

    SECTION("delete_agent: empty-id guard, commit status, idempotent") {
        CHECK_FALSE(store.delete_agent(""));
        auto still_there = store.get_agent_inventory("agent-1", std::nullopt);
        REQUIRE(still_there.has_value());
        CHECK(still_there->size() == 2);

        CHECK(store.delete_agent("agent-1"));
        auto gone = store.get_agent_inventory("agent-1", std::nullopt);
        REQUIRE(gone.has_value());
        CHECK(gone->empty());

        // Idempotent: a 0-row delete of an already-erased agent still commits.
        CHECK(store.delete_agent("agent-1"));

        // The bystander is untouched.
        auto bystander = store.get_agent_inventory("agent-2", std::nullopt);
        REQUIRE(bystander.has_value());
        CHECK(bystander->size() == 1);
    }
}

TEST_CASE("InventoryStore purge_typed_sources_batch deletes only typed rows, bounded and idempotent",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);

    for (int i = 0; i < 5; ++i)
        store.upsert("agent-" + std::to_string(i), "app_usage", R"({"n":1})", 1000);
    store.upsert("agent-0", "certificate_inventory", R"({"n":2})", 1000);
    store.upsert("agent-0", "hardware_info", R"({"n":3})", 1000);
    REQUIRE(raw_row_count(pool, "app_usage") == 5);

    InventoryStore::TypedPurgeOptions opt;
    opt.batch_rows = 2;
    opt.pause = opt.backoff = std::chrono::milliseconds{0};
    using St = InventoryStore::TypedPurgeStatus;

    SECTION("a batch never exceeds max_rows") {
        auto n = store.purge_typed_sources_batch(4);
        REQUIRE(n.has_value());
        CHECK(*n == 4);
        CHECK(raw_row_count(pool, "app_usage") + raw_row_count(pool, "certificate_inventory") == 2);
    }
    SECTION("looping drains everything typed and leaves generic rows") {
        std::int64_t total = 0;
        for (int guard = 0; guard < 10; ++guard) {
            auto n = store.purge_typed_sources_batch(4);
            REQUIRE(n.has_value());
            if (*n == 0)
                break;
            total += *n;
        }
        CHECK(total == 6);
        CHECK(raw_row_count(pool, "app_usage") == 0);
        CHECK(raw_row_count(pool, "certificate_inventory") == 0);
        CHECK(raw_row_count(pool, "hardware_info") == 1);
        auto again = store.purge_typed_sources_batch(4); // idempotent: a successful 0
        REQUIRE(again.has_value());
        CHECK(*again == 0);
    }
    SECTION("a zero or negative bound is a no-op, not a failure") {
        CHECK(store.purge_typed_sources_batch(0) == std::optional<std::int64_t>{0});
        CHECK(store.purge_typed_sources_batch(-5) == std::optional<std::int64_t>{0});
        CHECK(raw_row_count(pool, "app_usage") == 5);
    }
    SECTION("drain drains a multi-batch backlog, reports completed and the total") {
        yuzu::MetricsRegistry m;
        store.set_metrics(&m);
        const auto r = store.drain_typed_sources(opt); // 6 rows -> 3 batches
        CHECK(r.status == St::kCompleted);
        CHECK(r.rows == 6);
        CHECK(raw_row_count(pool, "app_usage") == 0);
        CHECK(raw_row_count(pool, "hardware_info") == 1);
        CHECK(m.counter("yuzu_inventory_typed_purge_rows_total").value() == 6.0);
        CHECK(m.counter("yuzu_inventory_typed_purge_failures_total").value() == 0.0);
    }
    SECTION("drain stops between batches: predicate false once then true runs exactly one batch") {
        int polls = 0;
        const auto r = store.drain_typed_sources(opt, [&] { return polls++ >= 1; });
        CHECK(r.status == St::kStopped);
        CHECK(r.rows == 2);
        CHECK(raw_row_count(pool, "app_usage") + raw_row_count(pool, "certificate_inventory") == 4);
    }
    SECTION("drain with an already-true predicate runs no batch") {
        const auto r = store.drain_typed_sources(opt, [] { return true; });
        CHECK(r.status == St::kStopped);
        CHECK(r.rows == 0);
        CHECK(raw_row_count(pool, "app_usage") == 5);
    }
}

TEST_CASE("InventoryStore drain_typed_sources retries, halves, rescans once and never calls a "
          "peer-locked backlog completed",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    using St = InventoryStore::TypedPurgeStatus;
    for (int i = 0; i < 6; ++i)
        store.upsert("agent-" + std::to_string(i), "app_usage", R"({"n":1})", 1000);
    InventoryStore::TypedPurgeOptions opt;
    opt.pause = opt.backoff = std::chrono::milliseconds{0};

    SECTION("a failing batch halves down to the floor, succeeds, and the pass completes") {
        opt.batch_rows = 64;
        opt.min_batch_rows = 8;
        opt.max_attempts = 3;
        std::vector<int> sizes;
        opt.test_fail_batch = [&](int n) {
            sizes.push_back(n);
            return sizes.size() <= 3; // fail the first three attempts
        };
        const auto r = store.drain_typed_sources(opt);
        REQUIRE(sizes.size() >= 4);
        CHECK(sizes[0] == 64);
        CHECK(sizes[1] == 32);
        CHECK(sizes[2] == 16);
        CHECK(sizes[3] == 8);
        CHECK(r.status == St::kCompleted);
        CHECK(r.rows == 6);
    }
    SECTION("attempts are bounded: always-failing gives up after max_attempts retries") {
        opt.batch_rows = 64;
        opt.min_batch_rows = 20;
        opt.max_attempts = 2;
        std::vector<int> sizes;
        opt.test_fail_batch = [&](int n) {
            sizes.push_back(n);
            return true;
        };
        yuzu::MetricsRegistry m;
        store.set_metrics(&m);
        const auto r = store.drain_typed_sources(opt);
        CHECK(r.status == St::kFailed);
        CHECK(sizes == std::vector<int>{64, 32, 20}); // halving stops at the floor
        CHECK(r.cause.find("injected batch failure") != std::string::npos);
        CHECK(r.rows == 0);
        CHECK(raw_row_count(pool, "app_usage") == 6);
        CHECK(m.counter("yuzu_inventory_typed_purge_failures_total").value() == 1.0);
    }
    SECTION("the from-the-start rescan runs exactly once") {
        opt.batch_rows = 10; // one batch takes all six; then cursor-zero, rescan-zero
        int calls = 0;
        opt.test_fail_batch = [&](int) {
            ++calls;
            return false;
        };
        const auto r = store.drain_typed_sources(opt);
        CHECK(r.status == St::kCompleted);
        CHECK(r.rows == 6);
        CHECK(calls == 3);
    }
    SECTION("non-consecutive failures do not accumulate: the failure count resets on success") {
        opt.batch_rows = 2;
        opt.max_attempts = 1;
        int calls = 0;
        opt.test_fail_batch = [&](int) {
            ++calls;
            return calls == 1 || calls == 3; // fail, ok, fail, ok ... never twice in a row
        };
        const auto r = store.drain_typed_sources(opt);
        CHECK(r.status == St::kCompleted);
        CHECK(r.rows == 6);
    }
    SECTION("the rescan finds a stray row written behind the cursor") {
        opt.batch_rows = 10;
        int calls = 0;
        opt.test_fail_batch = [&](int) {
            if (++calls == 2) // the cursor is past agent-5; a row lands behind it
                store.upsert("agent-0", "device_ci", R"({"n":9})", 1000);
            return false;
        };
        const auto r = store.drain_typed_sources(opt);
        CHECK(r.status == St::kCompleted);
        CHECK(r.rows == 7);
        CHECK(raw_row_count(pool, "device_ci") == 0);
    }
    SECTION("rows locked by a peer end the pass as failed, never completed; unlocking drains") {
        auto peer = pool.acquire();
        REQUIRE(peer);
        struct RollbackGuard { // never leave the peer's lock held if a REQUIRE throws
            PGconn* c;
            ~RollbackGuard() { pg::PgResult rb{PQexec(c, "ROLLBACK")}; }
        } guard{peer.get()};
        pg::PgResult begin{PQexec(peer.get(), "BEGIN")};
        REQUIRE(begin.status() == PGRES_COMMAND_OK);
        pg::PgResult lock{PQexec(peer.get(),
                                 "SELECT 1 FROM inventory_store.inventory_data "
                                 "WHERE plugin = 'app_usage' FOR UPDATE")};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);

        opt.max_attempts = 1;
        const auto blocked = store.drain_typed_sources(opt);
        CHECK(blocked.status == St::kFailed);
        CHECK(blocked.cause.find("locked") != std::string::npos);
        CHECK(blocked.rows == 0);
        CHECK(raw_row_count(pool, "app_usage") == 6);

        pg::PgResult rb{PQexec(peer.get(), "ROLLBACK")};
        const auto freed = store.drain_typed_sources(opt);
        CHECK(freed.status == St::kCompleted);
        CHECK(freed.rows == 6);
    }
}

TEST_CASE("InventoryStore reads never return a typed source's stray row (ADR-0070 D12)",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);

    // A stray typed row, as an older server (or one rolled back below the change
    // that made the source typed) would have written it, beside a generic row.
    for (const auto typed : yuzu::server::kTypedInventorySources)
        store.upsert("agent-1", std::string(typed), R"({"stray":true})", 1000);
    store.upsert("agent-1", "hardware_info", R"({"n":1})", 1000);
    REQUIRE(raw_row_count(pool, "certificate_inventory") == 1);

    SECTION("get reads a typed source as absent, not degraded") {
        for (const auto typed : yuzu::server::kTypedInventorySources) {
            auto row = store.get("agent-1", std::string(typed), std::nullopt);
            REQUIRE(row.has_value());
            CHECK_FALSE(row->has_value());
        }
        auto generic = store.get("agent-1", "hardware_info", std::nullopt);
        REQUIRE(generic.has_value());
        CHECK(generic->has_value());
    }
    SECTION("query and get_agent_inventory return only the generic row") {
        auto rows = store.get_agent_inventory("agent-1", std::nullopt);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().plugin == "hardware_info");

        InventoryQuery q;
        q.plugin = "certificate_inventory"; // asking for it by name does not reach it
        auto named = store.query(q, std::nullopt);
        REQUIRE(named.has_value());
        CHECK(named->empty());
    }
    SECTION("stray typed rows never consume the query limit or flag truncation") {
        InventoryQuery q;
        q.agent_id = "agent-1";
        // One above the generic row count: with the filter, one candidate (not at the
        // limit, so not truncated); without it, the six stray rows would fill the
        // limit and flag truncation (#2633's exact-at-cap rule).
        q.limit = 2;
        bool truncated = true;
        auto rows = store.query(q, std::nullopt, &truncated);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK(rows->front().plugin == "hardware_info");
        CHECK_FALSE(truncated);
    }
    SECTION("the purge removes every typed source's rows and leaves the generic row") {
        // arch-A2: covers every kTypedInventorySources member, seeded above.
        for (const auto typed : yuzu::server::kTypedInventorySources)
            REQUIRE(raw_row_count(pool, std::string(typed)) == 1);
        InventoryStore::TypedPurgeOptions opt;
        opt.batch_rows = 2;
        opt.pause = opt.backoff = std::chrono::milliseconds{0};
        const auto r = store.drain_typed_sources(opt);
        CHECK(r.status == InventoryStore::TypedPurgeStatus::kCompleted);
        CHECK(r.rows == static_cast<std::int64_t>(yuzu::server::kTypedInventorySources.size()));
        for (const auto typed : yuzu::server::kTypedInventorySources)
            CHECK(raw_row_count(pool, std::string(typed)) == 0);
        CHECK(raw_row_count(pool, "hardware_info") == 1);
    }
    SECTION("delete_agent erases typed stray rows too, not just the visible ones") {
        CHECK(store.delete_agent("agent-1"));
        for (const auto typed : yuzu::server::kTypedInventorySources)
            CHECK(raw_row_count(pool, std::string(typed)) == 0);
        CHECK(raw_row_count(pool, "hardware_info") == 0);
    }
    SECTION("list_tables leaves typed sources out") {
        auto tables = store.list_tables(std::nullopt);
        REQUIRE(tables.has_value());
        REQUIRE(tables->size() == 1);
        CHECK(tables->front().plugin == "hardware_info");
    }
}

TEST_CASE("InventoryStore upsert clamps a far-future collected_at to server receipt "
          "time and does not freeze the row (H2)",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);

    const std::int64_t now_before = test_now_secs();
    const std::int64_t far_future = now_before + 10'000'000;

    store.upsert("agent-clamp", "hardware_info", R"({"n":1})", far_future);
    const std::int64_t now_after = test_now_secs();

    // Read via both single-record `get` and the list-shaped
    // `get_agent_inventory` — the clamp must hold on both read paths.
    auto found = store.get("agent-clamp", "hardware_info", std::nullopt);
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    CHECK((*found)->data_json == R"({"n":1})");
    CHECK((*found)->collected_at >= now_before);
    CHECK((*found)->collected_at <= now_after); // clamped, NOT the far-future value supplied

    auto rows = store.get_agent_inventory("agent-clamp", std::nullopt);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK(rows->front().collected_at <= now_after);

    // The pre-clamp defect: a future-skewed row pinned itself forever because
    // every later HONEST report failed the stale-overwrite conflict
    // predicate (its real collected_at could never reach the far-future
    // stored value). With the clamp, an honest report at ~now for the same
    // (agent, plugin) must still land.
    store.upsert("agent-clamp", "hardware_info", R"({"n":2})", 0 /* now */);
    auto landed = store.get("agent-clamp", "hardware_info", std::nullopt);
    REQUIRE(landed.has_value());
    REQUIRE(landed->has_value());
    CHECK((*landed)->data_json == R"({"n":2})"); // lands — the regression net for the freeze bug
}

TEST_CASE("InventoryStore upsert: an older report after a fresh one is suppressed and "
          "counted stale (H2 observability)",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    store.upsert("agent-stale", "hardware_info", R"({"n":"fresh"})", 10'000); // T
    store.upsert("agent-stale", "hardware_info", R"({"n":"older"})", 9'900); // T-100: rejected

    auto row = store.get("agent-stale", "hardware_info", std::nullopt);
    REQUIRE(row.has_value());
    REQUIRE(row->has_value());
    CHECK((*row)->data_json == R"({"n":"fresh"})"); // unchanged
    CHECK((*row)->collected_at == 10'000);

    CHECK(metrics.counter("yuzu_inventory_ingest_dropped_total", {{"reason", "stale"}}).value() ==
          1.0);
}

TEST_CASE("InventoryStore query: the truncated out-param signals a capped read (M1)",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);

    store.upsert("agent-t1", "hardware_info", R"({"n":1})", 1000);
    store.upsert("agent-t2", "hardware_info", R"({"n":2})", 2000);
    store.upsert("agent-t3", "hardware_info", R"({"n":3})", 3000);

    SECTION("limit below the row count returns the cap and sets truncated=true") {
        InventoryQuery q;
        q.limit = 2;
        bool truncated = false;
        auto rows = store.query(q, std::nullopt, &truncated);
        REQUIRE(rows.has_value());
        CHECK(rows->size() == 2);
        CHECK(truncated);
    }

    SECTION("limit at/above the row count returns everything and resets truncated=false") {
        InventoryQuery q;
        q.limit = 5;
        bool truncated = true; // pre-set true to prove query() resets it, not just leaves it
        auto rows = store.query(q, std::nullopt, &truncated);
        REQUIRE(rows.has_value());
        CHECK(rows->size() == 3);
        CHECK_FALSE(truncated);
    }
}

TEST_CASE("InventoryStore query: a missing bounded payload degrades the entire page",
          "[pg][inventory][inventory_keyset][inventory_bulk_limit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    yuzu::MetricsRegistry metrics;
    InventoryStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    seed_blob(pool, "agent", "stable", 0, 2);
    seed_blob(pool, "agent", "lost", 8, 1);
    // Give just one plugin a different key on every scan. Whichever side runs
    // first, the bounded key cannot find its payload in the second scan.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        pg::PgResult setup{PQexec(lease.get(), R"sql(
            ALTER TABLE inventory_store.inventory_data RENAME TO source_data;
            CREATE SEQUENCE inventory_store.key_version;
            CREATE VIEW inventory_store.inventory_data AS
            SELECT agent_id, CASE WHEN plugin = 'lost'
                       THEN plugin || nextval('inventory_store.key_version')
                       ELSE plugin END AS plugin, data_json, collected_at
              FROM inventory_store.source_data
        )sql")};
        INFO(PQresultErrorMessage(setup.get()));
        REQUIRE(setup.ok());
    }

    const auto scope = scope_of({"agent"});
    const auto errors = [&] {
        return metrics.counter("yuzu_inventory_read_degrade_total",
                               {{"reason", "query_error"}, {"source", "generic"}}).value();
    };
    for (bool paged : {false, true}) {
        CAPTURE(paged);
        InventoryQuery q;
        q.exclude_oversize_agents = !paged;
        if (paged)
            q.walk.emplace();
        q.agent_id = "agent";
        q.plugin = "stable";
        InventoryPageInfo page;
        bool truncated = false;
        const auto stable = store.query(q, scope, &truncated, &page);
        REQUIRE(stable);
        REQUIRE(stable->size() == 1);
        CHECK(stable->front().data_json.empty());
        CHECK_FALSE(truncated);
        CHECK(page.returned_rows == 1);

        // Both tiny keys fit. Returning just the stable row would let a
        // producer persist an incomplete result set as a complete one.
        const auto before = errors();
        q.plugin.clear();
        const auto incomplete = store.query(q, scope, &truncated, &page);
        CHECK_FALSE(incomplete);
        CHECK_FALSE(truncated);
        CHECK_FALSE(page.byte_capped);
        CHECK_FALSE(page.first_candidate);
        CHECK(page.returned_rows == 0);
        CHECK(errors() == before + 1);
        CHECK(pool.in_use() == 0);
    }
}

TEST_CASE("InventoryStore query: aggregate blob bytes are bounded before libpq materialises them",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto seeded =
        pg::exec_params(lease.get(),
                        "INSERT INTO inventory_store.inventory_data "
                        "(agent_id, plugin, data_json, collected_at) "
                        "SELECT 'byte-agent-' || g, 'custom_large', repeat('x', 3145728), g "
                        "FROM generate_series(1, 3) AS g",
                        std::vector<std::string>{});
    REQUIRE(seeded.status() == PGRES_COMMAND_OK);
    lease.reset();

    InventoryQuery q;
    q.limit = 10;
    bool truncated = false;
    auto rows = store.query(q, std::nullopt, &truncated);
    REQUIRE(rows.has_value());
    CHECK(truncated);
    CHECK(rows->size() == 2);
}

// Kills: a v6 without its transaction-local settings. The migration runner applies a migration in a
// transaction on a pooled connection that carries the pool's statement_timeout and lock_timeout; a
// build or a lock wait past those fails the migration and the server refuses to start.
TEST_CASE("InventoryStore migration v6 lifts the statement timeout and allows a longer lock wait "
          "for its index build",
          "[inventory][migration]") {
    const auto& all = yuzu::server::inventory_store_migrations();
    REQUIRE(all.size() >= 6);
    REQUIRE(all[5].version == 6);
    CHECK(all[5].sql == "SET LOCAL lock_timeout = '30s'; SET LOCAL statement_timeout = 0; "
                        "CREATE INDEX IF NOT EXISTS inventory_data_walk_idx "
                        "ON inventory_data (agent_id COLLATE \"C\", plugin COLLATE \"C\");");
}

TEST_CASE("InventoryStore migration upgrades published v2 and repairs the incomplete v3 state, "
          "then drops backfill_state at v5",
          "[pg][inventory][migration]") {
    // Migration tests deliberately use one private database rather than the
    // pre-migrated shared fixture: both scenarios rewrite schema_meta and DDL.
    // Reusing that one database keeps this regression cheap on the [pg] shard.
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());

    const auto seed_historical_schema = [&](int version) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        const auto exec = [&](const char* sql) {
            auto result = pg::exec_params(lease.get(), sql, std::vector<std::string>{});
            REQUIRE(result.status() == PGRES_COMMAND_OK);
        };

        exec("CREATE TABLE IF NOT EXISTS public.schema_meta ("
             "store TEXT PRIMARY KEY, version INTEGER NOT NULL, upgraded_at BIGINT NOT NULL)");
        exec("CREATE SCHEMA inventory_store");
        exec("CREATE TABLE inventory_store.inventory_data ("
             "agent_id TEXT NOT NULL, plugin TEXT NOT NULL, data_json TEXT NOT NULL DEFAULT '{}', "
             "collected_at BIGINT NOT NULL DEFAULT 0, PRIMARY KEY (agent_id, plugin))");
        exec("CREATE INDEX inventory_data_plugin_idx "
             "ON inventory_store.inventory_data (plugin)");
        exec("CREATE INDEX inventory_data_collected_idx "
             "ON inventory_store.inventory_data (collected_at)");
        // Exact backfill_state shape published by v2 at 55ba45d8.
        exec("CREATE TABLE inventory_store.backfill_state ("
             "id INT PRIMARY KEY, migrated_at BIGINT NOT NULL, "
             "legacy_rows BIGINT NOT NULL DEFAULT 0)");
        if (version == 3) {
            // c21e330b can commit this v3 before the later stamp fails because
            // skipped_bad is absent. V4 must repair that already-recorded state.
            exec("ALTER TABLE inventory_store.backfill_state "
                 "ADD COLUMN source_rows BIGINT NOT NULL DEFAULT 0, "
                 "ADD COLUMN conflicts BIGINT NOT NULL DEFAULT 0, "
                 "ADD COLUMN skipped_blank_key BIGINT NOT NULL DEFAULT 0, "
                 "ADD COLUMN skipped_typed BIGINT NOT NULL DEFAULT 0");
        }
        auto meta = pg::exec_params(lease.get(),
                                    "INSERT INTO public.schema_meta (store, version, upgraded_at) "
                                    "VALUES ('inventory_store', $1::int, 0)",
                                    std::vector<std::string>{std::to_string(version)});
        REQUIRE(meta.status() == PGRES_COMMAND_OK);
    };

    // Construction alone now drives the full upgrade — migrate_from_sqlite (the previous
    // mechanism used here purely to trigger PgMigrationRunner::run a second time) was
    // retired (#3623); the migration ladder runs entirely inside the constructor.
    const auto require_upgrade = [&] {
        InventoryStore store{pool};
        REQUIRE(store.is_open());

        auto lease = pool.acquire();
        REQUIRE(lease);
        auto ver = pg::exec_params(
            lease.get(), "SELECT version FROM public.schema_meta WHERE store = 'inventory_store'",
            std::vector<std::string>{});
        REQUIRE(ver.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(ver.get()) == 1);
        CHECK(std::string(PQgetvalue(ver.get(), 0, 0)) == "6");

        // v6: the index the paged order is served by, both ids in byte order.
        auto idx = pg::exec_params(
            lease.get(),
            "SELECT indexdef FROM pg_indexes WHERE schemaname = 'inventory_store' "
            "AND indexname = 'inventory_data_walk_idx'",
            std::vector<std::string>{});
        REQUIRE(idx.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(idx.get()) == 1);
        CHECK(std::string(PQgetvalue(idx.get(), 0, 0))
                  .find(R"((agent_id COLLATE "C", plugin COLLATE "C"))") != std::string::npos);

        // v5 drops backfill_state (its sole writer, migrate_from_sqlite, is gone) — assert
        // absence rather than the pre-retirement id=1 row-presence check.
        auto tbl = pg::exec_params(
            lease.get(),
            "SELECT COUNT(*) FROM information_schema.tables "
            "WHERE table_schema = 'inventory_store' AND table_name = 'backfill_state'",
            std::vector<std::string>{});
        REQUIRE(tbl.status() == PGRES_TUPLES_OK);
        CHECK(std::string(PQgetvalue(tbl.get(), 0, 0)) == "0");
    };

    seed_historical_schema(2);
    require_upgrade();

    // Reuse the same ephemeral database for the second historical state. The
    // store and all leases above are already out of scope, so no session owns
    // an object in the schema while it is replaced.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto drop = pg::exec_params(lease.get(), "DROP SCHEMA inventory_store CASCADE",
                                    std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
        auto forget = pg::exec_params(
            lease.get(), "DELETE FROM public.schema_meta WHERE store = 'inventory_store'",
            std::vector<std::string>{});
        REQUIRE(forget.status() == PGRES_COMMAND_OK);
    }

    seed_historical_schema(3);
    require_upgrade();
}

// ── Agent scope pushdown (the visible-set argument) ──────────────────────────

TEST_CASE("InventoryStore scope: nullopt reads everything, an engaged empty set reads nothing",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("agent-a", "hardware_info", R"({"n":1})", 1000);
    store.upsert("agent-a", "network_config", R"({"n":2})", 1001);
    store.upsert("agent-b", "hardware_info", R"({"n":3})", 1002);

    const InventoryAgentScope none = std::nullopt;
    const InventoryAgentScope deny_all = std::vector<std::string>{};

    SECTION("nullopt is unrestricted on every read") {
        auto all = store.query({}, none);
        REQUIRE(all.has_value());
        CHECK(keys_of(*all) == std::vector<std::string>{"agent-b/hardware_info",
                                                        "agent-a/network_config",
                                                        "agent-a/hardware_info"});
        auto agent = store.get_agent_inventory("agent-a", none);
        REQUIRE(agent.has_value());
        CHECK(agent->size() == 2);
        auto one = store.get("agent-a", "hardware_info", none);
        REQUIRE(one.has_value());
        CHECK(one->has_value());
        auto tables = store.list_tables(none);
        REQUIRE(tables.has_value());
        CHECK(tables->size() == 2);
    }

    SECTION("an engaged empty set is deny-all on every read, never an unrestricted fallthrough") {
        bool truncated = true;
        InventoryPageInfo page;
        page.returned_rows = 99;
        auto all = store.query({}, deny_all, &truncated, &page);
        REQUIRE(all.has_value()); // an empty answer, not a degrade
        CHECK(all->empty());
        CHECK_FALSE(truncated);
        CHECK(page.returned_rows == 0);
        CHECK(page.candidate_rows == 0);
        CHECK_FALSE(page.row_limit_reached);
        CHECK_FALSE(page.byte_capped);

        auto agent = store.get_agent_inventory("agent-a", deny_all);
        REQUIRE(agent.has_value());
        CHECK(agent->empty());

        auto one = store.get("agent-a", "hardware_info", deny_all);
        REQUIRE(one.has_value()); // not a degrade
        CHECK_FALSE(one->has_value());

        auto tables = store.list_tables(deny_all);
        REQUIRE(tables.has_value());
        CHECK(tables->empty());
    }
}

TEST_CASE("InventoryStore scope: a subset returns exactly its agents' rows",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("agent-a", "hardware_info", R"({"n":1})", 1000);
    store.upsert("agent-a", "network_config", R"({"n":2})", 1001);
    store.upsert("agent-b", "hardware_info", R"({"n":3})", 1002);
    store.upsert("agent-c", "hardware_info", R"({"n":4})", 1003);

    SECTION("query returns exactly the in-scope (agent, plugin) list, newest first") {
        auto rows = store.query({}, scope_of({"agent-a", "agent-c"}));
        REQUIRE(rows.has_value());
        CHECK(keys_of(*rows) == std::vector<std::string>{"agent-c/hardware_info",
                                                         "agent-a/network_config",
                                                         "agent-a/hardware_info"});
    }
    SECTION("a scope id with no rows, and an id outside the data, contribute nothing") {
        auto rows = store.query({}, scope_of({"agent-b", "no-such-agent"}));
        REQUIRE(rows.has_value());
        CHECK(keys_of(*rows) == std::vector<std::string>{"agent-b/hardware_info"});
    }
    SECTION("a named agent outside the set gives nothing: the scope intersects, never widens") {
        InventoryQuery q;
        q.agent_id = "agent-b";
        auto rows = store.query(q, scope_of({"agent-a"}));
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
        auto inside = store.query(q, scope_of({"agent-a", "agent-b"}));
        REQUIRE(inside.has_value());
        CHECK(keys_of(*inside) == std::vector<std::string>{"agent-b/hardware_info"});
    }
    SECTION("get_agent_inventory and get read an out-of-scope agent as absent") {
        auto out = store.get_agent_inventory("agent-b", scope_of({"agent-a"}));
        REQUIRE(out.has_value());
        CHECK(out->empty());
        auto in = store.get_agent_inventory("agent-a", scope_of({"agent-a"}));
        REQUIRE(in.has_value());
        CHECK(in->size() == 2);

        auto absent = store.get("agent-b", "hardware_info", scope_of({"agent-a"}));
        REQUIRE(absent.has_value());
        CHECK_FALSE(absent->has_value());
        auto found = store.get("agent-b", "hardware_info", scope_of({"agent-b"}));
        REQUIRE(found.has_value());
        REQUIRE(found->has_value());
        CHECK((*found)->data_json == R"({"n":3})");
    }
    SECTION("list_tables counts only in-scope agents and takes last_collected from them") {
        // agent-c has the newest hardware_info row (1003) and is the only one that would show it.
        auto tables = store.list_tables(scope_of({"agent-a", "agent-b"}));
        REQUIRE(tables.has_value());
        REQUIRE(tables->size() == 2);
        CHECK(tables->at(0).plugin == "hardware_info");
        CHECK(tables->at(0).agent_count == 2);
        CHECK(tables->at(0).last_collected == 1002);
        CHECK(tables->at(1).plugin == "network_config");
        CHECK(tables->at(1).agent_count == 1);
        CHECK(tables->at(1).last_collected == 1001);

        auto only_c = store.list_tables(scope_of({"agent-c"}));
        REQUIRE(only_c.has_value());
        REQUIRE(only_c->size() == 1); // network_config has no in-scope agent, so it is absent
        CHECK(only_c->front().plugin == "hardware_info");
        CHECK(only_c->front().agent_count == 1);

        auto everyone = store.list_tables(std::nullopt);
        REQUIRE(everyone.has_value());
        CHECK(everyone->at(0).agent_count == 3);
        CHECK(everyone->at(0).last_collected == 1003);
    }
}

TEST_CASE("InventoryStore scope: typed sources stay excluded under a scope",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);
    for (const auto typed : yuzu::server::kTypedInventorySources)
        store.upsert("agent-1", std::string(typed), R"({"stray":true})", 1000);
    store.upsert("agent-1", "hardware_info", R"({"n":1})", 1000);

    const auto scope = scope_of({"agent-1"});
    auto rows = store.query({}, scope);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"agent-1/hardware_info"});
    auto agent = store.get_agent_inventory("agent-1", scope);
    REQUIRE(agent.has_value());
    CHECK(keys_of(*agent) == std::vector<std::string>{"agent-1/hardware_info"});
    for (const auto typed : yuzu::server::kTypedInventorySources) {
        auto one = store.get("agent-1", std::string(typed), scope);
        REQUIRE(one.has_value());
        CHECK_FALSE(one->has_value());
    }
    auto tables = store.list_tables(scope);
    REQUIRE(tables.has_value());
    REQUIRE(tables->size() == 1);
    CHECK(tables->front().plugin == "hardware_info");
}

TEST_CASE("InventoryStore scope: hostile ids round-trip as data and a very large set works",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);
    const std::vector<std::string> hostile{R"(a"b)", R"(c\d)", "e,f", "{g}", "h'i", "j k", R"(l\")"};
    for (std::size_t i = 0; i < hostile.size(); ++i)
        store.upsert(hostile[i], "hardware_info", R"({"n":1})", 1000 + static_cast<int64_t>(i));
    store.upsert("plain-agent", "hardware_info", R"({"n":2})", 5000);

    SECTION("every hostile id is matched exactly, and none matches another") {
        auto rows = store.query({}, InventoryAgentScope{hostile});
        REQUIRE(rows.has_value());
        std::vector<std::string> got;
        for (const auto& r : *rows)
            got.push_back(r.agent_id);
        auto want = hostile;
        std::sort(got.begin(), got.end());
        std::sort(want.begin(), want.end());
        CHECK(got == want);

        auto one = store.query({}, scope_of({R"(a"b)"}));
        REQUIRE(one.has_value());
        REQUIRE(one->size() == 1);
        CHECK(one->front().agent_id == R"(a"b)");
    }
    SECTION("a set of 12,000 ids (above the software store's 10,000 ceiling) is one parameter") {
        std::vector<std::string> big;
        big.reserve(12000);
        for (int i = 0; i < 11998; ++i)
            big.push_back("ghost-agent-" + std::to_string(i));
        big.push_back("plain-agent");
        big.push_back(R"(c\d)");
        auto rows = store.query({}, InventoryAgentScope{big});
        REQUIRE(rows.has_value());
        CHECK(keys_of(*rows) ==
              std::vector<std::string>{"plain-agent/hardware_info", R"(c\d/hardware_info)"});
    }
}

TEST_CASE("InventoryStore scope: keyset paging applies after confinement and is deterministic",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);

    // 5 visible agents x 2 plugins; 20 foreign rows that sort FIRST in the paged order, which a
    // post-filter would spend page slots on.
    struct Seed {
        std::string agent, plugin;
        std::int64_t at;
    };
    std::vector<Seed> visible;
    for (int i = 1; i <= 5; ++i) {
        const std::string a = "vis-" + std::to_string(i);
        visible.push_back({a, "hardware_info", 1000 + 2 * i});
        visible.push_back({a, "network_config", 1001 + 2 * i});
    }
    for (const auto& v : visible)
        store.upsert(v.agent, v.plugin, R"({"v":1})", v.at);
    for (int i = 1; i <= 10; ++i) {
        store.upsert("foreign-" + std::to_string(i), "hardware_info", R"({"f":1})", 2000 + i);
        store.upsert("foreign-" + std::to_string(i), "network_config", R"({"f":1})", 3000 + i);
    }

    auto expected = visible;
    std::sort(expected.begin(), expected.end(), [](const Seed& x, const Seed& y) {
        if (x.agent != y.agent)
            return x.agent < y.agent;
        return x.plugin < y.plugin;
    });
    std::vector<std::string> expected_keys;
    for (const auto& e : expected)
        expected_keys.push_back(e.agent + "/" + e.plugin);

    const auto scope = scope_of({"vis-1", "vis-2", "vis-3", "vis-4", "vis-5"});
    std::vector<std::string> concatenated;
    std::vector<std::size_t> page_sizes;
    std::vector<bool> row_limit_flags;
    std::optional<InventoryRowKey> after;
    for (int guard = 0; guard < 5; ++guard) {
        InventoryQuery q;
        q.limit = 4;
        q.walk = InventoryKeyWalk{after};
        bool truncated = false;
        InventoryPageInfo page;
        auto rows = store.query(q, scope, &truncated, &page);
        REQUIRE(rows.has_value());
        page_sizes.push_back(rows->size());
        row_limit_flags.push_back(truncated);
        CHECK(page.returned_rows == static_cast<std::int64_t>(rows->size()));
        CHECK(page.row_limit_reached == truncated);
        CHECK_FALSE(page.byte_capped);
        CHECK_FALSE(page.first_candidate.has_value()); // set only for an all-dropped page
        for (const auto& k : keys_of(*rows))
            concatenated.push_back(k);
        if (rows->empty())
            break;
        after = key_of(rows->back());
    }
    // Pages of 4, 4, 2 (then an empty one): confinement happens before the keyset position and
    // LIMIT, so no page is short because foreign rows consumed its slots.
    CHECK(page_sizes == std::vector<std::size_t>{4, 4, 2, 0});
    CHECK(row_limit_flags == std::vector<bool>{true, true, false, false});
    CHECK(concatenated == expected_keys);

    // The same query repeated returns the same page: the order is total. The position is the
    // fourth row's key (page 2 starts after it).
    InventoryQuery again;
    again.limit = 4;
    again.walk = InventoryKeyWalk{InventoryRowKey{expected[3].agent, expected[3].plugin}};
    auto first = store.query(again, scope);
    auto second = store.query(again, scope);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    CHECK(keys_of(*first) == keys_of(*second));
    CHECK(keys_of(*first) ==
          std::vector<std::string>(expected_keys.begin() + 4, expected_keys.begin() + 8));
}

TEST_CASE("InventoryStore scope: the byte cap is computed over permitted rows and reported",
          "[pg][inventory][inventory_scope]") {
    INVENTORY_SHARED(store, pool);
    constexpr int kMiB = 1024 * 1024;
    // A foreign 9 MiB row (over the 8 MiB payload budget on its own), newest of all.
    seed_blob(pool, "foreign-big", "custom_large", 9 * kMiB, 9000);
    // Three visible 3 MiB rows: two fit the budget, the third does not.
    seed_blob(pool, "vis-1", "custom_large", 3 * kMiB, 1003);
    seed_blob(pool, "vis-2", "custom_large", 3 * kMiB, 1002);
    seed_blob(pool, "vis-3", "custom_large", 3 * kMiB, 1001);
    // And one small visible row whose neighbour is the foreign giant.
    store.upsert("vis-small", "hardware_info", R"({"n":1})", 500);

    SECTION("a foreign giant row neither truncates nor shrinks a confined page") {
        bool truncated = true;
        InventoryPageInfo page;
        auto rows = store.query({}, scope_of({"vis-small"}), &truncated, &page);
        REQUIRE(rows.has_value());
        CHECK(keys_of(*rows) == std::vector<std::string>{"vis-small/hardware_info"});
        CHECK_FALSE(truncated);
        CHECK_FALSE(page.byte_capped);
        CHECK(page.returned_rows == 1);
    }
    SECTION("an unscoped read of the same table loses the page to the giant row") {
        // The control: it is the confinement that keeps the foreign row out of the page.
        bool truncated = false;
        InventoryPageInfo page;
        auto rows = store.query({}, std::nullopt, &truncated, &page);
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
        CHECK(truncated);
        CHECK(page.byte_capped);
        CHECK(page.candidate_rows > 0);
        CHECK(page.returned_rows == 0);
    }
    SECTION("a byte-capped page reports it, and the keyset position after its last row resumes") {
        const auto scope = scope_of({"vis-1", "vis-2", "vis-3", "vis-small"});
        bool truncated = false;
        InventoryPageInfo page;
        InventoryQuery q;
        q.limit = 10;
        q.walk.emplace();
        auto first = store.query(q, scope, &truncated, &page);
        REQUIRE(first.has_value());
        CHECK(truncated);
        CHECK(page.byte_capped);
        CHECK_FALSE(page.row_limit_reached); // 4 selected of a limit of 10
        CHECK(page.candidate_rows == 4);
        CHECK(page.returned_rows == 2); // the cap dropped two rows from the tail of the page
        CHECK(keys_of(*first) ==
              std::vector<std::string>{"vis-1/custom_large", "vis-2/custom_large"});

        // The next page starts after the last row RETURNED (vis-2), not after the last row selected.
        q.walk->after = key_of(first->back());
        InventoryPageInfo next;
        auto second = store.query(q, scope, &truncated, &next);
        REQUIRE(second.has_value());
        CHECK(keys_of(*second) ==
              std::vector<std::string>{"vis-3/custom_large", "vis-small/hardware_info"});
        CHECK_FALSE(next.byte_capped);
        CHECK_FALSE(truncated);
    }
}

namespace {
// Walk the whole permitted set by keyset, `limit` rows at a time. `between_pages` runs after each
// page, with the 0-based page number, so a test can change the data mid-walk.
std::vector<std::string> walk_all(const InventoryStore& store, const InventoryQuery& base,
                                  const InventoryAgentScope& scope, int limit,
                                  const std::function<void(int)>& between_pages = {}) {
    std::vector<std::string> seen;
    std::optional<InventoryRowKey> after;
    for (int page_no = 0; page_no < 200; ++page_no) {
        InventoryQuery q = base;
        q.limit = limit;
        q.walk = InventoryKeyWalk{after};
        InventoryPageInfo info;
        auto rows = store.query(q, scope, nullptr, &info);
        REQUIRE(rows.has_value());
        for (const auto& k : keys_of(*rows))
            seen.push_back(k);
        if (rows->empty() && !info.first_candidate)
            break;
        after = rows->empty() ? info.first_candidate : std::optional(key_of(rows->back()));
        if (between_pages)
            between_pages(page_no);
    }
    return seen;
}

InventoryQuery after_key(const char* agent, const char* plugin) {
    InventoryQuery q;
    q.walk = InventoryKeyWalk{InventoryRowKey{agent, plugin}};
    return q;
}
} // namespace

TEST_CASE("InventoryStore keyset: the paged order is (agent_id, plugin), whatever collected_at is",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("b", "p", "{}", 100);
    store.upsert("a", "q", "{}", 100);
    store.upsert("a", "p", "{}", 300);
    store.upsert("z", "p", "{}", 50);
    store.upsert("y", "p", "{}", 200);
    const std::vector<std::string> expected{"a/p", "a/q", "b/p", "y/p", "z/p"};
    CHECK(walk_all(store, {}, std::nullopt, 1) == expected);
    CHECK(walk_all(store, {}, std::nullopt, 2) == expected);
    CHECK(walk_all(store, {}, std::nullopt, 5) == expected);
    // A read that asks for no walk keeps the newest-first order.
    CHECK(keys_of(*store.query({}, std::nullopt)) ==
          std::vector<std::string>{"a/p", "y/p", "a/q", "b/p", "z/p"});
}

TEST_CASE("InventoryStore keyset: the position is exclusive and combines with every filter",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("a", "p", "{}", 300);
    store.upsert("b", "p", "{}", 200);
    store.upsert("b", "q", "{}", 200);
    store.upsert("c", "p", "{}", 100);

    InventoryQuery q = after_key("b", "p");
    auto rows = store.query(q, std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"b/q", "c/p"}); // strictly after b/p

    q.plugin = "p";
    rows = store.query(q, std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"c/p"});

    q.plugin.clear();
    q.until = 100;
    rows = store.query(q, std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"c/p"});

    q.until.reset();
    q.since = 150;
    rows = store.query(q, std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"b/q"});

    // A position past the last row is an empty, complete page.
    InventoryPageInfo info;
    bool truncated = true;
    rows = store.query(after_key("c", "p"), std::nullopt, &truncated, &info);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
    CHECK_FALSE(truncated);
    // A position naming no stored row still orders correctly (it is a bound, not a lookup).
    rows = store.query(after_key("az", "nothing"), std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{"b/p", "b/q", "c/p"});
}

TEST_CASE("InventoryStore keyset: hostile ids in the position are data, never SQL",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("a", "p", "{}", 100);
    store.upsert("b", "p", "{}", 100);
    auto rows = store.query(
        after_key("a'; DROP TABLE inventory_store.inventory_data; --", R"(p"\)"), std::nullopt);
    REQUIRE(rows.has_value()); // not a degrade
    // "a'..." sorts after "a" and before "b": only b/p follows it.
    CHECK(keys_of(*rows) == std::vector<std::string>{"b/p"});
    CHECK(store.query({}, std::nullopt)->size() == 2); // the table is intact
}

TEST_CASE("InventoryStore keyset: a row deleted mid-walk shifts no boundary; none is repeated",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    for (int i = 0; i < 8; ++i)
        store.upsert("agent-" + std::to_string(i), "p", "{}", 1000 - i);
    // Pages of 2. After page 0 (agent-0, agent-1) delete agent-1 (the position row itself) and
    // agent-3 (a row ahead): an OFFSET walk would skip a neighbour; keyset does not.
    const auto seen = walk_all(store, {}, std::nullopt, 2, [&](int page_no) {
        if (page_no == 0) {
            REQUIRE(store.delete_agent("agent-1"));
            REQUIRE(store.delete_agent("agent-3"));
        }
    });
    CHECK(seen == std::vector<std::string>{"agent-0/p", "agent-1/p", "agent-2/p", "agent-4/p",
                                           "agent-5/p", "agent-6/p", "agent-7/p"});
}

TEST_CASE("InventoryStore keyset: rows re-reported, or deleted and re-created, mid-walk are met "
          "exactly once",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    for (int i = 0; i < 6; ++i)
        store.upsert("agent-" + std::to_string(i), "p", "{}", 1000 - i);
    // After page 0 (agent-0, agent-1): re-report agent-0 (behind the position) and agent-4 (ahead
    // of it) with newer times, and delete and re-create agent-3 (ahead) with an older one.
    const std::int64_t now = test_now_secs();
    const auto seen = walk_all(store, {}, std::nullopt, 2, [&](int page_no) {
        if (page_no == 0) {
            store.upsert("agent-0", "p", R"({"v":2})", now);
            store.upsert("agent-4", "p", R"({"v":2})", now);
            REQUIRE(store.delete_agent("agent-3"));
            store.upsert("agent-3", "p", R"({"v":2})", 5);
        }
    });
    CHECK(seen == std::vector<std::string>{"agent-0/p", "agent-1/p", "agent-2/p", "agent-3/p",
                                           "agent-4/p", "agent-5/p"});
}

TEST_CASE("InventoryStore keyset: a row added behind the position is not seen, one added ahead of "
          "it is",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    for (int i = 0; i < 4; ++i)
        store.upsert("agent-" + std::to_string(i), "p", "{}", 1000 - i);
    const auto seen = walk_all(store, {}, std::nullopt, 2, [&](int page_no) {
        if (page_no == 0) {
            store.upsert("agent-00", "p", "{}", 500); // between agent-0 and agent-1: behind
            store.upsert("agent-25", "p", "{}", 500); // between agent-2 and agent-3: ahead
        }
    });
    CHECK(seen == std::vector<std::string>{"agent-0/p", "agent-1/p", "agent-2/p", "agent-25/p",
                                           "agent-3/p"});
}

TEST_CASE("InventoryStore keyset: the scope is applied on every page, a cursor never widens it",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    // The foreign rows sort first and between nothing of the caller's.
    for (int i = 0; i < 5; ++i) {
        store.upsert("mine-" + std::to_string(i), "p", "{}", 1000 - 2 * i);
        store.upsert("alien-" + std::to_string(i), "p", "{}", 999 - 2 * i);
    }
    const auto scope = scope_of({"mine-0", "mine-1", "mine-2", "mine-3", "mine-4"});
    const std::vector<std::string> mine{"mine-0/p", "mine-1/p", "mine-2/p", "mine-3/p", "mine-4/p"};
    CHECK(walk_all(store, {}, scope, 2) == mine);
    // A position that names a row OUTSIDE the scope is only a bound: no foreign row comes back.
    auto rows = store.query(after_key("alien-0", "p"), scope);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == mine);
    // The caller's authority shrinking mid-walk applies to the remaining pages.
    std::vector<std::string> shrinking;
    std::optional<InventoryRowKey> after;
    InventoryAgentScope current = scope;
    for (int page_no = 0; page_no < 10; ++page_no) {
        InventoryQuery pq;
        pq.limit = 2;
        pq.walk = InventoryKeyWalk{after};
        auto page = store.query(pq, current);
        REQUIRE(page.has_value());
        for (const auto& k : keys_of(*page))
            shrinking.push_back(k);
        if (page->empty())
            break;
        after = key_of(page->back());
        if (page_no == 0)
            current = scope_of({"mine-3", "mine-4"}); // groups changed mid-walk
    }
    CHECK(shrinking == std::vector<std::string>{"mine-0/p", "mine-1/p", "mine-3/p", "mine-4/p"});
    // Deny-all stays deny-all with a position.
    auto none = store.query(after_key("a", "b"), InventoryAgentScope{std::vector<std::string>{}});
    REQUIRE(none.has_value());
    CHECK(none->empty());
}

TEST_CASE("InventoryStore keyset: a first row over the byte budget is named so a walk advances",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    constexpr int kMiB = 1024 * 1024;
    seed_blob(pool, "big", "p", 9 * kMiB, 100); // first in the paged order, alone over 8 MiB
    store.upsert("small-1", "p", R"({"n":1})", 500);
    store.upsert("small-2", "p", R"({"n":2})", 400);

    InventoryQuery first_page;
    first_page.walk.emplace();
    bool truncated = false;
    InventoryPageInfo info;
    auto first = store.query(first_page, std::nullopt, &truncated, &info);
    REQUIRE(first.has_value());
    CHECK(first->empty());
    CHECK(truncated);
    CHECK(info.byte_capped);
    REQUIRE(info.first_candidate.has_value());
    CHECK(*info.first_candidate == InventoryRowKey{"big", "p"});

    // Stepping past it reaches the rest; and the walk helper terminates over the same data.
    InventoryQuery next;
    next.walk = InventoryKeyWalk{info.first_candidate};
    auto rest = store.query(next, std::nullopt);
    REQUIRE(rest.has_value());
    CHECK(keys_of(*rest) == std::vector<std::string>{"small-1/p", "small-2/p"});
    CHECK(walk_all(store, {}, std::nullopt, 10) ==
          std::vector<std::string>{"small-1/p", "small-2/p"});
}

TEST_CASE("InventoryStore keyset: a limit of cap+1 tells a read of exactly the cap from a cut one",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    for (int i = 0; i < 5; ++i)
        store.upsert("agent-" + std::to_string(i), "p", "{}", 100 + i);
    InventoryQuery q;
    q.limit = 6; // cap 5 + 1
    InventoryPageInfo info;
    auto rows = store.query(q, std::nullopt, nullptr, &info);
    REQUIRE(rows.has_value());
    CHECK(info.candidate_rows == 5);
    CHECK_FALSE(info.row_limit_reached); // exactly the cap: nothing was cut
    store.upsert("agent-5", "p", "{}", 105);
    rows = store.query(q, std::nullopt, nullptr, &info);
    REQUIRE(rows.has_value());
    CHECK(info.candidate_rows == 6);
    CHECK(info.row_limit_reached); // a sixth row exists: the cap cut the result
}

namespace {
// Walk as a client does: the cursor each page mints is decoded and handed back, so a row whose key
// no cursor can name ends the walk early (and the reached set is short).
std::vector<std::string> cursor_walk(const InventoryStore& store, int limit) {
    namespace ir = yuzu::server::inventory_read;
    const std::string fp = ir::cursor_fingerprint("", "", std::nullopt, std::nullopt);
    std::vector<std::string> seen;
    std::optional<InventoryRowKey> after;
    for (int page_no = 0; page_no < 50; ++page_no) {
        InventoryQuery q;
        q.limit = limit;
        q.walk = InventoryKeyWalk{after};
        InventoryPageInfo info;
        auto rows = store.query(q, std::nullopt, nullptr, &info);
        REQUIRE(rows.has_value());
        for (const auto& k : keys_of(*rows))
            seen.push_back(k);
        const auto page = ir::project_page(*rows, info, fp);
        if (!page.next_cursor)
            break;
        const auto next = ir::decode_cursor(*page.next_cursor, fp);
        REQUIRE(next.has_value());
        after = *next;
    }
    return seen;
}
} // namespace

TEST_CASE("InventoryStore keyset: a cursor walk reaches every stored row once, control-byte keys and "
          "negative times included",
          "[pg][inventory][inventory_keyset]") {
    INVENTORY_SHARED(store, pool);
    store.upsert("a", "p", "{}", 500);
    store.upsert("b", "ctl\x01plugin", "{}", 400); // a control byte: a filter refuses it, a cursor not
    store.upsert("c\nnewline", "p", "{}", 400);
    store.upsert("d", "p", "{}", 300);
    // Negative times cannot be written through upsert (clamped); rows from before the clamp can
    // hold them.
    seed_blob(pool, "e", "p", 4, -10);
    seed_blob(pool, "f\x02", "q", 4, -20);
    const std::vector<std::string> expected{"a/p", "b/ctl\x01plugin", "c\nnewline/p",
                                            "d/p", "e/p",          "f\x02/q"};
    CHECK(cursor_walk(store, 1) == expected);
    CHECK(cursor_walk(store, 2) == expected);
}

TEST_CASE("InventoryStore keyset: the order and the cursor position are byte order whatever the "
          "column collation is",
          "[pg][inventory][inventory_keyset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    InventoryStore store{pool};
    REQUIRE(store.is_open());

    // On a database that already sorts like "C" a missing COLLATE "C" changes nothing, so the two
    // id columns of this throwaway clone are given a collation that does not: 'a' < 'B' there.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        std::string collation;
        for (const char* candidate : {"und-x-icu", "en-US-x-icu", "en_US.utf8"}) {
            const std::string quoted = std::string("\"") + candidate + "\"";
            auto probe = pg::exec_params(
                lease.get(), ("SELECT 'a' COLLATE " + quoted + " < 'B' COLLATE " + quoted).c_str(),
                std::vector<std::string>{});
            if (probe.status() == PGRES_TUPLES_OK &&
                std::string(PQgetvalue(probe.get(), 0, 0)) == "t") {
                collation = quoted;
                break;
            }
        }
        if (collation.empty())
            SKIP("no non-byte collation (ICU or en_US) is available on this cluster");
        auto alter = pg::exec_params(
            lease.get(),
            ("ALTER TABLE inventory_store.inventory_data ALTER COLUMN agent_id TYPE text COLLATE " +
             collation + ", ALTER COLUMN plugin TYPE text COLLATE " + collation)
                .c_str(),
            std::vector<std::string>{});
        REQUIRE(alter.status() == PGRES_COMMAND_OK);
    }

    // Byte order: 'B' (0x42) < '_' (0x5f) < 'a' (0x61) < 'x'. All rows share one collected_at, so
    // only the two ids order them.
    SECTION("cut by the row limit, on agent_id and on plugin") {
        for (const char* agent : {"a", "_", "B"})
            seed_blob(pool, agent, "p", 2, 1000);
        for (const char* plugin : {"a", "_", "B"})
            seed_blob(pool, "x", plugin, 2, 1000);
        const std::vector<std::string> expected{"B/p", "_/p", "a/p", "x/B", "x/_", "x/a"};
        CHECK(cursor_walk(store, 1) == expected);
        CHECK(cursor_walk(store, 2) == expected);
        CHECK(cursor_walk(store, 4) == expected);
    }
    SECTION("cut by the byte budget") {
        for (const char* agent : {"a", "_", "B"})
            seed_blob(pool, agent, "p", 3 * 1024 * 1024, 1000);
        InventoryQuery q;
        q.walk.emplace();
        InventoryPageInfo info;
        auto first = store.query(q, std::nullopt, nullptr, &info);
        REQUIRE(first.has_value());
        CHECK(info.byte_capped);
        CHECK(keys_of(*first) == std::vector<std::string>{"B/p", "_/p"});
        CHECK(cursor_walk(store, 10) == std::vector<std::string>{"B/p", "_/p", "a/p"});
    }
    SECTION("the newest-first read breaks a collected_at tie by byte order") {
        for (const char* agent : {"a", "_", "B"})
            seed_blob(pool, agent, "p", 2, 1000);
        for (const char* plugin : {"a", "_", "B"})
            seed_blob(pool, "x", plugin, 2, 1000);
        auto rows = store.query(InventoryQuery{}, std::nullopt);
        REQUIRE(rows.has_value());
        CHECK(keys_of(*rows) == std::vector<std::string>{"B/p", "_/p", "a/p", "x/B", "x/_", "x/a"});
    }
    SECTION("the excluded list of a bulk read is in byte order") {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, "
            "collected_at) "
            "SELECT a, 'p-' || g, '{}', 100 FROM generate_series(1, 33) AS g, "
            "(SELECT 'm-' || lpad(n::text, 3, '0') AS a FROM generate_series(1, 101) AS n "
            "UNION ALL SELECT 'B' UNION ALL SELECT 'Z' UNION ALL SELECT '_u') AS agents",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
        InventoryQuery q;
        q.exclude_oversize_agents = true;
        InventoryPageInfo info;
        auto rows = store.query(q, std::nullopt, nullptr, &info);
        REQUIRE(rows.has_value());
        // 'Z' is before the 'm' ids in byte order and after them in a linguistic collation, so
        // this pins which 100 are named as well as their order.
        CHECK(info.excluded_agent_count == 104);
        REQUIRE(info.excluded_agents.size() == 100);
        CHECK(info.excluded_agents[0] == "B");
        CHECK(info.excluded_agents[1] == "Z");
        CHECK(info.excluded_agents[2] == "_u");
        CHECK(info.excluded_agents[3] == "m-001");
        CHECK(info.excluded_agents.back() == "m-097");
    }
    SECTION("a first row over the byte budget") {
        seed_blob(pool, "B", "p", 9 * 1024 * 1024, 1000);
        seed_blob(pool, "a", "p", 2, 1000);
        seed_blob(pool, "_", "p", 2, 1000);
        InventoryQuery q;
        q.walk.emplace();
        InventoryPageInfo info;
        auto first = store.query(q, std::nullopt, nullptr, &info);
        REQUIRE(first.has_value());
        CHECK(first->empty());
        REQUIRE(info.first_candidate.has_value());
        CHECK(*info.first_candidate == InventoryRowKey{"B", "p"});
        CHECK(cursor_walk(store, 10) == std::vector<std::string>{"_/p", "a/p"});
    }
}

TEST_CASE("InventoryStore upsert: a key over the cursor bound is refused and counted, at the bound "
          "it is stored",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto dropped = [&] {
        return metrics.counter("yuzu_inventory_ingest_dropped_total", {{"reason", "invalid_key"}})
            .value();
    };
    const std::string agent_max(256, 'a');
    const std::string plugin_max(yuzu::server::kMaxPluginBytes, 'p');
    store.upsert(agent_max, plugin_max, "{}", 100);
    CHECK(dropped() == 0.0);
    store.upsert("agent", std::string(yuzu::server::kMaxPluginBytes + 1, 'p'), "{}", 100);
    CHECK(dropped() == 1.0);
    store.upsert(std::string(257, 'a'), "p", "{}", 100);
    CHECK(dropped() == 2.0);
    // Only the refused entries are missing: the store still takes the next one.
    store.upsert("agent", "ok", "{}", 100);
    auto rows = store.query({}, std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(keys_of(*rows) == std::vector<std::string>{agent_max + "/" + plugin_max, "agent/ok"});
}

TEST_CASE("InventoryStore upsert: a new source past the per-agent limit is refused and counted, a "
          "held one is still written",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    static_assert(yuzu::server::kMaxSourcesPerAgent == 1000);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto dropped = [&](const char* reason) {
        return metrics.counter("yuzu_inventory_ingest_dropped_total", {{"reason", reason}}).value();
    };
    const auto held = [&](const std::string& agent, const std::string& plugin) {
        auto row = store.get(agent, plugin, std::nullopt);
        REQUIRE(row.has_value());
        return row->has_value() ? (*row)->data_json : std::string{"<none>"};
    };
    // 999 generic sources, and one row of a typed source, which the limit does not count.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, "
            "collected_at) SELECT 'full', 'src-' || g, '{}', 100 FROM generate_series(1, 999) AS g "
            "UNION ALL SELECT 'full', 'app_usage', '{}', 100",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    store.upsert("full", "thousandth", R"({"n":1})", 200);
    CHECK(held("full", "thousandth") == R"({"n":1})");
    CHECK(dropped("source_limit") == 0.0);

    store.upsert("full", "one-more", R"({"n":1})", 200);
    CHECK(held("full", "one-more") == "<none>");
    CHECK(dropped("source_limit") == 1.0);
    CHECK(dropped("stale") == 0.0);

    // At the limit a held name is updated, and still obeys the older-report rule.
    store.upsert("full", "src-1", R"({"n":2})", 300);
    CHECK(held("full", "src-1") == R"({"n":2})");
    store.upsert("full", "src-1", R"({"n":3})", 250);
    CHECK(held("full", "src-1") == R"({"n":2})");
    CHECK(dropped("stale") == 1.0);
    CHECK(dropped("source_limit") == 1.0);

    // The limit is per agent.
    store.upsert("other", "one-more", R"({"n":1})", 200);
    CHECK(held("other", "one-more") == R"({"n":1})");
    CHECK(dropped("source_limit") == 1.0);
    // Another agent holding the name does not make it a held one for the full agent.
    store.upsert("full", "one-more", R"({"n":1})", 200);
    CHECK(held("full", "one-more") == "<none>");
    CHECK(dropped("source_limit") == 2.0);
    CHECK(dropped("query_error") == 0.0);
}

TEST_CASE("InventoryStore upsert: a failed write is counted query_error, never stale",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto dropped = [&](const char* reason) {
        return metrics.counter("yuzu_inventory_ingest_dropped_total", {{"reason", reason}}).value();
    };
    // Invalid UTF-8 is refused by Postgres when the statement runs.
    store.upsert("agent", "src", std::string{"{\"n\":\"\xff\xfe\"}"}, 100);
    CHECK(dropped("query_error") == 1.0);
    CHECK(dropped("stale") == 0.0);
    CHECK(dropped("source_limit") == 0.0);
}

TEST_CASE("InventoryStore upsert: a negative collected_at takes the server receipt time",
          "[pg][inventory]") {
    INVENTORY_SHARED(store, pool);
    const std::int64_t before = test_now_secs();
    store.upsert("agent-neg", "p", "{}", -5000);
    store.upsert("agent-min", "p", "{}", std::numeric_limits<std::int64_t>::min());
    const std::int64_t after = test_now_secs();
    for (const char* agent : {"agent-neg", "agent-min"}) {
        auto row = store.get(agent, "p", std::nullopt);
        REQUIRE(row.has_value());
        REQUIRE(row->has_value());
        CHECK((*row)->collected_at >= before);
        CHECK((*row)->collected_at <= after);
    }
}

// ── Per-device limit of the fleet-wide bulk reads ────────────────────────────

namespace {
constexpr std::int64_t kBulkRows = yuzu::server::kBulkReadMaxRowsPerAgent;
constexpr std::int64_t kBulkBytes = yuzu::server::kBulkReadMaxBytesPerAgent;

// The data length that makes one row count exactly `total` bytes (data, both ids and 8).
int data_len_for(std::int64_t total, const std::string& agent, const std::string& plugin) {
    return static_cast<int>(total - static_cast<std::int64_t>(agent.size() + plugin.size()) - 8);
}

void seed_rows(PgPool& pool, const std::string& agent, std::int64_t rows, std::int64_t at) {
    for (std::int64_t i = 0; i < rows; ++i)
        seed_blob(pool, agent, "p-" + std::to_string(100 + i), 2, at);
}

struct BulkRead {
    std::vector<std::string> keys;
    InventoryPageInfo info;
    bool truncated{false};
};

BulkRead bulk_read(const InventoryStore& store, InventoryQuery q = {},
                   const InventoryAgentScope& scope = std::nullopt) {
    q.exclude_oversize_agents = true;
    BulkRead out;
    auto rows = store.query(q, scope, &out.truncated, &out.info);
    REQUIRE(rows.has_value());
    out.keys = keys_of(*rows);
    return out;
}

std::set<std::string> agents_in(const std::vector<std::string>& keys) {
    std::set<std::string> out;
    for (const auto& k : keys)
        out.insert(k.substr(0, k.find('/')));
    return out;
}
} // namespace

TEST_CASE(
    "InventoryStore bulk limit: a device at each limit is read, one past it is left out whole",
    "[pg][inventory][inventory_bulk_limit]") {
    INVENTORY_SHARED(store, pool);
    static_assert(kBulkRows == 32 && kBulkBytes == 1024 * 1024);
    seed_rows(pool, "rows-at", kBulkRows, 100);
    seed_rows(pool, "rows-up", kBulkRows + 1, 100);
    seed_blob(pool, "byte-at", "p", data_len_for(kBulkBytes, "byte-at", "p"), 100);
    seed_blob(pool, "byte-up", "p", data_len_for(kBulkBytes + 1, "byte-up", "p"), 100);
    // Two rows summing to the limit, and to one byte past it.
    seed_blob(pool, "sum-at", "p", data_len_for(kBulkBytes / 2, "sum-at", "p"), 100);
    seed_blob(pool, "sum-at", "q", data_len_for(kBulkBytes / 2, "sum-at", "q"), 100);
    seed_blob(pool, "sum-up", "p", data_len_for(kBulkBytes / 2, "sum-up", "p"), 100);
    seed_blob(pool, "sum-up", "q", data_len_for(kBulkBytes / 2 + 1, "sum-up", "q"), 100);

    InventoryQuery q;
    q.limit = 1000;
    const auto read = bulk_read(store, q);
    CHECK(agents_in(read.keys) == std::set<std::string>{"byte-at", "rows-at", "sum-at"});
    CHECK(read.keys.size() == static_cast<std::size_t>(kBulkRows) + 3); // whole, never part
    CHECK(read.info.excluded_agents == std::vector<std::string>{"byte-up", "rows-up", "sum-up"});
    CHECK(read.info.excluded_agent_count == 3);
    CHECK_FALSE(read.truncated);

    // A read that does not ask for the limit returns every device and names none.
    InventoryPageInfo info;
    auto all = store.query(q, std::nullopt, nullptr, &info);
    REQUIRE(all.has_value());
    CHECK(agents_in(keys_of(*all)).size() == 6);
    CHECK(info.excluded_agents.empty());
    CHECK(info.excluded_agent_count == 0);
}

TEST_CASE("InventoryStore bulk limit: a device over it is left out before the row limit and the "
          "byte cap",
          "[pg][inventory][inventory_bulk_limit]") {
    INVENTORY_SHARED(store, pool);
    for (int i = 0; i < 4; ++i)
        seed_blob(pool, "small-" + std::to_string(i), "p", 2, 100 + i);
    const std::vector<std::string> smalls{"small-3/p", "small-2/p", "small-1/p", "small-0/p"};
    SECTION("rows: the newest 33 rows are one device's, the limit is 5") {
        seed_rows(pool, "heavy", kBulkRows + 1, 9000);
        InventoryQuery q;
        q.limit = 5;
        bool truncated = false;
        auto plain = store.query(q, std::nullopt, &truncated);
        REQUIRE(plain.has_value());
        CHECK(agents_in(keys_of(*plain)) == std::set<std::string>{"heavy"});
        CHECK(truncated);
        const auto read = bulk_read(store, q);
        CHECK(read.keys == smalls);
        CHECK_FALSE(read.truncated);
        CHECK_FALSE(read.info.row_limit_reached);
        CHECK(read.info.candidate_rows == 4);
        CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy"});
    }
    SECTION("bytes: one device alone holds more than the 8 MiB budget, newest") {
        for (int i = 0; i < 9; ++i)
            seed_blob(pool, "heavy", "p-" + std::to_string(i), 1024 * 1024, 9000);
        InventoryPageInfo info;
        auto plain = store.query({}, std::nullopt, nullptr, &info);
        REQUIRE(plain.has_value());
        CHECK(info.byte_capped);
        const auto read = bulk_read(store);
        CHECK(read.keys == smalls);
        CHECK_FALSE(read.truncated);
        CHECK_FALSE(read.info.byte_capped);
        CHECK(read.info.excluded_agent_count == 1);
    }
    SECTION("every device over it: an empty, complete read that still names them") {
        inventory_reset(); // drop the four small devices
        seed_rows(pool, "heavy", kBulkRows + 1, 9000);
        const auto read = bulk_read(store);
        CHECK(read.keys.empty());
        CHECK_FALSE(read.truncated);
        CHECK_FALSE(read.info.first_candidate.has_value());
        CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy"});
        CHECK(read.info.excluded_agent_count == 1);
    }
    SECTION("several devices under it can still reach the byte cap") {
        for (int i = 0; i < 9; ++i)
            seed_blob(pool, "big-" + std::to_string(i), "p", 1000 * 1000, 9000);
        const auto read = bulk_read(store);
        CHECK(read.truncated);
        CHECK(read.info.byte_capped);
        CHECK(read.info.excluded_agent_count == 0);
    }
}

TEST_CASE("InventoryStore bulk limit: it is measured over the rows the read matches",
          "[pg][inventory][inventory_bulk_limit]") {
    INVENTORY_SHARED(store, pool);
    seed_rows(pool, "typed", kBulkRows, 100);
    seed_blob(pool, "typed", "app_usage", 2 * 1024 * 1024, 100); // a typed row is never matched
    seed_rows(pool, "heavy", kBulkRows + 1, 100);

    auto read = bulk_read(store);
    CHECK(agents_in(read.keys) == std::set<std::string>{"typed"});
    CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy"});

    InventoryQuery named;
    named.agent_id = "heavy";
    read = bulk_read(store, named);
    CHECK(read.keys.empty());
    CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy"});

    named.agent_id = "typed"; // another device's excess is not reported on a named read
    read = bulk_read(store, named);
    CHECK(read.keys.size() == static_cast<std::size_t>(kBulkRows));
    CHECK(read.info.excluded_agents.empty());
    CHECK(read.info.excluded_agent_count == 0);

    InventoryQuery one_source;
    one_source.plugin = "p-100";
    read = bulk_read(store, one_source);
    CHECK(agents_in(read.keys) == std::set<std::string>{"heavy", "typed"});
    CHECK(read.info.excluded_agent_count == 0);
}

TEST_CASE("InventoryStore bulk limit: the excluded list names only devices inside the scope",
          "[pg][inventory][inventory_bulk_limit]") {
    INVENTORY_SHARED(store, pool);
    seed_rows(pool, "heavy-mine", kBulkRows + 1, 100);
    seed_rows(pool, "heavy-other", kBulkRows + 1, 100);
    seed_rows(pool, "small-mine", 1, 100);

    auto read = bulk_read(store, {}, scope_of({"heavy-mine", "small-mine"}));
    CHECK(agents_in(read.keys) == std::set<std::string>{"small-mine"});
    CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy-mine"});
    CHECK(read.info.excluded_agent_count == 1);

    read = bulk_read(store, {}, scope_of({"small-mine"}));
    CHECK(read.info.excluded_agents.empty());
    CHECK(read.info.excluded_agent_count == 0);

    read = bulk_read(store, {}, InventoryAgentScope{std::vector<std::string>{}});
    CHECK(read.keys.empty());
    CHECK(read.info.excluded_agents.empty());
    CHECK(read.info.excluded_agent_count == 0);

    read = bulk_read(store);
    CHECK(read.info.excluded_agents == std::vector<std::string>{"heavy-mine", "heavy-other"});
}

TEST_CASE("InventoryStore bulk limit: at most 100 devices are named, in byte order, with an exact "
          "count",
          "[pg][inventory][inventory_bulk_limit]") {
    INVENTORY_SHARED(store, pool);
    static_assert(yuzu::server::kMaxExcludedAgentsListed == 100);
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto res = pg::exec_params(
            lease.get(),
            "INSERT INTO inventory_store.inventory_data (agent_id, plugin, data_json, "
            "collected_at) "
            "SELECT a, 'p-' || g, '{}', 100 FROM generate_series(1, 33) AS g, "
            "(SELECT 'm-' || lpad(n::text, 3, '0') AS a FROM generate_series(1, 101) AS n "
            "UNION ALL SELECT 'B\"q' UNION ALL SELECT '_u') AS agents",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto counted = [&] {
        return metrics.counter("yuzu_inventory_bulk_read_excluded_devices_total").value();
    };
    const auto read = bulk_read(store);
    CHECK(counted() == 103.0); // every device left out, not only the 100 named
    InventoryQuery no_info;
    no_info.exclude_oversize_agents = true;
    REQUIRE(store.query(no_info, std::nullopt).has_value()); // counted without a page-info out
    CHECK(counted() == 206.0);
    CHECK(read.keys.empty());
    CHECK(read.info.excluded_agent_count == 103);
    const auto& ids = read.info.excluded_agents;
    REQUIRE(ids.size() == 100);
    CHECK(ids.front() == "B\"q");
    CHECK(ids[1] == "_u");
    CHECK(ids[2] == "m-001");
    CHECK(ids.back() == "m-098");
    CHECK(std::is_sorted(ids.begin(), ids.end()));
}
