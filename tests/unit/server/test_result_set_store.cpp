/**
 * test_result_set_store.cpp — Unit tests for the scope-walking result-set store.
 *
 * Covers: synchronous + asynchronous create, membership + lineage, alias
 * resolution, pin/unpin (+ cap), delete (pinned-rejected), quota, async
 * materialisation, touch TTL extension, and GC sweep. Migrated Postgres store
 * (ADR-0036, schema `result_set_store`). PG-gated: skips when
 * YUZU_TEST_POSTGRES_DSN is unset, fails when it is set but broken.
 *
 * No legacy-SQLite backfill test coverage: the dedicated migrate_from_sqlite
 * TEST_CASE suite was removed as part of a fresh-start-by-default policy
 * change (ADR-0009 amendment) -- no production fleet has ever run a
 * pre-Postgres build. ResultSetStore::migrate_from_sqlite() itself was
 * retired (chore/retire-migrate-from-sqlite-batch-b, #3623).
 */

#include "result_set_store.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <barrier>
#include <chrono>
#include <format>
#include <future>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own ResultSetStore against a clone of this schema.
yuzu::test::PgTestTemplate result_set_tpl{"resultset", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResultSetStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("resultset template: store failed to migrate");
}};

CreateRequest req(const std::string& owner, const std::string& name = "",
                  std::optional<std::string> parent = std::nullopt) {
    CreateRequest r;
    r.owner_principal = owner;
    r.name = name;
    r.parent_id = std::move(parent);
    r.source_kind = std::string(source_kind::kInventoryQuery);
    r.source_payload = R"({"query":"os.platform == \"windows\""})";
    return r;
}

// Run a raw SQL statement against the test database on a second connection —
// lets a test simulate TTL expiry / form a parent_id cycle that the public API
// deliberately cannot produce.
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// Scalar SELECT on a second connection — column 0, row 0, as text; "" when
// the result set is genuinely empty. Used by the gc_meta assertions below,
// where "row absent" vs. "row present with some value" is the point.
std::string query_scalar(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
    if (PQntuples(r.get()) == 0)
        return "";
    return PQgetvalue(r.get(), 0, 0);
}

// Unwrap helpers for the four type-distinguishable-error reads (ADR-0036 /
// docs/postgres-store-playbook.md "authoritative reads must be
// type-distinguishable"): every call below hits a live, healthy Postgres, so
// a DbError here is a genuine test-infrastructure failure, not an expected
// branch — REQUIRE it away loudly and hand back the plain
// optional/bool/set the pre-widening tests were written against.
std::optional<ResultSet> get_ok(ResultSetStore& s, const std::string& id) {
    auto r = s.get(id);
    REQUIRE(r.has_value());
    return *r;
}
bool contains_ok(ResultSetStore& s, const std::string& id, const std::string& device_id) {
    auto r = s.contains(id, device_id);
    REQUIRE(r.has_value());
    return *r;
}
std::optional<std::string> resolve_alias_ok(ResultSetStore& s, const std::string& owner,
                                            const std::string& name) {
    auto r = s.resolve_alias(owner, name);
    REQUIRE(r.has_value());
    return *r;
}
std::unordered_set<std::string> member_set_owned_ok(ResultSetStore& s, const std::string& id,
                                                    const std::string& owner) {
    auto r = s.member_set_owned(id, owner);
    REQUIRE(r.has_value());
    return *r->ids;
}

} // namespace

TEST_CASE("ResultSetStore: synchronous create, get, members", "[pg][result_set][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    std::vector<std::string> members = {"dev-a", "dev-b", "dev-c"};
    auto rs = store.create_materialized(req("alice", "win-fleet"), members);
    REQUIRE(rs.has_value());
    CHECK(rs->id.starts_with("rs_"));
    CHECK(rs->status == ResultSetStatus::Materialized);
    CHECK(rs->device_count == 3);
    CHECK(rs->name == "win-fleet");
    CHECK_FALSE(rs->pinned);

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->owner_principal == "alice");

    std::string cursor;
    auto devs = store.members(rs->id, "", 100, cursor);
    REQUIRE(devs.size() == 3);
    CHECK(cursor.empty());
    CHECK(contains_ok(store, rs->id, "dev-b"));
    CHECK_FALSE(contains_ok(store, rs->id, "dev-z"));
}

TEST_CASE("ResultSetStore: members_checked matches the plain wrapper on the healthy path, "
          "and fails closed (DbError) rather than silently truncating on a degraded read "
          "(#4306 finding 3)",
          "[pg][result_set][crud][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice", "win-fleet"), {"dev-a", "dev-b", "dev-c"});
    REQUIRE(rs.has_value());

    // Healthy path: members_checked() reports the exact same page as the
    // plain wrapper.
    auto checked = store.members_checked(rs->id, "", 100);
    REQUIRE(checked.has_value());
    CHECK(checked->device_ids.size() == 3);
    CHECK(checked->next_cursor.empty());

    // Same lock-timeout technique as test_approval_manager.cpp's
    // lock_timeout_ms precedent (#2786/#2456): a second raw connection holds
    // an ACCESS EXCLUSIVE table lock, and the store under test is built
    // against a short-lock_timeout_ms pool so its blocked read fails with a
    // real, deterministic SQLSTATE 55P03 rather than hanging or being
    // retried away.
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ResultSetStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_set_members IN ACCESS "
                            "EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto degraded = degraded_store.members_checked(rs->id, "", 100);
    REQUIRE_FALSE(degraded.has_value());
    CHECK(degraded.error() == ResultSetError::DbError);

    // The plain wrapper's fallback shape is unchanged: empty vector, cleared
    // cursor — never a partial/truncated-but-nonempty page.
    std::string next = "sentinel";
    auto plain = degraded_store.members(rs->id, "", 100, next);
    CHECK(plain.empty());
    CHECK(next.empty());

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    // And the fault clears: the same store reads correctly once the lock
    // releases.
    auto recovered = degraded_store.members_checked(rs->id, "", 100);
    REQUIRE(recovered.has_value());
    CHECK(recovered->device_ids.size() == 3);
}

// ── Members visibility (PR #5846 review blocker) ───────────────────────────
// The members page is a display read of per-device data: the caller's CURRENT list-read scope
// must reach the SQL before ORDER BY/LIMIT (ADR-0017 INV-3), or ids they can no longer see take
// page slots and are paged through.

TEST_CASE("build_members_page_sql: the visibility predicate precedes the keyset predicate, "
          "ORDER BY and LIMIT, and an engaged-empty scope matches nothing",
          "[result_set][members][security]") {
    SECTION("no scope: the statement is the unrestricted keyset page") {
        auto b = build_members_page_sql("rs_a", "", 10, std::nullopt);
        CHECK(b.sql == "SELECT device_id FROM result_set_store.result_set_members "
                       "WHERE result_set_id = $1 ORDER BY device_id ASC LIMIT $2::bigint");
        CHECK(b.params == std::vector<std::string>{"rs_a", "11"});
        auto c = build_members_page_sql("rs_a", "dev-5", 10, std::nullopt);
        CHECK(c.sql == "SELECT device_id FROM result_set_store.result_set_members "
                       "WHERE result_set_id = $1 AND device_id > $2 ORDER BY device_id ASC "
                       "LIMIT $3::bigint");
        CHECK(c.params == std::vector<std::string>{"rs_a", "dev-5", "11"});
    }
    SECTION("a scope is bound as one array and sits before the cursor, ORDER BY and LIMIT") {
        auto b = build_members_page_sql("rs_a", "dev-5", 10,
                                        authz::VisibleSet{std::unordered_set<std::string>{"dev-7"}});
        const auto any_at = b.sql.find("device_id = ANY($2::text[])");
        const auto cursor_at = b.sql.find("device_id > $3");
        const auto order_at = b.sql.find("ORDER BY");
        const auto limit_at = b.sql.find("LIMIT");
        REQUIRE(any_at != std::string::npos);
        REQUIRE(cursor_at != std::string::npos);
        CHECK(any_at < cursor_at);
        CHECK(cursor_at < order_at);
        CHECK(order_at < limit_at);
        // Declared outside the macro: a quoted literal inside CHECK is an MSVC preprocessor trap.
        const std::string one_id_array = "{\"dev-7\"}";
        REQUIRE(b.params.size() == 4);
        CHECK(b.params[0] == "rs_a");
        CHECK(b.params[1] == one_id_array);
        CHECK(b.params[2] == "dev-5");
        CHECK(b.params[3] == "11");
    }
    SECTION("an engaged but empty scope is 1=0, never the unrestricted read") {
        auto b = build_members_page_sql("rs_a", "", 10, authz::deny_all());
        CHECK(b.sql.find("AND 1=0") != std::string::npos);
        CHECK(b.sql.find("AND 1=0") < b.sql.find("ORDER BY"));
        CHECK(b.sql.find("ANY(") == std::string::npos);
    }
}

TEST_CASE("ResultSetStore: members_checked pushes the visible set into the SQL, so hidden ids "
          "neither appear nor consume page slots, at 1/9/10/11 visible members and page size 10 "
          "(mutation: drop the predicate and hidden ids lead the first page)",
          "[pg][result_set][members][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    for (const int visible_n : {1, 9, 10, 11}) {
        INFO("visible members: " << visible_n);
        // 15 hidden ids sort BEFORE every visible one ("aaa-..."), and a hidden id sits between
        // each pair of visible ones ("dev-NN-h"): a post-filter would hand back a first page of
        // only hidden ids, and an interleaved one would short every page.
        std::vector<std::string> all;
        std::unordered_set<std::string> visible;
        std::vector<std::string> expected;
        for (int i = 0; i < 15; ++i)
            all.push_back(std::format("aaa-{:02d}", i));
        for (int i = 0; i < visible_n; ++i) {
            const auto v = std::format("dev-{:02d}", i);
            all.push_back(v);
            all.push_back(v + "-h");
            visible.insert(v);
            expected.push_back(v);
        }
        auto rs = store.create_materialized(req("alice", std::format("set-{}", visible_n)), all);
        REQUIRE(rs.has_value());

        std::vector<std::string> seen;
        std::vector<std::size_t> page_sizes;
        std::string cursor;
        for (int guard = 0; guard < 10; ++guard) {
            auto page = store.members_checked(rs->id, cursor, 10, authz::VisibleSet{visible});
            REQUIRE(page.has_value());
            page_sizes.push_back(page->device_ids.size());
            for (const auto& id : page->device_ids)
                seen.push_back(id);
            if (page->next_cursor.empty())
                break;
            // The cursor is the last VISIBLE id of the page, so the next page resumes after it.
            CHECK(page->next_cursor == page->device_ids.back());
            cursor = page->next_cursor;
        }
        CHECK(seen == expected); // every visible id, in order, no hidden id, no duplicate
        // The first page is full whenever 10+ are visible: hidden ids took no slot.
        CHECK(page_sizes.front() == static_cast<std::size_t>(std::min(visible_n, 10)));
        CHECK(page_sizes.size() == (visible_n > 10 ? 2u : 1u)); // exactly 10 visible = one page
    }

    SECTION("an engaged-empty scope is an empty page with no cursor, not the unrestricted read") {
        auto rs = store.create_materialized(req("alice", "all-hidden"), {"d1", "d2", "d3"});
        REQUIRE(rs.has_value());
        auto none = store.members_checked(rs->id, "", 10, authz::deny_all());
        REQUIRE(none.has_value());
        CHECK(none->device_ids.empty());
        CHECK(none->next_cursor.empty());
        // Control: the default (unrestricted) read of the same set sees all three.
        auto all = store.members_checked(rs->id, "", 10);
        REQUIRE(all.has_value());
        CHECK(all->device_ids.size() == 3);
    }
    SECTION("a scope naming ids that are not members changes nothing about the members") {
        auto rs = store.create_materialized(req("alice", "partial"), {"d1", "d2", "d3"});
        REQUIRE(rs.has_value());
        auto page = store.members_checked(
            rs->id, "", 10,
            authz::VisibleSet{std::unordered_set<std::string>{"d2", "not-a-member"}});
        REQUIRE(page.has_value());
        CHECK(page->device_ids == std::vector<std::string>{"d2"});
    }
}

TEST_CASE("ResultSetStore: lineage walks parent chain root-first", "[pg][result_set][lineage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto g = store.create_materialized(req("alice", "all"), {"a", "b", "c", "d"});
    REQUIRE(g.has_value());
    auto mid = store.create_materialized(req("alice", "windows", g->id), {"a", "b"});
    REQUIRE(mid.has_value());
    auto leaf = store.create_materialized(req("alice", "suspects", mid->id), {"a"});
    REQUIRE(leaf.has_value());

    auto chain = store.lineage(leaf->id, "alice");
    REQUIRE(chain.size() == 3);
    CHECK(chain.front().name == "all");     // root first
    CHECK(chain.back().name == "suspects"); // leaf last
    CHECK(chain.front().device_count == 4);
}

TEST_CASE("ResultSetStore: lineage_checked matches the plain wrapper on the healthy path, "
          "and fails closed (DbError) on a FIRST-hop query failure rather than returning the "
          "partial chain the pre-#4306 plain lineage() used to (#4306 finding 3) -- gov-4306-S2: "
          "renamed from a prior title that claimed 'mid-walk' coverage; a table-wide lock (the "
          "fault-injection technique below) necessarily faults every hop including the first, "
          "so old and new lineage_checked() code behave IDENTICALLY here (both return empty on "
          "a first-hop failure) and this test cannot by itself distinguish them. The actual "
          "shipped semantic shift -- a failure AFTER >=1 successful hop now discards the whole "
          "accumulated chain instead of returning it partial -- has no test coverage; a genuine "
          "2nd-hop fault would need a per-row injection (e.g. Postgres row-level security), "
          "which was attempted and dropped: the shared test DSN's role is a superuser with "
          "rolbypassrls=true, so RLS policies are unconditionally bypassed on every connection "
          "these tests can construct from it, and provisioning a dedicated non-superuser role "
          "with its own credentials/pool is materially more than a contained fix-round diff",
          "[pg][result_set][lineage][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto g = store.create_materialized(req("alice", "all"), {"a", "b", "c", "d"});
    REQUIRE(g.has_value());
    auto mid = store.create_materialized(req("alice", "windows", g->id), {"a", "b"});
    REQUIRE(mid.has_value());
    auto leaf = store.create_materialized(req("alice", "suspects", mid->id), {"a"});
    REQUIRE(leaf.has_value());

    // Healthy path: lineage_checked() reports the exact same chain as the
    // plain wrapper.
    auto checked = store.lineage_checked(leaf->id, "alice");
    REQUIRE(checked.has_value());
    REQUIRE(checked->size() == 3);
    CHECK(checked->front().name == "all");
    CHECK(checked->back().name == "suspects");

    // Same lock-timeout technique as above: lock result_sets (lineage_checked
    // walks that table on every hop, including the FIRST — the leaf row
    // itself) so the very first hop of the walk fails deterministically with
    // 55P03.
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ResultSetStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto degraded = degraded_store.lineage_checked(leaf->id, "alice");
    REQUIRE_FALSE(degraded.has_value());
    CHECK(degraded.error() == ResultSetError::DbError);

    // The plain wrapper's fallback shape is unchanged in KIND (empty) at
    // THIS (first-hop) fault point specifically, since a first hop always
    // accumulates zero prior nodes either way. The documented semantic shift
    // (#4306) this general contract describes -- the pre-existing plain
    // lineage() returned whatever partial chain it had accumulated before a
    // mid-walk (2nd+ hop) failure, whereas the wrapper built on
    // lineage_checked discards it and returns EMPTY instead -- is real and
    // shipped but not distinguishable from old behavior by this particular
    // fault injection; see the TEST_CASE name for why.
    auto plain = degraded_store.lineage(leaf->id, "alice");
    CHECK(plain.empty());

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    auto recovered = degraded_store.lineage_checked(leaf->id, "alice");
    REQUIRE(recovered.has_value());
    CHECK(recovered->size() == 3);
}

TEST_CASE("ResultSetStore: alias resolution is owner-scoped", "[pg][result_set][alias]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto a = store.create_materialized(req("alice", "chrome"), {"x"});
    REQUIRE(a.has_value());
    store.create_materialized(req("bob", "chrome"), {"y"});

    auto resolved = resolve_alias_ok(store, "alice", "chrome");
    REQUIRE(resolved.has_value());
    CHECK(*resolved == a->id);
    CHECK_FALSE(resolve_alias_ok(store, "alice", "nonexistent").has_value());
    CHECK_FALSE(resolve_alias_ok(store, "carol", "chrome").has_value());
}

TEST_CASE("ResultSetStore: pin/unpin and pinned-delete rejection", "[pg][result_set][pin]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice", "pinme"), {"a"});
    REQUIRE(rs.has_value());

    auto pinned = store.pin(rs->id);
    REQUIRE(pinned.has_value());
    CHECK(pinned->pinned);
    CHECK(pinned->ttl_at == INT64_MAX);

    // Delete of a pinned set must be rejected.
    auto del = store.delete_set(rs->id);
    REQUIRE_FALSE(del.has_value());
    CHECK(del.error() == ResultSetError::Pinned);

    auto unpinned = store.unpin(rs->id);
    REQUIRE(unpinned.has_value());
    CHECK_FALSE(unpinned->pinned);
    CHECK(unpinned->ttl_at < INT64_MAX);

    // Now deletable.
    CHECK(store.delete_set(rs->id).has_value());
    CHECK_FALSE(get_ok(store, rs->id).has_value());
}

TEST_CASE("ResultSetStore: async create -> materialize", "[pg][result_set][async]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "echo-suspects");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_pending(r, "exec-123");
    REQUIRE(rs.has_value());
    CHECK(rs->status == ResultSetStatus::Pending);
    CHECK(rs->device_count == 0);

    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at = "
                       "floor(extract(epoch FROM statement_timestamp()))::bigint - 600 "
                       "WHERE id='" + rs->id + "'");
    auto pending = store.list_pending();
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].age_seconds >= 600);
    CHECK(pending[0].age_seconds < 900);
    CHECK(pending[0].source_execution_id == "exec-123");
    CHECK(pending[0].source_kind == source_kind::kEchoQuery);

    auto m = store.materialize(rs->id, {"dev-1", "dev-2"});
    REQUIRE(m.has_value());

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Materialized);
    CHECK(got->device_count == 2);
    CHECK(store.list_pending().empty());
    CHECK(contains_ok(store, rs->id, "dev-1"));
}

TEST_CASE("ResultSetStore: a failed second insert batch rolls back and can be retried",
          "[pg][result_set][bulk_insert]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    // A statement trigger observes each actual batch. nextval survives rollback,
    // so only the second batch fails and the same request can then be retried.
    exec_sql(db.dsn(), R"SQL(
        CREATE SEQUENCE batch_number;
        CREATE FUNCTION check_batch() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (SELECT count(*) FROM inserted) > 1000 THEN
                RAISE EXCEPTION 'unbounded member insert';
            END IF;
            IF nextval('batch_number') = 2 THEN
                RAISE EXCEPTION 'second batch failed';
            END IF;
            RETURN NULL;
        END $$;
        CREATE TRIGGER check_batch AFTER INSERT ON result_set_store.result_set_members
        REFERENCING NEW TABLE AS inserted FOR EACH STATEMENT EXECUTE FUNCTION check_batch();
    )SQL");

    std::vector<std::string> ids;
    for (int i = 0; i < 2001; ++i)
        ids.push_back(std::format("device-{}", i));
    ids.emplace_back("device-0");
    ids.emplace_back("");
    std::string id;
    SECTION("ordinary creation rolls back its header and every member") {
        const auto request = req("alice", "bulk");
        const auto failed = store.create_materialized(request, ids);
        REQUIRE_FALSE(failed.has_value());
        CHECK(failed.error() == ResultSetError::DbError);
        CHECK_FALSE(resolve_alias_ok(store, "alice", "bulk").has_value());
        CHECK(query_scalar(db.dsn(), "SELECT count(*) FROM result_set_store.result_set_members") ==
              "0");
        CHECK(query_scalar(db.dsn(), "SELECT last_value FROM batch_number") == "2");
        const auto retried = store.create_materialized(request, ids);
        REQUIRE(retried.has_value());
        id = retried->id;
    }
    SECTION("asynchronous fill leaves the original set pending and empty") {
        const auto pending = store.create_pending(req("alice", "bulk"), "exec-bulk");
        REQUIRE(pending.has_value());
        id = pending->id;
        const auto failed = store.materialize(id, ids, 2, 3);
        REQUIRE_FALSE(failed.has_value());
        CHECK(failed.error() == ResultSetError::DbError);
        const auto header = get_ok(store, id);
        REQUIRE(header.has_value());
        CHECK(header->status == ResultSetStatus::Pending);
        CHECK(header->device_count == 0);
        CHECK(header->agents_failed == 0);
        CHECK(header->agents_unanswered == 0);
        CHECK(query_scalar(db.dsn(), "SELECT count(*) FROM result_set_store.result_set_members") ==
              "0");
        CHECK(query_scalar(db.dsn(), "SELECT last_value FROM batch_number") == "2");
        REQUIRE(store.materialize(id, ids, 2, 3).has_value());
        const auto retried = get_ok(store, id);
        REQUIRE(retried.has_value());
        CHECK(retried->agents_failed == 2);
        CHECK(retried->agents_unanswered == 3);
    }
    const auto stored = get_ok(store, id);
    REQUIRE(stored.has_value());
    CHECK(stored->status == ResultSetStatus::Materialized);
    CHECK(stored->device_count == 2001);
    ids.pop_back(); // Remove the empty ID, keeping the duplicate.
    CHECK(member_set_owned_ok(store, id, "alice") ==
          std::unordered_set<std::string>(ids.begin(), ids.end()));
    CHECK(query_scalar(db.dsn(), "SELECT last_value FROM batch_number") == "5");
}

TEST_CASE("ResultSetStore: concurrent bulk fills publish just the winning producer's membership",
          "[pg][result_set][bulk_insert][async]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResultSetStore store(pool);
    const auto pending = store.create_pending(req("alice", "bulk"), "exec-bulk");
    REQUIRE(pending.has_value());
    std::vector<std::string> left, right;
    for (int i = 0; i < 1001; ++i) {
        left.push_back(std::format("left-{}", i));
        right.push_back(std::format("right-{}", i));
    }

    std::barrier start{2};
    auto first = std::async(std::launch::async, [&] {
        start.arrive_and_wait();
        return store.materialize(pending->id, left, 1, 2);
    });
    start.arrive_and_wait();
    const auto right_result = store.materialize(pending->id, right, 3, 4);
    const auto left_result = first.get();
    REQUIRE(left_result.has_value() != right_result.has_value());
    const auto& loser = left_result ? right_result : left_result;
    CHECK(loser.error() == ResultSetError::NotFound);
    const auto& winners = left_result ? left : right;
    CHECK(member_set_owned_ok(store, pending->id, "alice") ==
          std::unordered_set<std::string>(winners.begin(), winners.end()));
    const auto stored = get_ok(store, pending->id);
    REQUIRE(stored.has_value());
    CHECK(stored->device_count == 1001);
    CHECK(stored->agents_failed == (left_result ? 1 : 3));
    CHECK(stored->agents_unanswered == (left_result ? 2 : 4));
}

// UP-6 (2026-07-26 hardening round, S2): materialize() must dedup + drop
// empty-string device_ids exactly like insert_row_impl — pre-fix,
// device_count reflected the raw request size (over-reporting on
// duplicates) rather than the rows actually stored.
TEST_CASE("ResultSetStore: materialize dedups members and drops empty ids",
          "[pg][result_set][async][dedup]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "dedup-check");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_pending(r, "exec-dedup");
    REQUIRE(rs.has_value());

    auto m = store.materialize(rs->id, {"a", "a", ""});
    REQUIRE(m.has_value());

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->device_count == 1); // NOT 3 — deduped "a" and dropped ""
    std::string cursor;
    auto members = store.members(rs->id, "", 100, cursor);
    REQUIRE(members.size() == 1);
    CHECK(members[0] == "a");
}

// agents_failed: how many agents never matched and answered with a failure. It is persisted
// with the membership so a reader can tell "no match" from "the query failed".
TEST_CASE("ResultSetStore: materialize persists agents_failed and every read returns it",
          "[pg][result_set][async][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "partial");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_pending(r, "exec-failed");
    REQUIRE(rs.has_value());
    CHECK(rs->agents_failed == 0); // a pending set has counted nothing yet

    REQUIRE(store.materialize(rs->id, {"dev-1"}, 3).has_value());
    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->device_count == 1);
    CHECK(got->agents_failed == 3);

    // The default is no failures, and a sync set never has any.
    CreateRequest r2 = req("alice", "complete");
    r2.source_kind = std::string(source_kind::kEchoQuery);
    r2.source_payload = R"({"sql":"SELECT 1"})";
    auto rs2 = store.create_pending(r2, "exec-clean");
    REQUIRE(rs2.has_value());
    REQUIRE(store.materialize(rs2->id, {"dev-1"}).has_value());
    CHECK(get_ok(store, rs2->id)->agents_failed == 0);
    auto sync = store.create_materialized(req("alice", "sync"), {"dev-1"});
    REQUIRE(sync.has_value());
    CHECK(sync->agents_failed == 0);
}

// Migration v4 adds the column. Roll the recorded version back to 3 and drop the column, as a
// database last opened by the previous build would be, then open the store twice: the first
// open applies v4 and keeps the old row's count at 0, the second applies nothing and keeps data.
TEST_CASE("ResultSetStore: migration v4 applies on a v3 database and is a no-op on re-run",
          "[pg][result_set][migration][agents_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    std::string old_id;
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ResultSetStore store(pool);
        REQUIRE(store.is_open());
        auto rs = store.create_materialized(req("alice", "old-row"), {"dev-1", "dev-2"});
        REQUIRE(rs.has_value());
        old_id = rs->id;
    }
    exec_sql(db.dsn(), "DROP FUNCTION result_set_store.result_sets_mint_generation() CASCADE");
    exec_sql(db.dsn(), "ALTER TABLE result_set_store.result_sets DROP COLUMN agents_failed, "
                       "DROP COLUMN membership_generation");
    // A v3 database has no member triggers either: v7 must create them from nothing.
    exec_sql(db.dsn(), "DROP FUNCTION result_set_store.result_set_members_restamp() CASCADE");
    exec_sql(db.dsn(),
             "DROP FUNCTION result_set_store.result_set_members_restamp_deleted() CASCADE");
    exec_sql(db.dsn(), "UPDATE public.schema_meta SET version = 3 WHERE store = 'result_set_store'");
    REQUIRE(query_scalar(db.dsn(),
                         "SELECT count(*) FROM information_schema.columns WHERE table_schema = "
                         "'result_set_store' AND table_name = 'result_sets' AND column_name = "
                         "'agents_failed'") == "0");

    for (int open = 0; open < 2; ++open) {
        INFO("open " << open);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ResultSetStore store(pool);
        REQUIRE(store.is_open());
        auto got = get_ok(store, old_id);
        REQUIRE(got.has_value());
        CHECK(got->device_count == 2);
        CHECK(got->agents_failed == 0);
        CHECK(query_scalar(db.dsn(), "SELECT version FROM public.schema_meta WHERE store = "
                                     "'result_set_store'") == "8");
        CHECK(query_scalar(db.dsn(),
                           "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = "
                           "t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE "
                           "n.nspname = 'result_set_store' AND c.relname = 'result_set_members' "
                           "AND t.tgname LIKE 'result_set_members_restamp_%' AND "
                           "t.tgenabled = 'A'") == "4");
    }
}

// Migration v5 adds agents_unanswered. Roll the recorded version back to 4 and drop the column,
// as a database last opened by the previous build would be, then open the store twice: the first
// open applies v5 and reads the old row as complete, the second applies nothing and keeps data.
// A migration-in-substance case, so it takes the migration macro (a fresh database, skipped on
// Windows by default) rather than the pre-migrated template.
TEST_CASE("ResultSetStore: migration v5 applies on a v4 database and old rows read complete",
          "[pg][result_set][migration][agents_unanswered]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    std::string old_id;
    {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ResultSetStore store(pool);
        REQUIRE(store.is_open());
        auto rs = store.create_materialized(req("alice", "old-row"), {"dev-1", "dev-2"});
        REQUIRE(rs.has_value());
        old_id = rs->id;
    }
    exec_sql(db.dsn(), "DROP FUNCTION result_set_store.result_sets_mint_generation() CASCADE");
    exec_sql(db.dsn(), "ALTER TABLE result_set_store.result_sets DROP COLUMN agents_unanswered, "
                       "DROP COLUMN membership_generation");
    exec_sql(db.dsn(), "UPDATE public.schema_meta SET version = 4 WHERE store = 'result_set_store'");
    const std::string column_count_sql =
        "SELECT count(*) FROM information_schema.columns WHERE table_schema = "
        "'result_set_store' AND table_name = 'result_sets' AND column_name = "
        "'agents_unanswered'";
    REQUIRE(query_scalar(db.dsn(), column_count_sql) == "0");

    for (int open = 0; open < 2; ++open) {
        INFO("open " << open);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        ResultSetStore store(pool);
        REQUIRE(store.is_open());
        CHECK(query_scalar(db.dsn(), column_count_sql) == "1");
        auto got = get_ok(store, old_id);
        REQUIRE(got.has_value());
        CHECK(got->agents_unanswered == 0);
        CHECK(query_scalar(db.dsn(), "SELECT version FROM public.schema_meta WHERE store = "
                                     "'result_set_store'") == "8");
        // v7 re-ran over its own objects (this test keeps them): still four, all ALWAYS.
        CHECK(query_scalar(db.dsn(),
                           "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = "
                           "t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE "
                           "n.nspname = 'result_set_store' AND c.relname = 'result_set_members' "
                           "AND t.tgname LIKE 'result_set_members_restamp_%' AND "
                           "t.tgenabled = 'A'") == "4");
        auto owned = store.member_set_owned(old_id, "alice");
        REQUIRE(owned.has_value());
        CHECK(owned->complete);
        CHECK(owned->ids->contains("dev-1"));
        auto reread = store.member_set_owned(old_id, "alice");
        REQUIRE(reread.has_value());
        CHECK(reread->ids != owned->ids); // a membership with no generation is never cached
        CHECK(*reread->ids == *owned->ids);
    }
}

TEST_CASE("ResultSetStore: touch extends TTL", "[pg][result_set][ttl]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice"), {"a"});
    REQUIRE(rs.has_value());
    int64_t orig_ttl = rs->ttl_at;

    store.touch(rs->id);
    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->ttl_at >= orig_ttl);
    CHECK(got->last_used_at >= rs->last_used_at);
}

TEST_CASE("ResultSetStore: GC sweep removes expired unpinned sets", "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto live = store.create_materialized(req("alice", "live"), {"a"});
    auto pinned = store.create_materialized(req("alice", "kept"), {"b"});
    REQUIRE(live.has_value());
    REQUIRE(pinned.has_value());
    REQUIRE(store.pin(pinned->id).has_value());

    // No expired rows yet (default TTL is 1h in the future).
    CHECK(store.gc_sweep() == 0);
    CHECK(get_ok(store, live->id).has_value());
    CHECK(get_ok(store, pinned->id).has_value());
}

TEST_CASE("ResultSetStore: per-owner quota enforced", "[pg][result_set][quota]") {
    // The hard cap is 10k which is impractical to hit in a unit test directly,
    // so this asserts the count helper that drives the cap and a representative
    // create succeeds; the cap branch is covered by the REST-layer test.
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    for (int i = 0; i < 5; ++i)
        REQUIRE(store.create_materialized(req("alice"), {"a"}).has_value());
    CHECK(store.count_for_owner("alice") == 5);
    CHECK(store.count_for_owner("bob") == 0);
}

TEST_CASE("ResultSetStore: count_for_owner_checked fails closed (DbError) rather than "
          "reading a degraded backend as a genuinely-empty owner (#4306 finding 1)",
          "[pg][result_set][quota][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    for (int i = 0; i < 5; ++i)
        REQUIRE(store.create_materialized(req("alice"), {"a"}).has_value());

    auto checked = store.count_for_owner_checked("alice");
    REQUIRE(checked.has_value());
    CHECK(*checked == 5);

    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ResultSetStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto degraded = degraded_store.count_for_owner_checked("alice");
    REQUIRE_FALSE(degraded.has_value());
    CHECK(degraded.error() == ResultSetError::DbError);

    // The plain wrapper's fallback shape is unchanged: 0, indistinguishable
    // in KIND from a genuinely-empty owner by design (deny-or-benign wrapper)
    // — this is exactly why the two async-producer pre-dispatch call sites
    // moved to the checked method instead of relying on this fallback.
    CHECK(degraded_store.count_for_owner("alice") == 0);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    auto recovered = degraded_store.count_for_owner_checked("alice");
    REQUIRE(recovered.has_value());
    CHECK(*recovered == 5);
}

TEST_CASE("ResultSetStore: count_for_owner_checked's predicate matches insert_row_impl's "
          "authoritative in-txn recheck exactly -- an expired-but-unswept, unpinned row does "
          "NOT count against the quota (#4306 fold-in A, Gate 4 UP-6 parity)",
          "[pg][result_set][quota][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto live = store.create_materialized(req("alice", "live"), {"a"});
    REQUIRE(live.has_value());
    auto stale = store.create_materialized(req("alice", "stale"), {"b"});
    REQUIRE(stale.has_value());
    auto pinned = store.create_materialized(req("alice", "pinned-but-expired"), {"c"});
    REQUIRE(pinned.has_value());
    REQUIRE(store.pin(pinned->id).has_value());

    // Age `stale` past its TTL (unpinned -- must NOT count) and `pinned`'s
    // ttl_at too, even though it's pinned (pinned rows count regardless of
    // ttl_at, same as the authoritative check's `pinned OR ...` predicate).
    // Both created_at and ttl_at move together (same idiom as this file's
    // other TTL-expiry tests) -- the table's own CHECK (ttl_at >= created_at)
    // rejects a ttl_at-only update against a real, recent created_at.
    exec_sql(db.dsn(),
             "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2 WHERE id IN ('" +
                 stale->id + "', '" + pinned->id + "')");

    // Before this fix, the pre-check counted all 3 (no ttl/pinned filter);
    // the authoritative in-txn check in insert_row_impl would only ever have
    // counted 2 (live + pinned) -- a discrepancy that could reject a
    // dispatch the authoritative check would have allowed. Now they agree.
    auto checked = store.count_for_owner_checked("alice");
    REQUIRE(checked.has_value());
    CHECK(*checked == 2); // live + pinned-but-expired; stale excluded
}

TEST_CASE("ResultSetStore: list_by_owner_checked matches the plain wrapper on the healthy "
          "path, and fails closed (DbError) rather than reading a degraded backend as an "
          "empty list (#4306 finding 3 / #4307 finding 2)",
          "[pg][result_set][crud][4306]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    REQUIRE(store.create_materialized(req("alice", "a1"), {"a"}).has_value());
    REQUIRE(store.create_materialized(req("alice", "a2"), {"b"}).has_value());

    std::string next;
    auto checked = store.list_by_owner_checked("alice", "", 50);
    REQUIRE(checked.has_value());
    CHECK(checked->sets.size() == 2);
    CHECK(checked->next_cursor.empty());

    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ResultSetStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto degraded = degraded_store.list_by_owner_checked("alice", "", 50);
    REQUIRE_FALSE(degraded.has_value());
    CHECK(degraded.error() == ResultSetError::DbError);

    std::string plain_next = "sentinel";
    auto plain = degraded_store.list_by_owner("alice", "", 50, plain_next);
    CHECK(plain.empty());
    CHECK(plain_next.empty());

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    auto recovered = degraded_store.list_by_owner_checked("alice", "", 50);
    REQUIRE(recovered.has_value());
    CHECK(recovered->sets.size() == 2);
}

TEST_CASE("ResultSetStore: GC sweep deletes expired unpinned rows and returns the count",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto expired = store.create_materialized(req("alice", "stale"), {"a", "b"});
    auto pinned = store.create_materialized(req("alice", "kept"), {"c"});
    auto live = store.create_materialized(req("alice", "fresh"), {"d"});
    REQUIRE(expired.has_value());
    REQUIRE(pinned.has_value());
    REQUIRE(live.has_value());
    REQUIRE(store.pin(pinned->id).has_value());

    // Force the unpinned row's TTL into the past; pinned keeps INT64_MAX, live
    // stays an hour out. Only `expired` should be swept (exercises the actual
    // DELETE branch the prior GC test never hit — review finding O/D).
    // created_at must stay <= ttl_at (schema CHECK), so age the row wholesale.
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2 WHERE "
                       "id = '" +
                          expired->id + "';");

    int swept = store.gc_sweep();
    CHECK(swept == 1);
    CHECK_FALSE(get_ok(store, expired->id).has_value());
    CHECK(get_ok(store, pinned->id).has_value());
    CHECK(get_ok(store, live->id).has_value());
    CHECK_FALSE(contains_ok(store, expired->id, "a")); // members cascade-deleted
}

TEST_CASE("ResultSetStore: per-set member cap is enforced", "[pg][result_set][cap]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    std::vector<std::string> members;
    members.reserve(ResultSetStore::kMaxMembersPerSet + 1);
    for (int i = 0; i <= ResultSetStore::kMaxMembersPerSet; ++i)
        members.push_back("dev-" + std::to_string(i));

    auto rs = store.create_materialized(req("alice", "toobig"), members);
    REQUIRE_FALSE(rs.has_value());
    CHECK(rs.error() == ResultSetError::TooManyMembers);
}

TEST_CASE("ResultSetStore: device_count reflects distinct members", "[pg][result_set][dedup]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice", "dups"), {"a", "a", "b", "b", "b", "c"});
    REQUIRE(rs.has_value());
    CHECK(rs->device_count == 3); // ON CONFLICT DO NOTHING dedups; the count must agree (L)
    std::string cursor;
    CHECK(store.members(rs->id, "", 100, cursor).size() == 3);
}

TEST_CASE("ResultSetStore: member_set_owned is owner-scoped", "[pg][result_set][owner]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice", "set"), {"a", "b", "c"});
    REQUIRE(rs.has_value());

    auto owned = member_set_owned_ok(store, rs->id, "alice");
    CHECK(owned.size() == 3);
    CHECK(owned.contains("b"));
    // #4981 PR-1 (Finding A/A1): a non-owner now gets a typed NotOwner error —
    // NOT a successful empty membership (the pre-#4981 authorization gate for
    // B1 collapsed "not owned" into "empty", which is exactly the shape the
    // Finding A TOCTOU bug exploited).
    auto bob_result = store.member_set_owned(rs->id, "bob");
    REQUIRE_FALSE(bob_result.has_value());
    CHECK(bob_result.error() == ResultSetError::NotOwner);
}

TEST_CASE("ResultSetStore: cached membership is bounded by bytes and held snapshots survive eviction",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool, 8192};
    REQUIRE(store.is_open());

    // Five long IDs fit comfortably; ten exceed the budget even before node overhead.
    std::vector<std::string> ids;
    for (char c = 'a'; c <= 'j'; ++c)
        ids.emplace_back(1000, c);
    const std::vector<std::string> first_ids(ids.begin(), ids.begin() + 5);
    const std::vector<std::string> second_ids(ids.begin() + 5, ids.end());
    auto first = store.create_materialized(req("alice"), first_ids);
    auto second = store.create_materialized(req("alice"), second_ids);
    auto large = store.create_materialized(req("alice"), ids);
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE(large.has_value());

    auto read = [&](const std::string& id) {
        auto result = store.member_set_owned(id, "alice");
        REQUIRE(result.has_value());
        return result->ids;
    };
    auto initial = read(first->id);
    REQUIRE(read(first->id) == initial);
    auto next = read(second->id);
    REQUIRE(read(second->id) == next);
    auto reloaded = read(first->id);
    CHECK(reloaded != initial);
    CHECK(*initial == *reloaded);
    CHECK(initial->size() == first_ids.size());
    CHECK(initial->contains(first_ids.front()));

    auto oversized = read(large->id);
    CHECK(oversized->size() == ids.size());
    CHECK(read(large->id) != oversized);
}

TEST_CASE("ResultSetStore: a promoted primary can materialize the same pending ID differently",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    auto rs = store.create_pending(req("alice"), "exec-1");
    REQUIRE(rs.has_value());
    REQUIRE(store.materialize(rs->id, {"previous-device"}).has_value());
    auto old = store.member_set_owned(rs->id, "alice");
    REQUIRE(old.has_value());
    REQUIRE(old->ids->contains("previous-device"));

    // Stand in for the standby's state immediately before promotion: it received the
    // pending row but not the first materialization. Core still holds its warm cache.
    const auto id = "'" + rs->id + "'";
    exec_sql(db.dsn(),
             "BEGIN; DELETE FROM result_set_store.result_set_members WHERE result_set_id = " +
                 id + "; UPDATE result_set_store.result_sets SET status = 'pending', "
                      "device_count = 0, membership_generation = NULL WHERE id = " +
                 id + "; COMMIT");
    SECTION("a current writer commits a new membership generation") {
        REQUIRE(store.materialize(rs->id, {"replacement-device"}).has_value());
        auto fresh = store.member_set_owned(rs->id, "alice");
        REQUIRE(fresh.has_value());
        REQUIRE(fresh->ids->size() == 1);
        CHECK(fresh->ids->contains("replacement-device"));
        auto reread = store.member_set_owned(rs->id, "alice");
        REQUIRE(reread.has_value());
        CHECK(reread->ids == fresh->ids);
    }
    SECTION("an out-of-band fill that stamps no generation is read uncached") {
        exec_sql(db.dsn(),
                 "BEGIN; INSERT INTO result_set_store.result_set_members (result_set_id, device_id) "
                 "VALUES (" + id + ", 'unstamped-device'); UPDATE result_set_store.result_sets "
                 "SET status = 'materialized', device_count = 1 WHERE id = " + id + "; COMMIT");
        auto fresh = store.member_set_owned(rs->id, "alice");
        REQUIRE(fresh.has_value());
        REQUIRE(fresh->ids->size() == 1);
        CHECK(fresh->ids->contains("unstamped-device"));
        auto reread = store.member_set_owned(rs->id, "alice");
        REQUIRE(reread.has_value());
        CHECK(reread->ids != fresh->ids);
        CHECK(*reread->ids == *fresh->ids);
    }
}

TEST_CASE("ResultSetStore: a warmed membership rechecks owner and unswept expiry",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    auto rs = store.create_materialized(req("alice"), {"device-1"});
    REQUIRE(rs.has_value());
    REQUIRE(store.member_set_owned(rs->id, "alice").has_value());

    auto foreign = store.member_set_owned(rs->id, "bob");
    REQUIRE_FALSE(foreign.has_value());
    CHECK(foreign.error() == ResultSetError::NotOwner);
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2 "
                       "WHERE id = '" + rs->id + "'");
    auto expired = store.member_set_owned(rs->id, "alice");
    REQUIRE_FALSE(expired.has_value());
    CHECK(expired.error() == ResultSetError::NotFound);
}

namespace {
std::string generation_of(const std::string& dsn, const std::string& id) {
    return query_scalar(dsn, "SELECT coalesce(membership_generation::text, '') FROM "
                             "result_set_store.result_sets WHERE id = '" + id + "'");
}
} // namespace

TEST_CASE("ResultSetStore: an out-of-band member write re-stamps the generation and is seen "
          "by a warm replica",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore warm{pool};
    REQUIRE(warm.is_open());
    auto rs = warm.create_materialized(req("alice"), {"dev-1", "dev-2"});
    REQUIRE(rs.has_value());
    const auto first = warm.member_set_owned(rs->id, "alice");
    REQUIRE(first.has_value());
    REQUIRE(warm.member_set_owned(rs->id, "alice")->ids == first->ids); // cached
    const auto before = generation_of(db.dsn(), rs->id);
    REQUIRE_FALSE(before.empty());
    const std::string id = "'" + rs->id + "'";

    std::unordered_set<std::string> expected;
    SECTION("INSERT") {
        exec_sql(db.dsn(), "INSERT INTO result_set_store.result_set_members VALUES (" + id +
                               ", 'dev-3')");
        expected = {"dev-1", "dev-2", "dev-3"};
    }
    SECTION("UPDATE") {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_set_members SET device_id = 'dev-9' "
                           "WHERE result_set_id = " + id + " AND device_id = 'dev-1'");
        expected = {"dev-9", "dev-2"};
    }
    SECTION("DELETE") {
        exec_sql(db.dsn(), "DELETE FROM result_set_store.result_set_members WHERE "
                           "result_set_id = " + id + " AND device_id = 'dev-1'");
        expected = {"dev-2"};
    }
    SECTION("a DELETE issued from inside another trigger") {
        exec_sql(db.dsn(),
                 "CREATE TABLE public.yuzu_test_nested (x int); "
                 "CREATE FUNCTION public.yuzu_test_nested_f() RETURNS trigger LANGUAGE plpgsql "
                 "AS $$ BEGIN DELETE FROM result_set_store.result_set_members WHERE "
                 "result_set_id = " + id + " AND device_id = 'dev-1'; RETURN NULL; END $$; "
                 "CREATE TRIGGER yuzu_test_nested_t AFTER INSERT ON public.yuzu_test_nested "
                 "FOR EACH ROW EXECUTE FUNCTION public.yuzu_test_nested_f(); "
                 "INSERT INTO public.yuzu_test_nested VALUES (1)");
        expected = {"dev-2"};
    }
    SECTION("a DELETE after a deleting savepoint was rolled back, in one transaction") {
        // The once-per-transaction marker rolls back with the savepoint, so the later DELETE
        // still re-stamps.
        exec_sql(db.dsn(), "BEGIN; SAVEPOINT s; DELETE FROM result_set_store.result_set_members "
                           "WHERE result_set_id = " + id + " AND device_id = 'dev-2'; "
                           "ROLLBACK TO SAVEPOINT s; DELETE FROM "
                           "result_set_store.result_set_members WHERE result_set_id = " + id +
                               " AND device_id = 'dev-1'; COMMIT");
        expected = {"dev-2"};
    }
    SECTION("TRUNCATE") {
        exec_sql(db.dsn(), "TRUNCATE result_set_store.result_set_members");
        expected = {};
    }
    SECTION("a bulk multi-row INSERT in one transaction") {
        exec_sql(db.dsn(), "BEGIN; INSERT INTO result_set_store.result_set_members "
                           "SELECT " + id + ", 'bulk-' || g FROM generate_series(1, 5000) g; "
                           "COMMIT");
        expected = {"dev-1", "dev-2"};
        for (int i = 1; i <= 5000; ++i)
            expected.insert(std::format("bulk-{}", i));
    }
    CHECK(generation_of(db.dsn(), rs->id) != before);
    auto after = warm.member_set_owned(rs->id, "alice");
    REQUIRE(after.has_value());
    CHECK(after->ids != first->ids);
    CHECK(*after->ids == expected);
    ResultSetStore cold{pool};
    auto cold_read = cold.member_set_owned(rs->id, "alice");
    REQUIRE(cold_read.has_value());
    CHECK(*cold_read->ids == *after->ids); // warm and cold replicas agree
}

TEST_CASE("ResultSetStore: the product writers' cascades do not re-stamp other sets",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    auto doomed = store.create_materialized(req("alice"), {"dev-1"});
    auto kept = store.create_materialized(req("alice"), {"dev-2"});
    auto other = store.create_materialized(req("alice"), {"dev-3"});
    REQUIRE(doomed.has_value());
    REQUIRE(kept.has_value());
    REQUIRE(other.has_value());
    REQUIRE(store.member_set_owned(doomed->id, "alice").has_value());
    const auto kept_generation = generation_of(db.dsn(), kept->id);
    const auto other_generation = generation_of(db.dsn(), other->id);

    SECTION("delete_set cascades") {
        REQUIRE(store.delete_set(doomed->id).has_value());
    }
    SECTION("an out-of-band header delete cascades") {
        exec_sql(db.dsn(), "DELETE FROM result_set_store.result_sets WHERE id = '" + doomed->id +
                               "'");
    }
    CHECK(generation_of(db.dsn(), kept->id) == kept_generation);
    auto gone = store.member_set_owned(doomed->id, "alice");
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error() == ResultSetError::NotFound);
    CHECK(member_set_owned_ok(store, kept->id, "alice") ==
          std::unordered_set<std::string>{"dev-2"});

    // An out-of-band member delete re-stamps only the sets it touched.
    exec_sql(db.dsn(), "DELETE FROM result_set_store.result_set_members WHERE device_id = "
                       "'no-such-device'");
    CHECK(generation_of(db.dsn(), kept->id) == kept_generation);
    exec_sql(db.dsn(), "DELETE FROM result_set_store.result_set_members WHERE device_id = "
                       "'dev-2'");
    CHECK(generation_of(db.dsn(), kept->id) != kept_generation);
    CHECK(generation_of(db.dsn(), other->id) == other_generation); // an independent set
}

bool role_is_superuser(const std::string& dsn) {
    return query_scalar(dsn, "SELECT rolsuper::text FROM pg_roles WHERE rolname = current_user") ==
           "true";
}

// The cascade from gc_sweep's header delete must not depend on temporary-file space: a DELETE
// transition table would capture every cascaded member row and fail the sweep, every pass, under
// a temp_file_limit (and an AFTER row trigger would queue an in-memory event per row).
// Setting temp_file_limit needs a superuser, so the case skips otherwise.
TEST_CASE("ResultSetStore: a GC sweep cascading many member rows succeeds under a small "
          "temp_file_limit",
          "[pg][result_set][gc][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    if (!role_is_superuser(db.dsn()))
        SKIP("temp_file_limit needs a superuser test role");
    // Seed without the limits (the bulk INSERT's own re-stamp needs temp space), then apply session limits to both connections in
    // the pool used for the sweep. Closing the pool releases those settings.
    std::string live_id;
    {
        PgPool seed_pool{{.conninfo = db.dsn(), .size = 1}};
        ResultSetStore seed{seed_pool};
        REQUIRE(seed.is_open());
        auto live = seed.create_materialized(req("alice", "fresh-tfl"), {"y"});
        REQUIRE(live.has_value());
        live_id = live->id;
    }
    exec_sql(db.dsn(), "INSERT INTO result_set_store.result_sets "
                       "(id, owner_principal, created_at, ttl_at, last_used_at, source_kind, "
                       "source_payload, membership_generation) "
                       "SELECT 'rs_tflbulk' || g, 'alice', 1, 2, 1, 'manual_curate', '{}', "
                       "gen_random_uuid() FROM generate_series(1, 4) AS g; "
                       "INSERT INTO result_set_store.result_set_members "
                       "SELECT 'rs_tflbulk' || g, 'dev-' || d FROM generate_series(1, 4) AS g, "
                       "generate_series(1, 10000) AS d");
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        // Hold both leases at once so each of the pool's two connections is checked.
        auto a = pool.acquire();
        auto b = pool.acquire();
        REQUIRE(a);
        REQUIRE(b);
        for (PGconn* conn : {a.get(), b.get()}) {
            REQUIRE(PgResult{PQexec(conn, "SET temp_file_limit = '64kB'")}.ok());
            REQUIRE(PgResult{PQexec(conn, "SET work_mem = '64kB'")}.ok());
            PgResult r{PQexec(conn, "SELECT current_setting('temp_file_limit'), "
                                    "current_setting('work_mem')")};
            REQUIRE(PQresultStatus(r.get()) == PGRES_TUPLES_OK);
            CHECK(std::string{PQgetvalue(r.get(), 0, 0)} == "64kB");
            CHECK(std::string{PQgetvalue(r.get(), 0, 1)} == "64kB");
        }
    }
    ResultSetStore store{pool};
    REQUIRE(store.is_open());
    CHECK(store.gc_sweep() == 4);
    CHECK(query_scalar(db.dsn(), "SELECT count(*) FROM result_set_store.result_set_members "
                                 "WHERE result_set_id LIKE 'rs_tflbulk%'") == "0");
    CHECK(member_set_owned_ok(store, live_id, "alice") == std::unordered_set<std::string>{"y"});
}

TEST_CASE("ResultSetStore: a header restore receives a fresh membership generation",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store(pool);
    REQUIRE(store.membership_cache_enabled());
    const auto set = store.create_materialized(req("alice"), {"dev-1"});
    REQUIRE(set.has_value());
    const std::string by_id = " WHERE id='" + set->id + "'";
    const std::string read =
        "SELECT membership_generation::text FROM result_set_store.result_sets" + by_id;
    const auto original = query_scalar(db.dsn(), read);
    REQUIRE_FALSE(original.empty());

    SECTION("a header update with the saved generation") {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET membership_generation='" +
                               original + "'" + by_id);
        CHECK(query_scalar(db.dsn(), read) != original);
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET membership_generation=NULL" + by_id);
        CHECK(query_scalar(db.dsn(), "SELECT membership_generation IS NULL "
                                     "FROM result_set_store.result_sets" + by_id) == "t");
    }

    SECTION("restoring only the saved header invalidates warmed membership") {
        REQUIRE(member_set_owned_ok(store, set->id, "alice") ==
                std::unordered_set<std::string>{"dev-1"});
        exec_sql(db.dsn(), "BEGIN; CREATE TEMP TABLE saved_header ON COMMIT DROP AS "
                           "SELECT * FROM result_set_store.result_sets" + by_id +
                           "; DELETE FROM result_set_store.result_sets" + by_id +
                           "; INSERT INTO result_set_store.result_sets SELECT * FROM saved_header; COMMIT");
        CHECK(query_scalar(db.dsn(), read) != original);
        CHECK(member_set_owned_ok(store, set->id, "alice").empty());
    }
}

// The constructor verifies the member and header triggers. A store opened while one is disabled, or demoted to
// ENABLE ORIGIN (what pg_restore's DISABLE/ENABLE TRIGGER ALL leaves), or missing, or bound to an
// altered function, retains nothing; restoring the trigger definitions lets the next opened store cache again.
TEST_CASE("ResultSetStore: a store opened without the re-stamp triggers in force serves "
          "membership uncached",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    std::string id;
    {
        ResultSetStore setup{pool};
        auto rs = setup.create_materialized(req("alice"), {"dev-1", "dev-2"});
        REQUIRE(rs.has_value());
        id = rs->id;
    }
    const auto cached = [&](ResultSetStore& s) {
        auto a = s.member_set_owned(id, "alice");
        auto b = s.member_set_owned(id, "alice");
        REQUIRE(a.has_value());
        REQUIRE(b.has_value());
        CHECK(*a->ids == *b->ids);
        return a->ids == b->ids;
    };
    const std::string always =
        "ALTER TABLE result_set_store.result_set_members ENABLE ALWAYS TRIGGER ";
    std::string repair;
    SECTION("the header generation UPDATE trigger is disabled") {
        exec_sql(db.dsn(), "ALTER TABLE result_set_store.result_sets DISABLE TRIGGER "
                           "result_sets_generation_upd");
        repair = "ALTER TABLE result_set_store.result_sets ENABLE ALWAYS TRIGGER result_sets_generation_upd";
    }
    SECTION("a disabled DELETE trigger") {
        exec_sql(db.dsn(), "ALTER TABLE result_set_store.result_set_members DISABLE TRIGGER "
                           "result_set_members_restamp_del");
        repair = always + "result_set_members_restamp_del";
    }
    SECTION("all triggers left ENABLE ORIGIN") {
        exec_sql(db.dsn(), "ALTER TABLE result_set_store.result_set_members DISABLE TRIGGER ALL; "
                           "ALTER TABLE result_set_store.result_set_members ENABLE TRIGGER ALL");
        repair = always + "result_set_members_restamp_ins; " + always +
                 "result_set_members_restamp_upd; " + always + "result_set_members_restamp_del; " +
                 always + "result_set_members_restamp_trunc";
    }
    SECTION("a dropped TRUNCATE trigger") {
        exec_sql(db.dsn(), "DROP TRIGGER result_set_members_restamp_trunc ON "
                           "result_set_store.result_set_members");
        repair = "CREATE TRIGGER result_set_members_restamp_trunc AFTER TRUNCATE ON "
                 "result_set_store.result_set_members FOR EACH STATEMENT EXECUTE FUNCTION "
                 "result_set_store.result_set_members_restamp(); " +
                 always + "result_set_members_restamp_trunc";
    }
    SECTION("a conditional INSERT trigger") {
        exec_sql(db.dsn(), "DROP TRIGGER result_set_members_restamp_ins ON "
                           "result_set_store.result_set_members; "
                           "CREATE TRIGGER result_set_members_restamp_ins AFTER INSERT ON "
                           "result_set_store.result_set_members REFERENCING NEW TABLE AS added "
                           "FOR EACH STATEMENT WHEN (false) EXECUTE FUNCTION "
                           "result_set_store.result_set_members_restamp(); " +
                               always + "result_set_members_restamp_ins");
        repair = "UPDATE public.schema_meta SET version = 6 WHERE store = 'result_set_store'";
    }
    SECTION("an UPDATE trigger with different transition names") {
        exec_sql(db.dsn(), "DROP TRIGGER result_set_members_restamp_upd ON "
                           "result_set_store.result_set_members; "
                           "CREATE TRIGGER result_set_members_restamp_upd AFTER UPDATE ON "
                           "result_set_store.result_set_members "
                           "REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows "
                           "FOR EACH STATEMENT EXECUTE FUNCTION "
                           "result_set_store.result_set_members_restamp(); " +
                               always + "result_set_members_restamp_upd");
        repair = "UPDATE public.schema_meta SET version = 6 WHERE store = 'result_set_store'";
    }
    SECTION("a DELETE trigger recreated with a WHEN clause that never fires") {
        exec_sql(db.dsn(), "DROP TRIGGER result_set_members_restamp_del ON "
                           "result_set_store.result_set_members; "
                           "CREATE TRIGGER result_set_members_restamp_del BEFORE DELETE ON "
                           "result_set_store.result_set_members FOR EACH ROW WHEN (false) "
                           "EXECUTE FUNCTION "
                           "result_set_store.result_set_members_restamp_deleted(); " +
                               always + "result_set_members_restamp_del");
        // Re-running v7 at the next open recreates the trigger.
        repair = "UPDATE public.schema_meta SET version = 6 WHERE store = 'result_set_store'";
    }
    SECTION("a DELETE function without its pinned search_path") {
        exec_sql(db.dsn(), "ALTER FUNCTION result_set_store.result_set_members_restamp_deleted() "
                           "RESET search_path");
        repair = "ALTER FUNCTION result_set_store.result_set_members_restamp_deleted() "
                 "SET search_path = pg_catalog, pg_temp";
    }
    SECTION("a SECURITY DEFINER DELETE function") {
        exec_sql(db.dsn(), "ALTER FUNCTION result_set_store.result_set_members_restamp_deleted() "
                           "SECURITY DEFINER");
        repair = "ALTER FUNCTION result_set_store.result_set_members_restamp_deleted() "
                 "SECURITY INVOKER";
    }
    SECTION("an altered DELETE function") {
        exec_sql(db.dsn(), "CREATE OR REPLACE FUNCTION "
                           "result_set_store.result_set_members_restamp_deleted() RETURNS trigger "
                           "LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS "
                           "$$ BEGIN RETURN NULL; END $$");
        // Re-running v7 at the next open restores the body.
        repair = "UPDATE public.schema_meta SET version = 6 WHERE store = 'result_set_store'";
    }
    {
        ResultSetStore degraded{pool};
        REQUIRE(degraded.is_open());
        CHECK_FALSE(degraded.membership_cache_enabled());
        CHECK_FALSE(cached(degraded));
    }
    exec_sql(db.dsn(), repair);
    ResultSetStore repaired{pool};
    REQUIRE(repaired.is_open());
    CHECK(repaired.membership_cache_enabled());
    CHECK(cached(repaired));
}

// SG8-1: a member write the trigger sees on a PENDING set (no generation yet) must be ordered
// against the materialize fill. The re-stamp locks the header whatever its generation, so the
// fill's stamping UPDATE waits for the out-of-band transaction to commit and its generation
// covers that write. Without the lock the fill commits first, a reader caches its generation
// without the write, and a warm replica then disagrees with a cold one.
TEST_CASE("ResultSetStore: an out-of-band member write on a pending set is ordered against the "
          "fill",
          "[pg][result_set][member_cache][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ResultSetStore warm{pool};
    REQUIRE(warm.is_open());
    auto rs = warm.create_pending(req("alice"), "exec-race");
    REQUIRE(rs.has_value());
    const std::string id = "'" + rs->id + "'";

    std::string write;
    std::unordered_set<std::string> expected;
    SECTION("INSERT") {
        write = "INSERT INTO result_set_store.result_set_members VALUES (" + id + ", 'oob-dev')";
        expected = {"dev-1", "oob-dev"};
    }
    SECTION("UPDATE") {
        exec_sql(db.dsn(), "INSERT INTO result_set_store.result_set_members VALUES (" + id +
                               ", 'oob-dev')");
        write = "UPDATE result_set_store.result_set_members SET device_id = 'oob-dev-2' "
                "WHERE result_set_id = " + id + " AND device_id = 'oob-dev'";
        expected = {"dev-1", "oob-dev-2"};
    }
    SECTION("DELETE") {
        exec_sql(db.dsn(), "INSERT INTO result_set_store.result_set_members VALUES (" + id +
                               ", 'oob-dev')");
        write = "DELETE FROM result_set_store.result_set_members WHERE result_set_id = " + id +
                " AND device_id = 'oob-dev'";
        expected = {"dev-1"};
    }

    PgConn oob{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(oob.get()) == CONNECTION_OK);
    // Opened before the fill starts, so nothing between the thread's start and its join can
    // throw (a REQUIRE there would destroy a joinable thread). jthread joins on unwind anyway; a
    // blocked fill is bounded by the pool's lock_timeout.
    PgConn probe{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(probe.get()) == CONNECTION_OK);
    {
        PgResult r{PQexec(oob.get(), ("BEGIN; " + write).c_str())};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
    }
    std::atomic<bool> filled{false};
    bool fill_ok = false;
    std::jthread fill([&] {
        fill_ok = warm.materialize(rs->id, {"dev-1"}).has_value();
        filled = true;
    });
    // Wait until the fill is blocked on a lock (the fix) or has finished (the defect).
    bool fill_waited = false;
    for (int i = 0; i < 500 && !filled; ++i) {
        PgResult waiting{PQexec(probe.get(),
                                "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                                "current_database() AND wait_event_type = 'Lock'")};
        if (waiting.status() == PGRES_TUPLES_OK && PQntuples(waiting.get()) == 1 &&
            std::string_view(PQgetvalue(waiting.get(), 0, 0)) != "0") {
            fill_waited = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    // A reader between the fill and the out-of-band commit.
    auto mid = warm.member_set_owned(rs->id, "alice");
    {
        PgResult r{PQexec(oob.get(), "COMMIT")};
        INFO(PQresultErrorMessage(r.get()));
        CHECK(r.ok());
    }
    fill.join();
    REQUIRE(fill_ok);
    CHECK(fill_waited);
    if (!mid.has_value())
        CHECK(mid.error() == ResultSetError::NotReady); // the fill had not committed yet
    auto after = warm.member_set_owned(rs->id, "alice");
    REQUIRE(after.has_value());
    CHECK(*after->ids == expected);
    ResultSetStore cold{pool};
    auto cold_read = cold.member_set_owned(rs->id, "alice");
    REQUIRE(cold_read.has_value());
    CHECK(*cold_read->ids == *after->ids); // warm and cold replicas agree
}

TEST_CASE("ResultSetStore: a materialize fill and a pending set stamp as the writer decides",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    auto rs = store.create_pending(req("alice"), "exec-1");
    REQUIRE(rs.has_value());
    CHECK(generation_of(db.dsn(), rs->id).empty()); // a pending set carries none
    REQUIRE(store.materialize(rs->id, {"dev-1"}).has_value());
    CHECK_FALSE(generation_of(db.dsn(), rs->id).empty());
    auto empty = store.create_materialized(req("alice"), {});
    REQUIRE(empty.has_value());
    CHECK_FALSE(generation_of(db.dsn(), empty->id).empty()); // stamped with no member rows
    auto first = store.member_set_owned(empty->id, "alice");
    REQUIRE(first.has_value());
    CHECK(first->ids->empty());
    CHECK(store.member_set_owned(empty->id, "alice")->ids == first->ids);
}

TEST_CASE("ResultSetStore: PostgreSQL authors TTLs and alternating sweepers recover a skewed anchor",
          "[pg][result_set][member_cache][clock_skew]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore first{pool};
    ResultSetStore second{pool};
    const auto db_now = [&] {
        return std::stoll(query_scalar(db.dsn(),
            "SELECT floor(extract(epoch FROM statement_timestamp()))::bigint"));
    };
    const auto before = db_now();
    auto old = first.create_materialized(req("alice"), {"dev-1"});
    auto live = second.create_materialized(req("alice"), {"dev-2"});
    REQUIRE(old.has_value());
    REQUIRE(live.has_value());
    CHECK(old->created_at >= before);
    CHECK(old->created_at <= db_now());
    CHECK(old->ttl_at == old->created_at + ResultSetStore::kDefaultTtlSeconds);
    REQUIRE(first.member_set_owned(old->id, "alice").has_value());
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at=1, last_used_at=1, ttl_at=2 "
                       "WHERE id='" + old->id + "'");
    for (auto* replica : {&first, &second}) {
        replica->touch(old->id);
        const auto expired = replica->member_set_owned(old->id, "alice");
        REQUIRE_FALSE(expired.has_value());
        CHECK(expired.error() == ResultSetError::NotFound);
        REQUIRE(replica->count_for_owner_checked("alice").value() == 1);
    }
    // A persisted reading from a fast former leader is an anomaly on the first pass.
    exec_sql(db.dsn(), "INSERT INTO result_set_store.gc_meta(key,value) "
                       "VALUES ('last_pass_now','" + std::to_string(db_now() + 172800) +
                       "') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value");
    REQUIRE(first.gc_sweep() == 0);
    REQUIRE(second.gc_sweep() == 1);
    REQUIRE(first.gc_sweep() == 0);
    CHECK_FALSE(get_ok(first, old->id).has_value());
    REQUIRE(get_ok(second, live->id).has_value());
    second.touch(live->id);
    const auto touched = get_ok(first, live->id);
    REQUIRE(touched.has_value());
    CHECK(touched->last_used_at >= before);
    CHECK(touched->last_used_at <= db_now());
    CHECK(touched->ttl_at == touched->last_used_at + ResultSetStore::kDefaultTtlSeconds);
    REQUIRE(first.pin(live->id).has_value());
    const auto unpinned = second.unpin(live->id);
    REQUIRE(unpinned.has_value());
    CHECK(unpinned->ttl_at >= before + ResultSetStore::kDefaultTtlSeconds);
    CHECK(unpinned->ttl_at <= db_now() + ResultSetStore::kDefaultTtlSeconds);
}

TEST_CASE("ResultSetStore: GC drains past an older locked row and revisits it after release",
          "[pg][result_set][gc][concurrent_keep]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    ResultSetStore store{pool};
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(PgResult{PQexec(lease.get(), "SET lock_timeout = '2s'")}.ok());
    }
    auto candidate = store.create_materialized(req("alice"), {"a"});
    auto other = store.create_materialized(req("alice"), {"b"});
    REQUIRE(candidate.has_value());
    REQUIRE(other.has_value());
    REQUIRE(store.create_materialized(req("alice"), {"live"}).has_value());
    const std::string where = " WHERE id='" + candidate->id + "'";
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at=1, ttl_at=2" + where);
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at=1, ttl_at=3 WHERE id='" +
                       other->id + "'");
    PgConn writer{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(writer.get()) == CONNECTION_OK);
    bool rollback = false;
    std::string update;
    SECTION("pin commits") { update = "pinned=true, ttl_at=9223372036854775807"; }
    SECTION("TTL extension commits") {
        update = "ttl_at=floor(extract(epoch FROM statement_timestamp()))::bigint+3600";
    }
    SECTION("pin rolls back") {
        update = "pinned=true, ttl_at=9223372036854775807";
        rollback = true;
    }
    PgResult locked{PQexec(writer.get(), ("BEGIN; UPDATE result_set_store.result_sets SET " +
                                          update + where).c_str())};
    REQUIRE(locked.ok());
    CHECK(store.gc_sweep() == 1);
    CHECK_FALSE(get_ok(store, other->id).has_value());
    CHECK(get_ok(store, candidate->id).has_value());
    REQUIRE(PgResult{PQexec(writer.get(), rollback ? "ROLLBACK" : "COMMIT")}.ok());
    CHECK(store.gc_sweep() == (rollback ? 1 : 0));
    CHECK(store.member_set_owned(candidate->id, "alice").has_value() == !rollback);
}

TEST_CASE("ResultSetStore: quota preflight and admission both use PostgreSQL expiry",
          "[pg][result_set][clock_skew]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    exec_sql(db.dsn(), "INSERT INTO result_set_store.result_sets "
                       "(id, owner_principal, created_at, ttl_at, last_used_at, source_kind, "
                       "source_payload) SELECT 'rs_quota_' || g, 'alice', 1, "
                       "floor(extract(epoch FROM statement_timestamp()))::bigint+3600, "
                       "1, 'manual_curate', '{}' FROM generate_series(1, " +
                           std::to_string(ResultSetStore::kMaxPerOwner) + ") AS g");
    REQUIRE(store.count_for_owner_checked("alice").value() == ResultSetStore::kMaxPerOwner);
    auto full = store.create_materialized(req("alice"), {});
    REQUIRE_FALSE(full.has_value());
    CHECK(full.error() == ResultSetError::QuotaExceeded);
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET ttl_at=1 WHERE owner_principal='alice'");
    REQUIRE(store.count_for_owner_checked("alice").value() == 0);
    REQUIRE(store.create_materialized(req("alice"), {}).has_value());
}

TEST_CASE("ResultSetStore: expiry, pinning and readiness are judged on the live header, "
          "warm or cold",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool};
    auto rs = store.create_materialized(req("alice"), {"dev-1"});
    REQUIRE(rs.has_value());
    const std::string where = " WHERE id = '" + rs->id + "'";
    const bool warm = GENERATE(false, true);
    INFO("warm cache: " << warm);
    if (warm)
        REQUIRE(store.member_set_owned(rs->id, "alice").has_value());
    ResultSetStore cold{pool};
    ResultSetStore& reader = warm ? store : cold;

    SECTION("a pinned set past its ttl_at resolves") {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET pinned = true, "
                           "created_at = 1, ttl_at = 2" + where);
        CHECK(member_set_owned_ok(reader, rs->id, "alice") ==
              std::unordered_set<std::string>{"dev-1"});
    }
    SECTION("an unpinned set past its ttl_at is NotFound") {
        exec_sql(db.dsn(),
                 "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2" + where);
        auto r = reader.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotFound);
    }
    SECTION("a header moved back to pending is NotReady, never the cached members") {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET status = 'pending'" + where);
        auto r = reader.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotReady);
    }
    SECTION("a header marked failed is Failed, never the cached members") {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET status = 'failed'" + where);
        auto r = reader.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::Failed);
    }
}

TEST_CASE("ResultSetStore: a zero member-cache budget retains nothing",
          "[pg][result_set][member_cache]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store{pool, 0};
    auto rs = store.create_materialized(req("alice"), {"dev-1"});
    REQUIRE(rs.has_value());
    auto a = store.member_set_owned(rs->id, "alice");
    auto b = store.member_set_owned(rs->id, "alice");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->ids != b->ids);
    CHECK(*a->ids == *b->ids);
}

TEST_CASE("ResultSetStore: concurrent readers share the member cache under eviction",
          "[pg][result_set][member_cache][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    // Small enough that the sets below evict each other continuously.
    ResultSetStore store{pool, 2048};
    REQUIRE(store.is_open());
    std::vector<std::string> ids;
    std::vector<std::unordered_set<std::string>> expected;
    for (int s = 0; s < 4; ++s) {
        std::vector<std::string> members;
        for (int m = 0; m < 8; ++m)
            members.push_back(std::format("set{}-dev{:02}", s, m));
        auto rs = store.create_materialized(req("alice"), members);
        REQUIRE(rs.has_value());
        ids.push_back(rs->id);
        expected.emplace_back(members.begin(), members.end());
    }
    std::atomic<int> wrong{0};
    std::atomic<int> failed{0};
    std::vector<std::jthread> readers;
    for (int t = 0; t < 6; ++t)
        readers.emplace_back([&, t] {
            for (int i = 0; i < 40; ++i) {
                const auto k = static_cast<std::size_t>((t + i) % 4);
                auto r = store.member_set_owned(ids[k], "alice");
                if (!r.has_value())
                    failed.fetch_add(1);
                else if (*r->ids != expected[k])
                    wrong.fetch_add(1);
            }
        });
    for (auto& r : readers)
        r.join();
    CHECK(failed.load() == 0);
    CHECK(wrong.load() == 0);
    // The cache was really in use: two consecutive reads of one set share one snapshot.
    auto a = store.member_set_owned(ids[0], "alice");
    auto b = store.member_set_owned(ids[0], "alice");
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    CHECK(a->ids == b->ids);
}

TEST_CASE("ResultSetStore: member_set_owned's four outcomes (#4981 PR-1 A1 rewrite)",
          "[pg][result_set][owner]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    SECTION("absent id -> NotFound") {
        auto r = store.member_set_owned("rs_does_not_exist", "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotFound);
    }
    SECTION("owned, EMPTY membership -> a REAL SUCCESS (the case the pre-#4981 "
            "contract could not express)") {
        auto rs = store.create_materialized(req("alice", "empty-set"), {});
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->ids->empty());
    }
    SECTION("owned, non-empty membership -> the correct set") {
        auto rs = store.create_materialized(req("alice", "full-set"), {"x", "y"});
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->ids->size() == 2);
        CHECK(r->ids->contains("x"));
        CHECK(r->ids->contains("y"));
    }
    SECTION("exists but not owned -> NotOwner, indistinguishable from NotFound by design "
            "(the caller-facing collapse is at ScopeEvalError::Kind::OwnerCheckFailed, not "
            "here — but this method itself must still be the correct SOURCE distinction)") {
        auto rs = store.create_materialized(req("alice", "foreign"), {"z"});
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "bob");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotOwner);
    }
}

TEST_CASE("ResultSetStore: member_set_owned refuses a set that is not materialized and flags an "
          "incomplete one",
          "[pg][result_set][owner][incomplete]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    auto pending_req = [](const char* name) {
        CreateRequest r = req("alice", name);
        r.source_kind = std::string(source_kind::kEchoQuery);
        r.source_payload = R"({"sql":"SELECT 1"})";
        return r;
    };

    SECTION("pending -> NotReady, not an empty success") {
        auto rs = store.create_pending(pending_req("pending-set"), "exec-p");
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotReady);
    }
    SECTION("failed -> Failed and distinct from pending") {
        auto rs = store.create_pending(pending_req("failed-set"), "exec-f");
        REQUIRE(rs.has_value());
        store.mark_failed(rs->id, "bound exceeded");
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::Failed);
    }
    SECTION("a non-owner of a pending set still sees NotOwner") {
        auto rs = store.create_pending(pending_req("foreign-pending"), "exec-o");
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "bob");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::NotOwner);
    }
    SECTION("materialized and complete") {
        auto rs = store.create_pending(pending_req("complete-set"), "exec-c");
        REQUIRE(rs.has_value());
        REQUIRE(store.materialize(rs->id, {"dev-1", "dev-2"}).has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->ids->size() == 2);
        CHECK(r->complete);
    }
    SECTION("a synchronous set is complete") {
        auto rs = store.create_materialized(req("alice", "sync-set"), {"dev-1"});
        REQUIRE(rs.has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->complete);
    }
    SECTION("materialized with a failed agent is incomplete") {
        auto rs = store.create_pending(pending_req("partial-set"), "exec-a");
        REQUIRE(rs.has_value());
        REQUIRE(store.materialize(rs->id, {"dev-1"}, 2, 0).has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->ids->size() == 1);
        CHECK_FALSE(r->complete);
    }
    SECTION("materialized with an unanswered agent is incomplete and the count is stored") {
        auto rs = store.create_pending(pending_req("timeout-set"), "exec-u");
        REQUIRE(rs.has_value());
        REQUIRE(store.materialize(rs->id, {"dev-1"}, 0, 4).has_value());
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK_FALSE(r->complete);
        auto got = get_ok(store, rs->id);
        REQUIRE(got.has_value());
        CHECK(got->agents_unanswered == 4);
    }
    SECTION("a child created from an incomplete parent reads incomplete") {
        auto parent = store.create_pending(pending_req("incomplete-parent"), "exec-ip");
        REQUIRE(parent.has_value());
        REQUIRE(store.materialize(parent->id, {"dev-1", "dev-2"}, 1, 2).has_value());
        auto parent_row = get_ok(store, parent->id);
        REQUIRE(parent_row.has_value());
        REQUIRE(parent_may_seed(*parent_row));

        CreateRequest child_req = req("alice", "inherited-child");
        child_req.parent_id = parent->id;
        inherit_completeness(child_req, *parent_row);
        auto child = store.create_materialized(child_req, {"dev-1"});
        REQUIRE(child.has_value());

        auto got = get_ok(store, child->id);
        REQUIRE(got.has_value());
        CHECK(got->agents_failed == 1);
        CHECK(got->agents_unanswered == 2);
        auto r = store.member_set_owned(child->id, "alice");
        REQUIRE(r.has_value());
        CHECK_FALSE(r->complete);
    }
    SECTION("a child created from a complete parent reads complete") {
        auto parent = store.create_materialized(req("alice", "complete-parent"), {"dev-1"});
        REQUIRE(parent.has_value());
        CreateRequest child_req = req("alice", "complete-child");
        child_req.parent_id = parent->id;
        inherit_completeness(child_req, *parent);
        auto child = store.create_materialized(child_req, {"dev-1"});
        REQUIRE(child.has_value());
        auto r = store.member_set_owned(child->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->complete);
    }
    SECTION("an async child of an incomplete parent is incomplete from birth and stays so") {
        auto parent = store.create_pending(pending_req("async-parent"), "exec-ap");
        REQUIRE(parent.has_value());
        REQUIRE(store.materialize(parent->id, {"dev-1", "dev-2"}, 1, 2).has_value());
        auto parent_row = get_ok(store, parent->id);
        REQUIRE(parent_row.has_value());

        // The async producers snapshot the parent's counters onto the pending row.
        CreateRequest child_req = pending_req("async-child");
        child_req.parent_id = parent->id;
        inherit_completeness(child_req, *parent_row);
        auto child = store.create_pending(child_req, "exec-ac");
        REQUIRE(child.has_value());

        // Before the fill: the pending row already carries the parent's counters.
        auto before = get_ok(store, child->id);
        REQUIRE(before.has_value());
        CHECK(before->status == ResultSetStatus::Pending);
        CHECK(before->agents_failed == 1);
        CHECK(before->agents_unanswered == 2);

        // The fill adds its own counts to the inherited ones.
        REQUIRE(store.materialize(child->id, {"dev-1"}, 3, 4).has_value());
        auto after = get_ok(store, child->id);
        REQUIRE(after.has_value());
        CHECK(after->agents_failed == 4);
        CHECK(after->agents_unanswered == 6);
        auto r = store.member_set_owned(child->id, "alice");
        REQUIRE(r.has_value());
        CHECK_FALSE(r->complete);

        // Deleting the parent afterwards changes nothing on the child.
        REQUIRE(store.delete_set(parent->id).has_value());
        auto orphan = get_ok(store, child->id);
        REQUIRE(orphan.has_value());
        CHECK(orphan->agents_failed == 4);
        CHECK(orphan->agents_unanswered == 6);
        auto r2 = store.member_set_owned(child->id, "alice");
        REQUIRE(r2.has_value());
        CHECK_FALSE(r2->complete);
    }
    SECTION("a parentless async set's counters are exactly the fill's own") {
        auto rs = store.create_pending(pending_req("parentless-async"), "exec-pl");
        REQUIRE(rs.has_value());
        REQUIRE(store.materialize(rs->id, {"dev-1"}, 0, 0).has_value());
        auto got = get_ok(store, rs->id);
        REQUIRE(got.has_value());
        CHECK(got->agents_failed == 0);
        CHECK(got->agents_unanswered == 0);
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE(r.has_value());
        CHECK(r->complete);
    }
    SECTION("a failed set reads zero counters even when it inherited some") {
        auto parent = store.create_pending(pending_req("fail-parent"), "exec-fp");
        REQUIRE(parent.has_value());
        REQUIRE(store.materialize(parent->id, {"dev-1"}, 2, 1).has_value());
        auto parent_row = get_ok(store, parent->id);
        REQUIRE(parent_row.has_value());
        CreateRequest child_req = pending_req("fail-child");
        child_req.parent_id = parent->id;
        inherit_completeness(child_req, *parent_row);
        auto child = store.create_pending(child_req, "exec-fc");
        REQUIRE(child.has_value());
        store.mark_failed(child->id, "test");
        auto got = get_ok(store, child->id);
        REQUIRE(got.has_value());
        CHECK(got->status == ResultSetStatus::Failed);
        CHECK(got->agents_failed == 0);
        CHECK(got->agents_unanswered == 0);
    }
}

TEST_CASE("parent_may_seed admits only a materialized parent", "[result_set][parent_seed]") {
    ResultSet row;
    row.status = ResultSetStatus::Materialized;
    CHECK(parent_may_seed(row));
    row.status = ResultSetStatus::Pending;
    CHECK_FALSE(parent_may_seed(row));
    row.status = ResultSetStatus::Failed;
    CHECK_FALSE(parent_may_seed(row));
    // The refusal says what to do: re-create a failed parent, wait for a pending one.
    CHECK(parent_not_ready_message(row) == kParentFailedMessage);
    row.status = ResultSetStatus::Pending;
    CHECK(parent_not_ready_message(row) == kParentPendingMessage);

    ResultSet parent;
    parent.agents_failed = 3;
    parent.agents_unanswered = 5;
    CreateRequest child;
    inherit_completeness(child, parent);
    CHECK(child.agents_failed == 3);
    CHECK(child.agents_unanswered == 5);
}

TEST_CASE("ResultSetStore: member_set_owned reports DbError on a genuine store failure, "
          "not a silent empty set (#4981 PR-1 A1 rewrite)",
          "[pg][result_set][dberror]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    auto rs = store.create_materialized(req("alice", "will-degrade"), {"dev-a"});
    REQUIRE(rs.has_value());

    // Same lock-timeout fault-injection idiom as the lineage_checked DbError
    // test above: lock result_sets (the rewritten member_set_owned query
    // reads it in the FROM clause on every call) so the statement fails
    // deterministically with 55P03.
    PgPool short_lock_pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(short_lock_pool.valid());
    ResultSetStore degraded_store{short_lock_pool};
    REQUIRE(degraded_store.is_open());

    // Cold: the joined read fails. Warm: the header-only revalidation fails. Neither may
    // serve the members, cached or not.
    const bool warm = GENERATE(false, true);
    INFO("warm cache: " << warm);
    if (warm)
        REQUIRE(degraded_store.member_set_owned(rs->id, "alice").has_value());

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE result_set_store.result_sets IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto degraded = degraded_store.member_set_owned(rs->id, "alice");
    REQUIRE_FALSE(degraded.has_value());
    CHECK(degraded.error() == ResultSetError::DbError);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);

    auto recovered = degraded_store.member_set_owned(rs->id, "alice");
    REQUIRE(recovered.has_value());
    CHECK(recovered->ids->size() == 1);
}

TEST_CASE("ResultSetStore: lineage stops at a cross-owner ancestor", "[pg][result_set][lineage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto root = store.create_materialized(req("alice", "alice-root"), {"a"});
    REQUIRE(root.has_value());
    // Bob parents his set onto alice's row (the store does not owner-check the
    // parent edge — the REST layer does). lineage(bob's leaf, "bob") must NOT
    // leak alice's node (review finding B2).
    auto leaf = store.create_materialized(req("bob", "bob-leaf", root->id), {"b"});
    REQUIRE(leaf.has_value());

    auto chain = store.lineage(leaf->id, "bob");
    REQUIRE(chain.size() == 1);
    CHECK(chain.front().name == "bob-leaf");

    auto achain = store.lineage(root->id, "alice"); // alice still sees her own
    REQUIRE(achain.size() == 1);
    CHECK(achain.front().name == "alice-root");
}

TEST_CASE("ResultSetStore: lineage terminates on a parent_id cycle", "[pg][result_set][lineage]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto a = store.create_materialized(req("alice", "A"), {"x"});
    auto b = store.create_materialized(req("alice", "B", a->id), {"y"});
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    // Close the loop A->B->A with a direct write the public API can't make (J).
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET parent_id = '" + b->id +
                          "' WHERE id = '" + a->id + "';");

    auto chain = store.lineage(a->id, "alice"); // must not spin forever
    CHECK(chain.size() <= static_cast<size_t>(ResultSetStore::kLineageDepthCap));
    CHECK(chain.size() >= 1);
}

TEST_CASE("ResultSetStore: members paginate past the page size", "[pg][result_set][pagination]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    std::vector<std::string> members;
    members.reserve(6000);
    for (int i = 0; i < 6000; ++i)
        members.push_back("dev-" + std::to_string(100000 + i)); // fixed width → sortable
    auto rs = store.create_materialized(req("alice", "big"), members);
    REQUIRE(rs.has_value());
    CHECK(rs->device_count == 6000);

    // Walk with separate in/out cursors (the correct idiom — review B3) and
    // confirm the loop terminates and returns every distinct member.
    std::unordered_set<std::string> seen;
    std::string cur;
    int iterations = 0;
    while (true) {
        std::string next;
        auto page = store.members(rs->id, cur, 5000, next);
        seen.insert(page.begin(), page.end());
        if (next.empty())
            break;
        cur = next;
        REQUIRE(++iterations < 10); // guard: must not loop forever
    }
    CHECK(seen.size() == 6000);
}

// gov fjarvis B1 (offline_endpoint_store precedent): a reachable database whose
// schema migration FAILS must leave the store !is_open() — server.cpp wires
// that to startup_failed_ (fail closed, not serve-degraded). Force the failure
// by pre-seeding a conflicting table with no schema_meta row: the migration
// runner's schema-drift guard refuses (version 0 but tables exist).
TEST_CASE("ResultSetStore reports !is_open on a migration failure", "[pg][result_set]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);

    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult s{PQexec(conn.get(), "CREATE SCHEMA result_set_store")};
        REQUIRE(s.ok());
        PgResult t{PQexec(conn.get(), "CREATE TABLE result_set_store.result_sets (bogus int)")};
        REQUIRE(t.ok());
    }

    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ResultSetStore store{pool};
    CHECK_FALSE(store.is_open()); // → server.cpp sets startup_failed_ = true
}

// S3b (2026-07-26 hardening round): with the backing table dropped, the
// four type-distinguishable reads must each report DbError distinctly from
// "not found"/"not a member" — REQUIRE_FALSE(has_value()) +
// .error() == DbError, not a truthy-but-empty result.
TEST_CASE("ResultSetStore: get/contains/resolve_alias report DbError on a genuine "
          "store failure",
          "[pg][result_set][dberror]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    auto rs = store.create_materialized(req("alice", "will-degrade"), {"dev-a"});
    REQUIRE(rs.has_value());

    exec_sql(db.dsn(), "DROP TABLE result_set_store.result_set_members CASCADE");
    exec_sql(db.dsn(), "DROP TABLE result_set_store.result_sets CASCADE");

    SECTION("get reports DbError, not an empty optional") {
        auto r = store.get(rs->id);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::DbError);
    }
    SECTION("contains reports DbError, not false") {
        auto r = store.contains(rs->id, "dev-a");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::DbError);
    }
    SECTION("resolve_alias reports DbError, not nullopt") {
        auto r = store.resolve_alias("alice", "will-degrade");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::DbError);
    }
    SECTION("member_set_owned reports DbError, not an empty set") {
        auto r = store.member_set_owned(rs->id, "alice");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == ResultSetError::DbError);
    }
}

// gc_sweep cap (2026-07-29 hardening round): bulk-insert kGcSweepCapPerPass+1
// expired, unpinned rows directly via SQL — looping create_materialized 5001
// times would make this test the slow part of the whole suite. A `live`
// (unexpired, unpinned) row is seeded alongside so datable (5002) stays
// strictly greater than expiring (5001) and part 1's would_wipe classifier
// (expiring >= datable) does NOT trip; the decline-once/would_wipe shape is
// covered separately below. With would_wipe false and no prior last_pass_now
// row in a fresh template clone (so big_step can't trip either), this pass
// classifies clean (Anomaly::None) and the unconditional per-pass cap (part
// 5) is the only thing bounding the delete — exactly what this test pins.
TEST_CASE("ResultSetStore: GC sweep caps a large expired batch at kGcSweepCapPerPass",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    // Exercise a nested-loop delete so the cap cannot depend on a hash or merge join.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        REQUIRE(PgResult{PQexec(lease.get(), "SET enable_hashjoin = off")}.ok());
        REQUIRE(PgResult{PQexec(lease.get(), "SET enable_mergejoin = off")}.ok());
    }

    auto pinned = store.create_materialized(req("alice", "kept-cap"), {"z"});
    REQUIRE(pinned.has_value());
    REQUIRE(store.pin(pinned->id).has_value());
    auto live = store.create_materialized(req("alice", "fresh-cap"), {"y"});
    REQUIRE(live.has_value());

    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        // kGcSweepCapPerPass (5000) + 1 rows, well in the past; created_at <=
        // ttl_at satisfies the schema CHECK.
        PgResult r{PQexec(
            conn.get(),
            "INSERT INTO result_set_store.result_sets "
            "(id, owner_principal, created_at, ttl_at, last_used_at, source_kind, "
            "source_payload) "
            "SELECT 'rs_capbulk' || lpad(g::text, 6, '0'), 'alice', 1, 2, 1, 'manual_curate', "
            "'{}' "
            "FROM generate_series(1, 5001) AS g")};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
    }

    CHECK(store.gc_sweep() == 5000); // capped exactly at kGcSweepCapPerPass
    CHECK(store.gc_sweep() == 1);    // second pass drains the single remainder
    CHECK(get_ok(store, pinned->id).has_value());
    CHECK(get_ok(store, live->id).has_value());
}

// gc_sweep row budget: a pass stops at kGcSweepRowBudgetPerPass (5,000,000) summed device_count,
// oldest first, but always takes the first set. The headers are seeded directly with large
// device_count values and no member rows: the budget reads the stored count, so the test needs
// no millions of rows. A live row keeps would_wipe from tripping, as in the cap test above.
TEST_CASE("ResultSetStore: GC sweep stops a pass at the member-row budget",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    auto live = store.create_materialized(req("alice", "fresh-budget"), {"y"});
    REQUIRE(live.has_value());
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(
            conn.get(),
            "INSERT INTO result_set_store.result_sets "
            "(id, owner_principal, created_at, ttl_at, last_used_at, source_kind, "
            "source_payload, device_count) VALUES "
            "('rs_budget0', 'alice', 1, 2, 1, 'manual_curate', '{}', -1000000), "
            "('rs_budget2', 'alice', 1, 2, 1, 'manual_curate', '{}', 3000000), "
            "('rs_budget1', 'alice', 1, 2, 1, 'manual_curate', '{}', 3000000), "
            "('rs_budget3', 'alice', 1, 4, 1, 'manual_curate', '{}', 2000000), "
            "('rs_budget4', 'alice', 1, 5, 1, 'manual_curate', '{}', 9000000), "
            "('rs_budget5', 'alice', 1, 6, 1, 'manual_curate', '{}', 0)")};
        INFO(PQresultErrorMessage(r.get()));
        REQUIRE(r.ok());
    }

    // A malformed out-of-band negative count gives no extra budget. On equal TTL the
    // smaller ID wins, even though budget2 was inserted before budget1.
    CHECK(store.gc_sweep() == 2);
    CHECK_FALSE(get_ok(store, "rs_budget0").has_value());
    CHECK_FALSE(get_ok(store, "rs_budget1").has_value());
    CHECK(get_ok(store, "rs_budget2").has_value());
    CHECK(store.gc_sweep() == 2); // 3M + 2M is exactly the budget (inclusive); adding 9M is not
    CHECK_FALSE(get_ok(store, "rs_budget1").has_value());
    CHECK_FALSE(get_ok(store, "rs_budget2").has_value());
    CHECK_FALSE(get_ok(store, "rs_budget3").has_value());
    CHECK(get_ok(store, "rs_budget4").has_value()); // the newer sets survive, oldest go first
    CHECK(get_ok(store, "rs_budget5").has_value());
    CHECK(store.gc_sweep() == 1); // 9M alone is over budget but the first set always goes
    CHECK(store.gc_sweep() == 1); // the empty set
    CHECK(store.gc_sweep() == 0);
    CHECK(get_ok(store, live->id).has_value());
}

// gc_sweep would_wipe decline-once (2026-07-29 hardening round): when EVERY
// datable (unpinned) row is expired, part 1's would_wipe classifier trips —
// the pass reports the anomaly, records it in gc_meta, and declines to
// delete anything. An identical next pass (same fact set) is a suppressed
// repeat: the report is skipped, but the drain (capped) proceeds — a
// legitimately all-expired table still ages out, just one pass later.
TEST_CASE("ResultSetStore: GC sweep declines once on an all-expired (would_wipe) table",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    auto a = store.create_materialized(req("alice", "wipe-a"), {"a"});
    auto b = store.create_materialized(req("alice", "wipe-b"), {"b"});
    auto c = store.create_materialized(req("alice", "wipe-c"), {"c"});
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    REQUIRE(c.has_value());
    // Every unpinned row in this store is aged into the past — no live row
    // survives, so expiring == datable (would_wipe: expiring >= datable).
    exec_sql(db.dsn(),
            "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2 WHERE id IN ('" +
                a->id + "', '" + b->id + "', '" + c->id + "');");

    CHECK(store.gc_sweep() == 0); // declined: would_wipe, nothing deleted
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_anomaly_facts'") == "1");
    CHECK(get_ok(store, a->id).has_value()); // still present — the decline held

    CHECK(store.gc_sweep() == 3); // suppressed repeat: same facts, drains (capped) anyway
    // The anomaly-dedup row is NOT cleared by a suppressed-repeat drain — it
    // is cleared only by a genuinely clean pass (anomaly == None), asserted
    // next. The table is now empty, so a naive re-check of this key would
    // pass for the wrong reason; assert against a THIRD, fresh, unexpired
    // row instead so the "still there after the drain" claim is meaningful.
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_anomaly_facts'") == "1");
    CHECK_FALSE(get_ok(store, a->id).has_value()); // drained

    auto fresh = store.create_materialized(req("alice", "wipe-fresh"), {"d"});
    REQUIRE(fresh.has_value());
    CHECK(store.gc_sweep() == 0); // clean pass: nothing expired
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_anomaly_facts'") == "0"); // consumed/cleared
}

TEST_CASE("ResultSetStore: an expired locked header does not suppress a later clock step",
          "[pg][result_set][gc][clock_step_locked]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    ResultSetStore store(pool);
    REQUIRE(store.is_open());
    auto locked = store.create_materialized(req("alice"), {"a"});
    REQUIRE(locked.has_value());
    const auto expire = [&](const std::string& id) {
        exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at=1, ttl_at=2 "
                           "WHERE id='" + id + "'");
    };
    const auto facts = [&] {
        return query_scalar(db.dsn(), "SELECT value FROM result_set_store.gc_meta "
                                      "WHERE key='last_anomaly_facts'");
    };
    expire(locked->id);
    PgConn writer{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(writer.get()) == CONNECTION_OK);
    REQUIRE(PgResult{PQexec(writer.get(), "BEGIN")}.ok());
    const auto lock_sql = "SELECT id FROM result_set_store.result_sets WHERE id='" +
                          locked->id + "' FOR UPDATE";
    REQUIRE(PgResult{PQexec(writer.get(), lock_sql.c_str())}.ok());

    REQUIRE(store.gc_sweep() == 0); // all datable rows would be removed
    REQUIRE(facts() == "ew--");
    REQUIRE(store.gc_sweep() == 0); // repeated facts, but the only row is locked
    REQUIRE(facts() == "ew--");

    auto eligible = store.create_materialized(req("alice"), {"b"});
    REQUIRE(eligible.has_value());
    expire(eligible->id);
    exec_sql(db.dsn(), "UPDATE result_set_store.gc_meta SET value="
                       "(floor(extract(epoch FROM statement_timestamp()))::bigint-172800)::text "
                       "WHERE key='last_pass_now'");
    CHECK(store.gc_sweep() == 0);
    CHECK(facts() == "ews-"); // a distinct report even while the old header remains locked
    CHECK(get_ok(store, eligible->id).has_value());
    REQUIRE(PgResult{PQexec(writer.get(), "ROLLBACK")}.ok());
    CHECK(store.gc_sweep() == 0); // clock stable again, wipe-only facts reported
    CHECK(facts() == "ew--");
    CHECK(store.gc_sweep() == 2);
}

// gc_sweep clock anomaly / prev_unusable (2026-07-29 hardening round): a
// persisted last_pass_now reading from AHEAD of the current wall clock is
// sanitised to unusable BEFORE any arithmetic (part 3) and classifies
// BadState — checked first, ahead of Step/Wipe (docs: audit_retention_rules.
// hpp precedence). CONTRACT SURPRISE vs. a naive "same facts -> suppressed
// repeat" expectation: gc_sweep stamps a FRESH, honest last_pass_now on
// EVERY pass (including a declining one) before it even evaluates the
// anomaly, so the poisoned reading is self-healed by the very first call —
// pass 2 reads pass 1's (now-valid) stamp, prev_unusable comes back false,
// and the second pass is a genuinely CLEAN pass (Anomaly::None), not a
// suppressed repeat of BadState. It still drains (and clears the dedup row,
// since a clean pass always does), just via a different path than the
// would_wipe test above.
TEST_CASE("ResultSetStore: GC sweep declines once on a clock reading ahead of now",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    const auto wall_now = static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    exec_sql(db.dsn(), "INSERT INTO result_set_store.gc_meta (key, value) VALUES "
                       "('last_pass_now', '" +
                          std::to_string(wall_now + 999'999) +
                          "') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;");

    auto expired_a = store.create_materialized(req("alice", "clock-a"), {"a"});
    auto expired_b = store.create_materialized(req("alice", "clock-b"), {"b"});
    auto live = store.create_materialized(req("alice", "clock-live"), {"c"}); // avoids would_wipe
    REQUIRE(expired_a.has_value());
    REQUIRE(expired_b.has_value());
    REQUIRE(live.has_value());
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET created_at = 1, ttl_at = 2 WHERE "
                       "id IN ('" +
                          expired_a->id + "', '" + expired_b->id + "');");

    CHECK(store.gc_sweep() == 0); // declined: prev_unusable (BadState)
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_anomaly_facts'") == "1");

    // Self-healed: the stamp gc_sweep() just wrote is an honest reading, so
    // this pass is clean, drains both expired rows, and clears the dedup row.
    CHECK(store.gc_sweep() == 2);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_anomaly_facts'") == "0");
    CHECK_FALSE(get_ok(store, expired_a->id).has_value());
    CHECK_FALSE(get_ok(store, expired_b->id).has_value());
    CHECK(get_ok(store, live->id).has_value());
}

// gc_sweep advisory-lock skip (2026-07-29 hardening round): a sibling
// replica already sweeping holds the fleet-wide try-advisory-xact-lock, so
// this pass must skip quietly — return 0 and never even reach the meta
// read/stamp (which run only after the try-lock succeeds), never mind the
// delete.
TEST_CASE("ResultSetStore: GC sweep skips quietly when a sibling holds the advisory lock",
          "[pg][result_set][gc]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_pass_now'") == "0");

    PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        PgResult begin{PQexec(locker.get(), "BEGIN")};
        INFO(PQresultErrorMessage(begin.get()));
        REQUIRE(begin.ok());
        PgResult lock{PQexec(
            locker.get(),
            "SELECT pg_advisory_xact_lock(hashtextextended('result_set_store:gc_sweep', 0))")};
        INFO(PQresultErrorMessage(lock.get()));
        REQUIRE(lock.ok());
    }

    CHECK(store.gc_sweep() == 0);
    CHECK(query_scalar(db.dsn(), "SELECT COUNT(*) FROM result_set_store.gc_meta WHERE "
                                 "key = 'last_pass_now'") == "0"); // never reached the stamp

    PgResult rollback{PQexec(locker.get(), "ROLLBACK")};
    INFO(PQresultErrorMessage(rollback.get()));
    REQUIRE(rollback.ok());
}

// PinLimit (2026-07-29 hardening round): kMaxPinsPerOwner
// (result_set_store.hpp) caps concurrent pins per owner at 50 — the 51st pin
// for one owner must be rejected, and a second, independent owner must be
// unaffected (the cap is per-owner, not global).
TEST_CASE("ResultSetStore: pin enforces kMaxPinsPerOwner, per owner", "[pg][result_set][pin]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);
    REQUIRE(store.is_open());

    std::vector<std::string> ids;
    ids.reserve(static_cast<size_t>(ResultSetStore::kMaxPinsPerOwner) + 1);
    for (int i = 0; i <= ResultSetStore::kMaxPinsPerOwner; ++i) {
        auto rs = store.create_materialized(req("alice"), {"dev-" + std::to_string(i)});
        REQUIRE(rs.has_value());
        ids.push_back(rs->id);
    }
    for (int i = 0; i < ResultSetStore::kMaxPinsPerOwner; ++i)
        REQUIRE(store.pin(ids[static_cast<size_t>(i)]).has_value());

    auto over = store.pin(ids[static_cast<size_t>(ResultSetStore::kMaxPinsPerOwner)]);
    REQUIRE_FALSE(over.has_value());
    CHECK(over.error() == ResultSetError::PinLimit);

    // A different owner's cap is independent — not exhausted by alice's pins.
    auto bobs = store.create_materialized(req("bob"), {"z"});
    REQUIRE(bobs.has_value());
    auto bob_pin = store.pin(bobs->id);
    REQUIRE(bob_pin.has_value());
    CHECK(bob_pin->pinned);
}

// json-dump-depth-guard fix (#2437-class): mark_failed's whole job is to
// merge a failure reason into source_payload and write it back, and
// nlohmann::json::dump() is unboundedly recursive. It has no HTTP
// request/response of its own to answer with a 400 (today it has no
// production caller at all - a store method ahead of a future caller, not a
// currently-wired background thread, per governance Gate 4/6), so it cannot
// simply reject: it must still transition the row to `failed` while never
// re-dumping a payload that could crash the process.
TEST_CASE("ResultSetStore: mark_failed merges a failure reason into a healthy "
          "pending row",
          "[pg][result_set][mark_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "healthy-pending");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_pending(r, "exec-ok");
    REQUIRE(rs.has_value());

    store.mark_failed(rs->id, "no agents reached");

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Failed);
    auto payload = nlohmann::json::parse(got->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    REQUIRE(payload.is_object());
    CHECK(payload["failure"] == "no agents reached");
    // The original payload is PRESERVED (merged into), not discarded, when it
    // is safely shallow: only a nesting-limit violation triggers discard.
    CHECK(payload["sql"] == "SELECT 1");
}

TEST_CASE("ResultSetStore: mark_failed heals a source_payload nested past the "
          "depth limit instead of re-dumping it",
          "[pg][result_set][mark_failed][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "poisoned-pending");
    r.source_kind = std::string(source_kind::kEchoQuery);
    // A raw string, never materialised as a live nlohmann::json object at
    // this depth. kMcpMaxJsonDepth is 32; 40 is comfortably past it and still
    // trivially safe to construct/dump directly in this test process,
    // orders of magnitude short of the ~100,000-level depth that actually
    // SIGSEGVs the real dump() call this guard exists to prevent.
    r.source_payload =
        std::string(R"({"sql":"SELECT 1","junk":)") + std::string(40, '[') + std::string(40, ']') + "}";
    auto rs = store.create_pending(r, "exec-poisoned");
    REQUIRE(rs.has_value());

    // This call must not crash (obviously, since we get to make the
    // assertions below) AND must not leave the poisoned tree in place.
    store.mark_failed(rs->id, "dispatch error");

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Failed);
    // Healed: the row is now safely shallow, not the original poisoned tree.
    auto payload = nlohmann::json::parse(got->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    REQUIRE(payload.is_object());
    CHECK(payload["failure"] == "dispatch error");
    CHECK(payload.contains("note"));
    CHECK_FALSE(payload.contains("sql"));
    CHECK_FALSE(payload.contains("junk"));
}

// #4493: mark_failed's SELECT/UPDATE are both gated on status = 'pending' by
// design (heal_poisoned_payload below is the dedicated path for everything
// else) -- this pins that scope down so it can't silently widen while other
// work touches this file.
TEST_CASE("ResultSetStore: mark_failed is a no-op on a materialized row",
          "[pg][result_set][mark_failed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    auto rs = store.create_materialized(req("alice", "already-materialized"), {"dev-a"});
    REQUIRE(rs.has_value());

    store.mark_failed(rs->id, "should not apply");

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Materialized);
    auto payload = nlohmann::json::parse(got->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    CHECK_FALSE(payload.contains("failure"));
}

// #4493: a Materialized row has NO path through mark_failed, so a poisoned
// source_payload on one was stuck forever (issue #4493). heal_poisoned_payload
// is the dedicated, status-agnostic fix: it discards the poisoned blob the
// same way mark_failed does for a pending row, but -- unlike mark_failed --
// never rewrites status, since the row's members are real and still
// scope-walkable regardless of what its provenance blob says.
TEST_CASE("ResultSetStore: heal_poisoned_payload heals a materialized row's "
          "poisoned source_payload without touching status or members",
          "[pg][result_set][heal_poisoned_payload][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "poisoned-materialized");
    r.source_kind = std::string(source_kind::kEchoQuery);
    // Same idiom as the poisoned-pending test above: 40 levels, comfortably
    // past kMcpMaxJsonDepth (32) and orders of magnitude short of the real
    // attack depth, safe to construct/dump directly in this test process.
    r.source_payload = std::string(R"({"sql":"SELECT 1","junk":)") + std::string(40, '[') +
                        std::string(40, ']') + "}";
    auto rs = store.create_materialized(r, {"dev-a", "dev-b"});
    REQUIRE(rs.has_value());
    REQUIRE(rs->status == ResultSetStatus::Materialized);

    // Must not crash, and must report that it actually healed something.
    CHECK(store.heal_poisoned_payload(rs->id));

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    // Status is UNCHANGED -- this is the whole point of the dedicated path.
    CHECK(got->status == ResultSetStatus::Materialized);
    CHECK(got->device_count == 2);
    auto payload = nlohmann::json::parse(got->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    REQUIRE(payload.is_object());
    CHECK(payload.contains("note"));
    CHECK_FALSE(payload.contains("failure"));
    CHECK_FALSE(payload.contains("sql"));
    CHECK_FALSE(payload.contains("junk"));

    // The row's real members are untouched and still scope-walkable --
    // healing the provenance blob must never touch result_set_members.
    auto members = member_set_owned_ok(store, rs->id, "alice");
    CHECK(members == std::unordered_set<std::string>{"dev-a", "dev-b"});
}

TEST_CASE("ResultSetStore: heal_poisoned_payload is a no-op on a healthy payload",
          "[pg][result_set][heal_poisoned_payload]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "healthy-materialized");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_materialized(r, {"dev-a"});
    REQUIRE(rs.has_value());

    CHECK_FALSE(store.heal_poisoned_payload(rs->id));

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Materialized);
    // Byte-identical -- a no-op never rewrites a healthy row's payload.
    CHECK(got->source_payload == r.source_payload);
}

// Acceptance criteria "for symmetry": a Failed row can be poisoned by the
// same class of path (pre-guard write, direct DB manipulation) and had no
// heal path either, since mark_failed's own predicate never matches a row
// that is already 'failed'.
TEST_CASE("ResultSetStore: heal_poisoned_payload also heals an already-failed row",
          "[pg][result_set][heal_poisoned_payload][security][depth]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "poisoned-failed");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = R"({"sql":"SELECT 1"})";
    auto rs = store.create_pending(r, "exec-poisoned-failed");
    REQUIRE(rs.has_value());

    const std::string poisoned = std::string(R"({"failure":"no agents reached","junk":)") +
                                  std::string(40, '[') + std::string(40, ']') + "}";
    exec_sql(db.dsn(), "UPDATE result_set_store.result_sets SET status = 'failed', "
                        "source_payload = '" +
                            poisoned + "' WHERE id = '" + rs->id + "'");

    CHECK(store.heal_poisoned_payload(rs->id));

    auto got = get_ok(store, rs->id);
    REQUIRE(got.has_value());
    CHECK(got->status == ResultSetStatus::Failed);
    auto payload = nlohmann::json::parse(got->source_payload, nullptr, false);
    REQUIRE_FALSE(payload.is_discarded());
    CHECK(payload.contains("note"));
    CHECK_FALSE(payload.contains("failure"));
    CHECK_FALSE(payload.contains("junk"));
}

// #4540 (BLOCKING finding 2): heal_poisoned_payload SELECTs the row, then
// UPDATEs it -- if a concurrent delete_set / GC sweep removes the row in
// between (both are independent connection leases with no shared lock), the
// UPDATE must affect zero rows and the method must report that as a failure,
// never as the success it used to report unconditionally once
// PGRES_COMMAND_OK was seen. Simulated deterministically with a BEFORE
// UPDATE trigger that deletes the row instead of letting the update apply --
// installed only after the row is safely seeded, so from heal's own SELECT
// the row looks present and poisoned, and by the time its UPDATE statement
// runs the row is already gone, the same window a real concurrent delete
// opens.
TEST_CASE("ResultSetStore: heal_poisoned_payload reports failure (not success) "
          "when the row is deleted out from under its own UPDATE",
          "[pg][result_set][heal_poisoned_payload][security][heal_race_4540]") {
    YUZU_REQUIRE_PG_DB_TPL(db, result_set_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ResultSetStore store(pool);

    CreateRequest r = req("alice", "vanishes-mid-heal");
    r.source_kind = std::string(source_kind::kEchoQuery);
    r.source_payload = std::string(R"({"sql":"SELECT 1","junk":)") + std::string(40, '[') +
                        std::string(40, ']') + "}";
    auto rs = store.create_materialized(r, {"dev-a"});
    REQUIRE(rs.has_value());

    exec_sql(db.dsn(),
             "CREATE OR REPLACE FUNCTION test_4540_vanish_mid_heal() RETURNS trigger AS $$ "
             "BEGIN DELETE FROM result_set_store.result_sets WHERE id = OLD.id; RETURN NULL; "
             "END; $$ LANGUAGE plpgsql");
    exec_sql(db.dsn(), "CREATE TRIGGER test_4540_vanish_mid_heal BEFORE UPDATE ON "
                        "result_set_store.result_sets FOR EACH ROW EXECUTE FUNCTION "
                        "test_4540_vanish_mid_heal()");

    CHECK_FALSE(store.heal_poisoned_payload(rs->id));

    exec_sql(db.dsn(), "DROP TRIGGER test_4540_vanish_mid_heal ON result_set_store.result_sets");
    exec_sql(db.dsn(), "DROP FUNCTION test_4540_vanish_mid_heal()");

    // The trigger's own DELETE really ran -- the row is genuinely gone, not
    // merely reporting a mismatched status while still present.
    CHECK_FALSE(get_ok(store, rs->id).has_value());
}
