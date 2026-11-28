/**
 * test_access_review_grant_owner.cpp - `AccessReviewGrantOwner` (#6969): the cross-store query
 * owner that reads every role grant, fleet-wide (`rbac_store.principal_roles`) AND on a
 * management group (`management_group_store.management_group_roles`), in ONE statement.
 *
 * Covers (real Postgres; a SKIP is not a pass):
 *  - B8: order, the group-name join, an empty database is a value, equality with the two
 *    stores' OWN reads on one fixture (the pin against the owner's hard-coded SQL drifting from
 *    the stores' schemas), a pool timeout and a query error are `unexpected` and counted.
 *  - B9: one snapshot. A grant moved between the two tables by a concurrent writer is listed
 *    exactly ONCE, in both directions, with the overlap proven (not assumed) by polling
 *    `pg_locks` until the reader is queued behind the writer's lock.
 */

#include "access_review_grant_owner.hpp"

#include "management_group_store.hpp"
#include "rbac_store.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <libpq-fe.h>
#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

using yuzu::server::AccessReviewGrantOwner;
using yuzu::server::ManagementGroup;
using yuzu::server::ManagementGroupStore;
using yuzu::server::RbacStore;
using yuzu::server::ScopedGrant;
using yuzu::server::pg::PgPool;

namespace {

// One migrated database holding BOTH grant schemas (the production shape: one pool).
void setup_grant_owner_tpl(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 2}};
    RbacStore rbac{pool};
    if (!rbac.is_open())
        throw std::runtime_error("grant owner template: rbac store failed to migrate");
    ManagementGroupStore groups{pool};
    if (!groups.is_open())
        throw std::runtime_error("grant owner template: management group store failed to migrate");
}

yuzu::test::PgTestTemplate grant_owner_tpl{"accrevgrantowner", &setup_grant_owner_tpl};

std::string make_group(ManagementGroupStore& groups, const std::string& id, const std::string& name) {
    ManagementGroup g;
    g.id = id;
    g.name = name;
    g.created_by = "test";
    auto r = groups.create_group(g);
    REQUIRE(r.has_value());
    return *r;
}

// Run one statement on a fresh lease and require success.
void exec_ok(PgPool& pool, const std::string& sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = yuzu::server::pg::exec_params(lease.get(), sql.c_str(), params);
    INFO(sql << " -> " << PQresultErrorMessage(res.get()));
    REQUIRE((res.status() == PGRES_COMMAND_OK || res.status() == PGRES_TUPLES_OK));
}

std::size_t count_for(const std::vector<ScopedGrant>& grants, const std::string& principal_id) {
    return static_cast<std::size_t>(std::count_if(grants.begin(), grants.end(), [&](const ScopedGrant& g) {
        return g.principal_id == principal_id;
    }));
}

} // namespace

// B8: an empty database is a value, never a fault.
TEST_CASE("AccessReviewGrantOwner: no grants on record is an empty value, not a fault (#6969 B8)",
          "[access_review][grant_owner][pg][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AccessReviewGrantOwner owner{pool};
    auto r = owner.read_all_checked();
    REQUIRE(r.has_value());
    CHECK(r->empty());
}

// B8: order (type, id, scope with fleet first, role), the name join, and equality with the two
// stores' own reads (drift pin for the hard-coded schema-qualified SQL).
TEST_CASE("AccessReviewGrantOwner: orders the grants, joins the group name, and equals the union of "
          "the two stores' own reads (#6969 B8)",
          "[access_review][grant_owner][pg][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    ManagementGroupStore groups{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(groups.is_open());
    REQUIRE(rbac.create_role({.name = "R1", .description = "d"}).has_value());
    REQUIRE(rbac.create_role({.name = "R2", .description = "d"}).has_value());

    // Names chosen so name order (Alpha, Zulu) differs from id order (grp-a, grp-b).
    const auto ga = make_group(groups, "grp-a", "Zulu");
    const auto gb = make_group(groups, "grp-b", "Alpha");
    REQUIRE(rbac.assign_role({"user", "alice", "R1"}).has_value());
    REQUIRE(rbac.assign_role({"user", "bob", "R2"}).has_value());
    REQUIRE(groups.assign_role({gb, "user", "alice", "R2"}).has_value());
    REQUIRE(groups.assign_role({ga, "user", "alice", "R1"}).has_value());
    REQUIRE(groups.assign_role({ga, "user", "alice", "R2"}).has_value());
    REQUIRE(groups.assign_role({ga, "group", "eng", "R1"}).has_value());

    AccessReviewGrantOwner owner{pool};
    auto r = owner.read_all_checked();
    REQUIRE(r.has_value());
    const auto& g = *r;
    REQUIRE(g.size() == 6);
    // (principal_type, principal_id, scope id, role): "group" < "user"; alice's fleet row first.
    const std::vector<std::tuple<std::string, std::string, std::string, std::string>> expected{
        {"group", "eng", "grp-a", "R1"}, {"user", "alice", "", "R1"},
        {"user", "alice", "grp-a", "R1"}, {"user", "alice", "grp-a", "R2"},
        {"user", "alice", "grp-b", "R2"}, {"user", "bob", "", "R2"}};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        INFO("row " << i);
        CHECK(std::tie(g[i].principal_type, g[i].principal_id, g[i].scope_group_id, g[i].role_name) ==
              expected[i]);
    }
    CHECK(g[1].scope_group_name.empty()); // fleet row
    CHECK(g[1].scope_group_found);
    CHECK(g[2].scope_group_name == "Zulu");
    CHECK(g[4].scope_group_name == "Alpha");
    CHECK(g[2].scope_group_found);

    // Drift pin: the owner's result equals the union of what the two stores report themselves.
    std::vector<std::tuple<std::string, std::string, std::string, std::string>> from_stores;
    auto fleet = rbac.list_all_principal_roles_checked();
    REQUIRE(fleet.has_value());
    for (const auto& p : *fleet)
        from_stores.emplace_back(p.principal_type, p.principal_id, "", p.role_name);
    for (const auto& gid : {ga, gb})
        for (const auto& a : groups.get_group_roles(gid))
            from_stores.emplace_back(a.principal_type, a.principal_id, a.group_id, a.role_name);
    std::sort(from_stores.begin(), from_stores.end());
    auto from_owner = expected; // already in owner order; sort both the same way
    std::sort(from_owner.begin(), from_owner.end());
    CHECK(from_stores == from_owner);
}

// B8: a fault is `unexpected` and counted, never an empty or partial list.
TEST_CASE("AccessReviewGrantOwner: a query error and a pool timeout are unexpected and counted "
          "(#6969 B8)",
          "[access_review][grant_owner][pg][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    yuzu::MetricsRegistry metrics;

    SECTION("query error: the group role table is gone") {
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        REQUIRE(pool.valid());
        AccessReviewGrantOwner owner{pool, &metrics};
        exec_ok(pool, "DROP TABLE management_group_store.management_group_roles");
        yuzu::test::LogCapture capture;
        auto r = owner.read_all_checked();
        capture.stop();
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "query failed");
        // The caller's text is fixed; the cause (SQLSTATE 42P01, undefined table) is in the log.
        CHECK(capture.text().find("sqlstate=42P01") != std::string::npos);
        CHECK(metrics.counter("yuzu_access_review_grant_read_degrade_total",
                              {{"reason", "query_error"}})
                  .value() == 1);
    }

    SECTION("a pool that cannot hand out a connection: the same typed failure and counter") {
        // Port 1 refuses the connection, so every acquire is an empty lease: the fresh-connection
        // failure branch, distinct from the deadline branch the next section drives.
        PgPool pool{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu_test connect_timeout=1",
                     .size = 1}};
        AccessReviewGrantOwner owner{pool, &metrics};
        auto r = owner.read_all_checked();
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "pool acquire timed out");
        CHECK(metrics.counter("yuzu_access_review_grant_read_degrade_total",
                              {{"reason", "pool_acquire_timeout"}})
                  .value() == 1);
    }

    SECTION("pool timeout: every connection is leased") {
        PgPool pool{{.conninfo = db.dsn(), .size = 1}};
        REQUIRE(pool.valid());
        AccessReviewGrantOwner owner{pool, &metrics};
        auto held = pool.acquire();
        REQUIRE(held);
        auto r = owner.read_all_checked();
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "pool acquire timed out");
        CHECK(metrics.counter("yuzu_access_review_grant_read_degrade_total",
                              {{"reason", "pool_acquire_timeout"}})
                  .value() == 1);
    }
}

namespace {

// Owns the reader thread's teardown. If anything unwinds (a Catch2 REQUIRE throws) while the
// reader is still blocked behind the writer's lock, the destructor first ends the writer's
// transaction (a ROLLBACK that never throws, so the reader's lock wait ends) and then joins:
// destroying a joinable std::thread would call std::terminate and take the whole shard down
// instead of failing one case.
struct ReaderGuard {
    PGconn* writer;
    std::thread& reader;
    ~ReaderGuard() {
        if (reader.joinable()) {
            PQclear(PQexec(writer, "ROLLBACK"));
            reader.join();
        }
    }
};

// One statement on `conn` with no Catch2 macro (usable while the reader thread is running).
bool exec_quiet(PGconn* conn, const std::string& sql, std::string& failure) {
    auto res = yuzu::server::pg::exec_params(conn, sql.c_str(), std::vector<std::string>{});
    const bool ok = res.status() == PGRES_COMMAND_OK || res.status() == PGRES_TUPLES_OK;
    if (!ok)
        failure = sql + " -> " + PQresultErrorMessage(res.get());
    return ok;
}

// B9: one direction of the interleaving. `locked_table` is the table the writer locks;
// `move` is the writer's transaction body (it moves alice's grant to the other table).
//
// What the lock wait proves: the reader is queued on the locked relation, so it is mid-statement
// when the writer commits. For a single-statement reader that is enough to show the snapshot is
// taken after the commit (the statement waits for its locks before it reads), so alice appears
// once. A two-statement reader that reads the UNLOCKED table first and the locked one second
// loses her in one of the two directions (measured: the group-locked direction with a fleet-first
// reader); the mirror direction is meaningful against a group-first reader.
void run_interleaving(PgPool& pool, AccessReviewGrantOwner& owner, const std::string& locked_table,
                      const std::string& locked_schema, const std::vector<std::string>& move) {
    auto writer = pool.acquire();
    REQUIRE(writer);
    std::string failure;
    REQUIRE(exec_quiet(writer.get(), "BEGIN", failure));
    REQUIRE(exec_quiet(writer.get(),
                       "LOCK TABLE " + locked_schema + "." + locked_table + " IN ACCESS EXCLUSIVE MODE",
                       failure));

    std::optional<std::vector<ScopedGrant>> got;
    std::string err;
    std::atomic<bool> done{false};
    std::thread reader([&] {
        auto r = owner.read_all_checked();
        if (r)
            got = std::move(*r);
        else
            err = r.error();
        done = true;
    });
    ReaderGuard guard{writer.get(), reader};

    // No Catch2 macro between here and the join: a failure is recorded in `failure` and asserted
    // after the guard has ended the transaction and joined the reader.
    // Prove the overlap: a backend of THIS database other than the writer is waiting (not granted)
    // on the locked relation. The database filter matters: clones of one template share relation
    // oids, so a reader queued in another shard's database must not satisfy the proof.
    bool queued = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (failure.empty() && std::chrono::steady_clock::now() < deadline) {
        auto lease = pool.acquire();
        if (!lease) {
            failure = "no pool lease for the pg_locks poll";
            break;
        }
        auto res = yuzu::server::pg::exec_params(
            lease.get(),
            "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = $1 AND c.relname = $2 AND NOT l.granted "
            "AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            std::vector<std::string>{locked_schema, locked_table});
        if (res.status() != PGRES_TUPLES_OK) {
            failure = std::string("pg_locks poll failed: ") + PQresultErrorMessage(res.get());
            break;
        }
        if (std::string(PQgetvalue(res.get(), 0, 0)) != "0") {
            queued = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (queued) {
        for (const auto& stmt : move)
            if (!exec_quiet(writer.get(), stmt, failure))
                break;
        if (failure.empty())
            (void)exec_quiet(writer.get(), "COMMIT", failure);
    }
    // End the transaction (a no-op after COMMIT) and join before any assertion.
    PQclear(PQexec(writer.get(), "ROLLBACK"));
    reader.join();

    INFO("failure: " << failure << " / reader error: " << err);
    REQUIRE(failure.empty());
    REQUIRE(queued);
    REQUIRE(done.load());
    REQUIRE(got.has_value());
    // Exactly one row for alice, never zero (the move hid her) and never two (the move doubled her).
    CHECK(count_for(*got, "alice") == 1);
}

} // namespace

// B9: a grant moved group -> fleet while the reader waits on the group table is listed once.
TEST_CASE("AccessReviewGrantOwner: a grant moved from a group to fleet scope during the read is "
          "listed exactly once (#6969 B9)",
          "[access_review][grant_owner][pg][6969][interleave]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    ManagementGroupStore groups{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(groups.is_open());
    const auto gid = make_group(groups, "grp-g", "G");
    REQUIRE(groups.assign_role({gid, "user", "alice", "Operator"}).has_value());
    AccessReviewGrantOwner owner{pool};

    run_interleaving(pool, owner, "management_group_roles", "management_group_store",
                     {"INSERT INTO rbac_store.principal_roles (principal_type, principal_id, "
                      "role_name) VALUES ('user', 'alice', 'Operator')",
                      "DELETE FROM management_group_store.management_group_roles "
                      "WHERE principal_id = 'alice'"});
}

// B9 mirror: a grant moved fleet -> group while the reader waits on the fleet table.
TEST_CASE("AccessReviewGrantOwner: a grant moved from fleet to a group during the read is "
          "listed exactly once (#6969 B9, mirror)",
          "[access_review][grant_owner][pg][6969][interleave]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    RbacStore rbac{pool};
    ManagementGroupStore groups{pool};
    REQUIRE(rbac.is_open());
    REQUIRE(groups.is_open());
    const auto gid = make_group(groups, "grp-g", "G");
    REQUIRE(rbac.assign_role({"user", "alice", "Operator"}).has_value());
    AccessReviewGrantOwner owner{pool};

    run_interleaving(pool, owner, "principal_roles", "rbac_store",
                     {"INSERT INTO management_group_store.management_group_roles (group_id, "
                      "principal_type, principal_id, role_name) VALUES ('" +
                          gid + "', 'user', 'alice', 'Operator')",
                      "DELETE FROM rbac_store.principal_roles WHERE principal_id = 'alice'"});
}

// Both degrade reasons exist at zero before the first fault, so a rate alert has a series.
TEST_CASE("AccessReviewGrantOwner: the degrade counter is pre-seeded at zero for both reasons "
          "(#6969)",
          "[access_review][grant_owner][pg][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    AccessReviewGrantOwner owner{pool, &metrics};
    const std::string text = metrics.serialize();
    for (const char* reason : {"pool_acquire_timeout", "query_error"})
        CHECK(text.find(std::string("yuzu_access_review_grant_read_degrade_total{reason=\"") + reason +
                        "\"} 0") != std::string::npos);
}

// UP-2: a group role row with an EMPTY group id would read as fleet-wide (the empty scope) and
// collide with the fleet row on the frozen key. The foreign key forbids it; with the key bypassed
// the read refuses (counted as query_error), never listing it as fleet-wide and never dropping it.
TEST_CASE("AccessReviewGrantOwner: a group role row with an empty group id fails the read (#6969)",
          "[access_review][grant_owner][pg][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, grant_owner_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    AccessReviewGrantOwner owner{pool, &metrics};
    // The clone is private, so the constraint can be dropped and a raw row planted.
    exec_ok(pool, "ALTER TABLE management_group_store.management_group_roles "
                  "DROP CONSTRAINT management_group_roles_group_id_fkey");
    exec_ok(pool, "INSERT INTO management_group_store.management_group_roles "
                  "(group_id, principal_type, principal_id, role_name) VALUES ('', 'user', 'u', 'Operator')");
    auto r = owner.read_all_checked();
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == "invalid grant row");
    CHECK(metrics.counter("yuzu_access_review_grant_read_degrade_total", {{"reason", "query_error"}})
              .value() == 1);
}
