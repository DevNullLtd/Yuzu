/**
 * test_management_group_store.cpp — Unit tests for the management-group
 * CONFINEMENT hierarchy store. Migrated Postgres store (ADR-0042, schema
 * `management_group_store`). PG-gated: skips when YUZU_TEST_POSTGRES_DSN is
 * unset, fails when it is set but broken.
 *
 * The confinement-feeding reads are degrade-distinguishable (nullopt/unexpected
 * on store-not-open / pool-acquire timeout / query error). The `[management_group]
 * [degrade]` case below exercises that fail-closed path with NO database at all
 * (a construct-invalid pool), so it is deliberately NOT `[pg]`-tagged and runs
 * in every shard.
 *
 * `ManagementGroupStore::migrate_from_sqlite()` itself was retired
 * (chore/retire-migrate-from-sqlite-batch-a, #3623, ADR-0042 Update, 2026-09-03) -- no
 * production fleet has ever run a pre-Postgres build, so the mandatory backfill never had real
 * legacy data to protect. `server.cpp` now runs `legacy_sqlite_probe::warn_if_legacy_rows` over
 * the three legacy tables instead.
 */

#include "management_group_store.hpp"

#include "mgmt_group_error.hpp"
#include "mgmt_group_limits.hpp"

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"
#include "test_mgmt_group_pg_helper.hpp" // plant_group_role_row (test-only raw group-role insert)
#include "test_principal_lock_gate.hpp" // Workers, wait_for_lock_waiter

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own ManagementGroupStore against a clone of this schema.
yuzu::test::PgTestTemplate mgmt_tpl{"mgmtgroupstore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ManagementGroupStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("mgmtgroupstore template: store failed to migrate");
}};

// Run a raw SQL statement against the test database on a second connection —
// lets a test inject a parent_id cycle the public API deliberately cannot
// produce. `id` values come from generate_id() (hex-only), so there is no real
// injection vector, but production code never string-concatenates SQL.
void exec_sql(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

} // namespace

TEST_CASE("ManagementGroupStore migration lands at v2 and drops mgmt_group_meta (#3623)",
          "[pg][management_group][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    PgConn conn{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult ver{PQexec(conn.get(), "SELECT version FROM public.schema_meta WHERE store = "
                                    "'management_group_store'")};
    REQUIRE(ver.ok());
    REQUIRE(PQntuples(ver.get()) == 1);
    CHECK(std::string(PQgetvalue(ver.get(), 0, 0)) == "2");
    PgResult tbl{PQexec(conn.get(), "SELECT COUNT(*) FROM information_schema.tables WHERE "
                                    "table_schema = 'management_group_store' AND table_name = "
                                    "'mgmt_group_meta'")};
    REQUIRE(tbl.ok());
    CHECK(std::string(PQgetvalue(tbl.get(), 0, 0)) == "0");
}

TEST_CASE("ManagementGroupStore: create and retrieve group", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    ManagementGroup g;
    g.name = "Production Servers";
    g.description = "All production servers";
    g.membership_type = "static";
    g.created_by = "admin";

    auto result = store.create_group(g);
    REQUIRE(result.has_value());

    auto retrieved = store.get_group(*result);
    REQUIRE(retrieved.has_value());
    CHECK(retrieved->name == "Production Servers");
    CHECK(retrieved->description == "All production servers");
    CHECK(retrieved->membership_type == "static");
    CHECK(retrieved->created_by == "admin");
    CHECK(retrieved->created_at > 0);
}

TEST_CASE("ManagementGroupStore: list groups", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g1;
    g1.name = "Group A";
    g1.membership_type = "static";
    ManagementGroup g2;
    g2.name = "Group B";
    g2.membership_type = "static";

    store.create_group(g1);
    store.create_group(g2);

    auto groups = store.list_groups();
    REQUIRE(groups.size() == 2);
}

TEST_CASE("ManagementGroupStore: duplicate name rejected", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Duplicate";
    g.membership_type = "static";
    auto r1 = store.create_group(g);
    REQUIRE(r1.has_value());

    auto r2 = store.create_group(g);
    REQUIRE(!r2.has_value());
    // The caller's conflict, named as such: not one of the store-fault messages.
    CHECK(r2.error() == "a group with that name already exists");
    CHECK_FALSE(mgmt_group_error_is_store_fault(r2.error()));
}

TEST_CASE("ManagementGroupStore: renaming onto an existing name is a name conflict, not a fault",
          "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "First";
    a.membership_type = "static";
    REQUIRE(store.create_group(a).has_value());
    ManagementGroup b;
    b.name = "Second";
    b.membership_type = "static";
    auto bid = store.create_group(b);
    REQUIRE(bid.has_value());

    auto fetched = store.get_group(*bid);
    REQUIRE(fetched.has_value());
    fetched->name = "First";
    auto r = store.update_group(*fetched);
    REQUIRE(!r.has_value());
    CHECK(r.error() == "a group with that name already exists");
    CHECK_FALSE(mgmt_group_error_is_store_fault(r.error()));

    // A different unique-constraint hit (the generated id) is still a store fault: a retry mints
    // a new id, so it is the one case where retrying is right.
    ManagementGroup c;
    c.id = *bid;
    c.name = "Third";
    c.membership_type = "static";
    auto dup_id = store.create_group(c);
    REQUIRE(!dup_id.has_value());
    CHECK(mgmt_group_error_is_store_fault(dup_id.error()));
}

TEST_CASE("ManagementGroupStore: update group", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Original";
    g.membership_type = "static";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());

    ManagementGroup updated;
    updated.id = *id;
    updated.name = "Updated";
    updated.description = "New description";
    updated.membership_type = "dynamic";
    updated.scope_expression = R"(ostype == "Windows")";

    auto result = store.update_group(updated);
    REQUIRE(result.has_value());

    auto retrieved = store.get_group(*id);
    REQUIRE(retrieved.has_value());
    CHECK(retrieved->name == "Updated");
    CHECK(retrieved->membership_type == "dynamic");
    CHECK(retrieved->scope_expression == R"(ostype == "Windows")");
}

TEST_CASE("ManagementGroupStore: update_group on missing id reports not found",
          "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.id = "aaaaaaaaaaaa";
    g.name = "Nope";
    g.membership_type = "static";
    auto r = store.update_group(g);
    REQUIRE(!r.has_value());
    CHECK(r.error().find("not found") != std::string::npos);
}

// #8952 B-up-2: update_group with `expected` is a compare-and-set on the row the caller read.
TEST_CASE("ManagementGroupStore: update_group with an expected row refuses a write over a changed "
          "row and lands over an unchanged one",
          "[pg][management_group][crud][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "cas-group";
    g.membership_type = "dynamic";
    g.scope_expression = R"(ostype == "linux")";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());
    const ManagementGroup read = *store.get_group(*id); // what both writers read

    // Writer 1 changes the scope; writer 2 (stale) changes only the description.
    ManagementGroup w1 = read;
    w1.scope_expression = R"(ostype == "windows")";
    REQUIRE(store.update_group(w1, &read).has_value());

    ManagementGroup w2 = read;
    w2.description = "late description";
    auto lost = store.update_group(w2, &read);
    REQUIRE_FALSE(lost.has_value());
    CHECK(lost.error() == kMgmtGroupModifiedSinceRead);
    CHECK(create_failure_token(lost.error()) == "conflict");
    CHECK_FALSE(mgmt_group_error_is_store_fault(lost.error()));
    auto stored = store.get_group(*id);
    REQUIRE(stored.has_value());
    CHECK(stored->scope_expression == R"(ostype == "windows")"); // writer 1 survived
    CHECK(stored->description.empty());                          // writer 2 wrote nothing

    // Re-reading and retrying lands.
    const ManagementGroup fresh = *store.get_group(*id);
    ManagementGroup retry = fresh;
    retry.description = "late description";
    REQUIRE(store.update_group(retry, &fresh).has_value());
    CHECK(store.get_group(*id)->description == "late description");
}

TEST_CASE("ManagementGroupStore: update_group with an expected row compares a parent and an "
          "empty scope NULL-safely, and a missing group is still not found",
          "[pg][management_group][crud][sg5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup parent;
    parent.name = "cas-parent";
    parent.membership_type = "static";
    const auto pid = store.create_group(parent);
    REQUIRE(pid.has_value());
    ManagementGroup child;
    child.name = "cas-child";
    child.membership_type = "static";
    child.parent_id = *pid; // empty scope_expression is stored as NULL
    const auto cid = store.create_group(child);
    REQUIRE(cid.has_value());

    const ManagementGroup read = *store.get_group(*cid);
    ManagementGroup next = read;
    next.description = "edited";
    CHECK(store.update_group(next, &read).has_value()); // parent set, scope NULL: equal

    // The same stale `read` again: the description moved, so refused.
    auto again = store.update_group(next, &read);
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == kMgmtGroupModifiedSinceRead);

    // A re-parent (the transaction path) is refused the same way, nothing moved.
    ManagementGroup other;
    other.name = "cas-other-parent";
    other.membership_type = "static";
    const auto oid = store.create_group(other);
    REQUIRE(oid.has_value());
    ManagementGroup moved = read;
    moved.parent_id = *oid;
    auto stale_move = store.update_group(moved, &read);
    REQUIRE_FALSE(stale_move.has_value());
    CHECK(stale_move.error() == kMgmtGroupModifiedSinceRead);
    CHECK(store.get_group(*cid)->parent_id == *pid);

    ManagementGroup ghost = read;
    ghost.id = "aaaaaaaaaaaa";
    auto missing = store.update_group(ghost, &read);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == "group not found");
}

TEST_CASE("ManagementGroupStore: delete group", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "ToDelete";
    g.membership_type = "static";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());

    auto del = store.delete_group(*id);
    REQUIRE(del.has_value());

    auto retrieved = store.get_group(*id);
    CHECK(!retrieved.has_value());

    // Deleting again reports not found (RETURNING/PQcmdTuples, not sqlite3_changes).
    auto del2 = store.delete_group(*id);
    REQUIRE(!del2.has_value());
}

TEST_CASE("ManagementGroupStore: parent-child hierarchy", "[pg][management_group][hierarchy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup parent;
    parent.name = "Parent";
    parent.membership_type = "static";
    auto parent_id = store.create_group(parent);
    REQUIRE(parent_id.has_value());

    ManagementGroup child;
    child.name = "Child";
    child.membership_type = "static";
    child.parent_id = *parent_id;
    auto child_id = store.create_group(child);
    REQUIRE(child_id.has_value());

    auto children = store.get_children(*parent_id);
    REQUIRE(children.size() == 1);
    CHECK(children[0].name == "Child");

    auto ancestors = store.get_ancestor_ids(*child_id);
    REQUIRE(ancestors.has_value());
    REQUIRE(ancestors->size() == 1);
    CHECK((*ancestors)[0] == *parent_id);

    auto descendants = store.get_descendant_ids(*parent_id);
    REQUIRE(descendants.has_value());
    REQUIRE(descendants->size() == 1);
    CHECK((*descendants)[0] == *child_id);
}

TEST_CASE("ManagementGroupStore: hierarchy depth limit", "[pg][management_group][hierarchy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    std::string prev_id;
    for (int i = 0; i < 6; ++i) {
        ManagementGroup g;
        g.name = "Level " + std::to_string(i);
        g.membership_type = "static";
        g.parent_id = prev_id;
        auto result = store.create_group(g);
        if (result.has_value()) {
            prev_id = *result;
        } else {
            CHECK(i == 5); // five levels below the root are allowed; the sixth is refused
            break;
        }
    }
}

TEST_CASE("ManagementGroupStore: static membership", "[pg][management_group][members]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Test";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    store.add_member(*group_id, "agent-001");
    store.add_member(*group_id, "agent-002");
    store.add_member(*group_id, "agent-001"); // idempotent (ON CONFLICT DO NOTHING)

    auto members = store.get_members(*group_id);
    REQUIRE(members.size() == 2);

    auto groups = store.get_agent_groups("agent-001");
    REQUIRE(groups.has_value());
    REQUIRE(groups->size() == 1);
    CHECK((*groups)[0] == *group_id);

    // An absent member is a success that removed nothing; the held one is then removed.
    auto absent = store.remove_member(*group_id, "agent-absent");
    REQUIRE(absent.has_value());
    CHECK_FALSE(*absent);
    auto removed = store.remove_member(*group_id, "agent-001");
    REQUIRE(removed.has_value());
    CHECK(*removed);
    auto members2 = store.get_members(*group_id);
    REQUIRE(members2.size() == 1);
    CHECK(members2[0].agent_id == "agent-002"); // the held one went, not the other
}

// remove_member deletes static rows only. Registration adds an agent to the root group with
// add_member, which writes a STATIC row, so that row is removable; only dynamic rows (no
// production code writes one today; a leftover Service: group an older build created may still
// hold some) are never touched by this call.
TEST_CASE("ManagementGroupStore: remove_member removes static rows, including the root group's, "
          "and never a dynamic row (#6969)",
          "[pg][management_group][members][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    {
        ManagementGroup root;
        root.id = ManagementGroupStore::kRootGroupId;
        root.name = "All Devices";
        root.membership_type = "dynamic";
        root.scope_expression = "*";
        root.created_by = "system";
        REQUIRE(store.create_group(root).has_value());
    }
    ManagementGroup d;
    d.name = "Dynamic group";
    d.membership_type = "dynamic";
    const auto dyn = store.create_group(d);
    REQUIRE(dyn.has_value());
    store.refresh_dynamic_membership(*dyn, {"agent-dyn"});
    REQUIRE(store.get_members(*dyn).size() == 1);

    // A dynamic row: a success that removed nothing, and the row stays.
    auto dynamic_row = store.remove_member(*dyn, "agent-dyn");
    REQUIRE(dynamic_row.has_value());
    CHECK_FALSE(*dynamic_row);
    CHECK(store.get_members(*dyn).size() == 1);

    // An absent group is a success that removed nothing, not an error.
    auto no_group = store.remove_member("deadbeefdead", "agent-dyn");
    REQUIRE(no_group.has_value());
    CHECK_FALSE(*no_group);

    // The root group's enrolment row is static, so it is removed.
    REQUIRE(store.add_member(ManagementGroupStore::kRootGroupId, "agent-root").has_value());
    auto root_row = store.remove_member(ManagementGroupStore::kRootGroupId, "agent-root");
    REQUIRE(root_row.has_value());
    CHECK(*root_row);
    CHECK(store.get_members(ManagementGroupStore::kRootGroupId).empty());
}

// Decommission memberships: the returning-id question, in two phases. Register's only membership
// write is add_member(root), so an agent that registers again with the same id keeps every group it
// was in UNLESS a decommission removed its memberships in between (the tenth cascade store), in
// which case it is back in the ROOT group only. This test models that Register write directly
// against the store; the Register-side half (an approved id takes the fast path, no token) is
// driven through the real service in test_agent_service_impl.cpp.
TEST_CASE("ManagementGroupStore: a re-registered agent id keeps its memberships until decommission, then rejoins root only",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    // The root group is created by ServerImpl at boot (server.cpp: "Ensure root 'All Devices' group
    // exists"), not by the store migration, so a bare store has none and add_member(root) would
    // violate the group foreign key. Bootstrap it the way the server does.
    {
        ManagementGroup root;
        root.id = ManagementGroupStore::kRootGroupId;
        root.name = "All Devices";
        root.membership_type = "dynamic";
        root.scope_expression = "*";
        root.created_by = "system";
        REQUIRE(store.create_group(root).has_value());
    }
    auto make = [&](const char* name, const char* type) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = type;
        auto id = store.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    };
    const auto s1 = make("Static one", "static");
    const auto s2 = make("Static two", "static");
    const auto dyn = make("Dynamic one", "dynamic");

    // a1: root (as Register adds it), two static groups, one dynamic group. a2: bystander.
    REQUIRE(store.add_member(ManagementGroupStore::kRootGroupId, "a1").has_value());
    REQUIRE(store.add_member(s1, "a1").has_value());
    REQUIRE(store.add_member(s2, "a1").has_value());
    store.refresh_dynamic_membership(dyn, {"a1"});
    REQUIRE(store.add_member(s1, "a2").has_value());
    REQUIRE(store.add_member(s2, "a2").has_value());

    auto sorted_groups = [&](const std::string& agent) {
        auto g = store.get_agent_groups(agent);
        REQUIRE(g.has_value());
        std::vector<std::string> v = *g;
        std::sort(v.begin(), v.end());
        return v;
    };
    std::vector<std::string> want_a1{ManagementGroupStore::kRootGroupId, s1, s2, dyn};
    std::sort(want_a1.begin(), want_a1.end());
    REQUIRE(sorted_groups("a1") == want_a1);

    // Re-registration, modelled exactly as production does it: the root-group add, result discarded.
    // Nothing else on that path writes membership.
    (void)store.add_member(ManagementGroupStore::kRootGroupId, "a1");

    // The agent never left a group, so its old scope is intact: exact set, not "non-empty".
    CHECK(sorted_groups("a1") == want_a1);
    std::vector<std::string> want_a2{s1, s2};
    std::sort(want_a2.begin(), want_a2.end());
    CHECK(sorted_groups("a2") == want_a2);

    // After decommission the id is in no group; the modelled re-registration puts it back in the
    // ROOT group only. Non-root scope does not come back by itself.
    REQUIRE(store.delete_agent("a1"));
    (void)store.add_member(ManagementGroupStore::kRootGroupId, "a1");
    CHECK(sorted_groups("a1") == std::vector<std::string>{ManagementGroupStore::kRootGroupId});
    CHECK(sorted_groups("a2") == want_a2);
}

// #6352: ManagementGroupStore::delete_agent, the tenth decommission cascade store.
namespace {
struct DeleteAgentFixture {
    std::string root;
    std::string s1, s2, dyn;
};

// The root group is created by ServerImpl at boot, not by the store migration; bootstrap it the way
// server.cpp does. a1 sits in root, two static groups and one dynamic group; a2 (the bystander) in
// root and s1.
DeleteAgentFixture seed_delete_agent(ManagementGroupStore& store) {
    ManagementGroup root;
    root.id = ManagementGroupStore::kRootGroupId;
    root.name = "All Devices";
    root.membership_type = "dynamic";
    root.scope_expression = "*";
    root.created_by = "system";
    REQUIRE(store.create_group(root).has_value());
    auto make = [&](const char* name, const char* type) {
        ManagementGroup g;
        g.name = name;
        g.membership_type = type;
        auto id = store.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    };
    DeleteAgentFixture f;
    f.root = ManagementGroupStore::kRootGroupId;
    f.s1 = make("S1", "static");
    f.s2 = make("S2", "static");
    f.dyn = make("Dyn", "dynamic");
    REQUIRE(store.add_member(f.root, "a1").has_value());
    REQUIRE(store.add_member(f.s1, "a1").has_value());
    REQUIRE(store.add_member(f.s2, "a1").has_value());
    store.refresh_dynamic_membership(f.dyn, {"a1"});
    REQUIRE(store.add_member(f.root, "a2").has_value());
    REQUIRE(store.add_member(f.s1, "a2").has_value());
    return f;
}

std::vector<std::string> sorted_ids(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    return v;
}
} // namespace

TEST_CASE("ManagementGroupStore::delete_agent removes the agent from every group and no other",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    const auto f = seed_delete_agent(store);
    REQUIRE(sorted_ids(store.get_agent_groups("a1").value()) ==
            sorted_ids({f.root, f.s1, f.s2, f.dyn}));

    std::vector<std::string> removed;
    std::size_t removed_count = 99;
    CHECK(store.delete_agent("a1", &removed, &removed_count));
    // The evidence: exactly the groups the agent was removed from (static, dynamic and root), and
    // the count the cascade uses to tell a complete id list from a lost one.
    CHECK(sorted_ids(removed) == sorted_ids({f.root, f.s1, f.s2, f.dyn}));
    CHECK(removed_count == removed.size());

    // A value, not nullopt (no degrade): the agent is in NO group, static, dynamic and root alike.
    auto after = store.get_agent_groups("a1");
    REQUIRE(after.has_value());
    CHECK(after->empty());
    for (const auto& gid : {f.root, f.s1, f.s2, f.dyn})
        for (const auto& m : store.get_members(gid))
            CHECK(m.agent_id != "a1");

    // The bystander's exact set and each group's remaining member list are intact.
    CHECK(sorted_ids(store.get_agent_groups("a2").value()) == sorted_ids({f.root, f.s1}));
    CHECK(store.get_members(f.s1).size() == 1);
    CHECK(store.get_members(f.root).size() == 1);
    // The groups themselves are untouched.
    CHECK(store.get_group(f.s1).has_value());
    CHECK(store.get_group(f.dyn).has_value());
}

TEST_CASE("ManagementGroupStore::delete_agent is idempotent and an unknown id is a successful no-op",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    const auto f = seed_delete_agent(store);

    CHECK(store.delete_agent("never-seen")); // true, zero rows
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) ==
          sorted_ids({f.root, f.s1, f.s2, f.dyn})); // nothing else touched
    CHECK(sorted_ids(store.get_agent_groups("a2").value()) == sorted_ids({f.root, f.s1}));

    CHECK(store.delete_agent("a1"));
    CHECK(store.delete_agent("a1")); // second call on a deleted id: still true
    CHECK(store.get_agent_groups("a1").value().empty());
}

TEST_CASE("ManagementGroupStore::delete_agent refuses an empty or NUL-bearing id and deletes nothing",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    const auto f = seed_delete_agent(store);

    std::vector<std::string> removed{"stale"};
    CHECK_FALSE(store.delete_agent("", &removed));
    CHECK(removed.empty()); // cleared on a refusal, never left holding stale ids
    CHECK_FALSE(store.delete_agent(""));
    // An embedded NUL must not truncate onto another agent's id ("a1\0x" would otherwise read as "a1").
    CHECK_FALSE(store.delete_agent(std::string_view("a1\0x", 4)));
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) ==
          sorted_ids({f.root, f.s1, f.s2, f.dyn}));
}

// Point-in-time pin : delete_agent is not a tombstone. add_member and
// refresh_dynamic_membership are INSERT ... ON CONFLICT DO NOTHING with no agent-existence check, so
// the id can be put back in a group after the delete returned, for example by an operator add or by
// a dynamic group created later. The deterministic, non-racing form of the documented residual.
TEST_CASE("ManagementGroupStore::delete_agent is point-in-time: a later add puts the id back",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    const auto f = seed_delete_agent(store);

    REQUIRE(store.delete_agent("a1"));
    REQUIRE(store.get_agent_groups("a1").value().empty());

    REQUIRE(store.add_member(f.s2, "a1").has_value());
    store.refresh_dynamic_membership(f.dyn, {"a1"});
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) == sorted_ids({f.s2, f.dyn}));
}

// A lease that cannot be had is a refusal, never a false erasure: the only pooled
// connection is held, so a bounded acquire on the saturated pool gives up (the pool fails a bounded
// acquire fast, well inside kWriteTimeout) and delete_agent returns false, and the rows survive.
TEST_CASE("ManagementGroupStore::delete_agent returns false when no connection is available",
          "[pg][management_group][members][decommission]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto f = seed_delete_agent(store);

    auto held = pool.try_acquire_for(std::chrono::seconds(2));
    REQUIRE(held);
    CHECK_FALSE(store.delete_agent("a1"));
    held = {}; // release the only connection
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) ==
          sorted_ids({f.root, f.s1, f.s2, f.dyn}));
}

TEST_CASE("ManagementGroupStore::delete_agent returns false on a store that is not open",
          "[management_group][degrade][decommission]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());
    CHECK_FALSE(store.delete_agent("a1"));
}

TEST_CASE("ManagementGroupStore: dynamic membership refresh", "[pg][management_group][members]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Dynamic";
    g.membership_type = "dynamic";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    store.refresh_dynamic_membership(*group_id, {"agent-A", "agent-B", "agent-C"});
    auto members = store.get_members(*group_id);
    CHECK(members.size() == 3);

    // Refresh with new set — atomic replace.
    store.refresh_dynamic_membership(*group_id, {"agent-B", "agent-D"});
    auto members2 = store.get_members(*group_id);
    CHECK(members2.size() == 2);
}

TEST_CASE("ManagementGroupStore: group role assignments", "[pg][management_group][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "RoleGroup";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    GroupRoleAssignment a;
    a.group_id = *group_id;
    a.principal_type = "user";
    a.principal_id = "alice";
    a.role_name = "Operator";

    auto result = store.assign_role(a);
    REQUIRE(result.has_value());

    auto roles = store.get_group_roles(*group_id);
    REQUIRE(roles.size() == 1);
    CHECK(roles[0].principal_id == "alice");
    CHECK(roles[0].role_name == "Operator");

    // A grant that is not held is a success that removed nothing; the held one is untouched.
    auto none = store.unassign_role(*group_id, "user", "nobody", "Operator");
    REQUIRE(none.has_value());
    CHECK_FALSE(*none);
    CHECK(store.get_group_roles(*group_id).size() == 1);

    auto removed = store.unassign_role(*group_id, "user", "alice", "Operator");
    REQUIRE(removed.has_value());
    CHECK(*removed);
    auto roles2 = store.get_group_roles(*group_id);
    CHECK(roles2.empty());
}

TEST_CASE("ManagementGroupStore: engine principals cannot hold scoped role assignments",
          "[pg][management_group][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "EngGroup";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    GroupRoleAssignment a;
    a.group_id = *group_id;
    a.principal_type = "engine";
    a.principal_id = "engine:nvd";
    a.role_name = "Viewer";
    auto r = store.assign_role(a);
    REQUIRE(!r.has_value());
}

TEST_CASE("ManagementGroupStore: assign_role bounds the three key fields (#6969)",
          "[pg][management_group][roles][6969]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "CapGroup";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    // The access review freezes and attests a group role row by exactly these three fields and
    // refuses one over 1024 bytes, so the write refuses it first: a delegated writer cannot make
    // every campaign open fail.
    STATIC_REQUIRE(yuzu::server::kMgmtGroupPrincipalIdMaxBytes == 1024);
    const std::string at_cap(yuzu::server::kMgmtGroupPrincipalIdMaxBytes, 'x');
    const std::string over(yuzu::server::kMgmtGroupPrincipalIdMaxBytes + 1, 'x');
    const auto make = [&](std::string type, std::string id, std::string role) {
        GroupRoleAssignment a;
        a.group_id = *group_id;
        a.principal_type = std::move(type);
        a.principal_id = std::move(id);
        a.role_name = std::move(role);
        return a;
    };
    const std::string text(yuzu::server::kMgmtGroupRoleFieldsInvalidText);
    for (const auto& bad : {make("user", over, "Operator"), make("user", "", "Operator"),
                            make("user", "alice", over), make("user", "alice", ""),
                            make("", "alice", "Operator"), make(over, "alice", "Operator"),
                            // Unclean text: the stored value is sanitised (an invalid byte or a NUL
                            // becomes 3 bytes), so the cap holds only if the store refuses it.
                            make("user", std::string("al\xFF" "ice"), "Operator"),
                            make("user", std::string("al\0ice", 6), "Operator"),
                            make("user", "al\x01" "ice", "Operator"),
                            // The bad byte in the other two fields, DEL, a truncated and an
                            // overlong UTF-8 sequence.
                            make("user\xFF", "alice", "Operator"),
                            make("user", "alice", "Operator\x01"),
                            make("user", "al\x7F" "ice", "Operator"),
                            make("user", "al\xC3", "Operator"),
                            make("user", "al\xC0\x80" "ice", "Operator"),
                            // The same three (DEL, truncated, overlong) in principal_type and
                            // role_name, so dropping the clean-text check on one field is caught.
                            make("user\x7F", "alice", "Operator"),
                            make("user\xC3", "alice", "Operator"),
                            make("user\xC0\x80", "alice", "Operator"),
                            make("user", "alice", "Operator\x7F"),
                            make("user", "alice", "Operator\xC3"),
                            make("user", "alice", "Operator\xC0\x80")}) {
        auto r = store.assign_role(bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == text); // a fixed text, never an echo of the value
        CHECK_FALSE(yuzu::server::mgmt_group_error_is_store_fault(r.error())); // a 400, not a 503
    }
    CHECK(store.get_group_roles(*group_id).empty()); // nothing was written
    // The cap itself is accepted, in both the principal and the role name.
    CHECK(store.assign_role(make("user", at_cap, "Operator")).has_value());
    CHECK(store.assign_role(make("user", "bob", at_cap)).has_value());
    CHECK(store.get_group_roles(*group_id).size() == 2);
}

// PR-1a: the store refuses a group-scoped ITServiceOwner grant. EXACT byte match (no case
// folding, no trimming); a variant is an ordinary custom role. Rows already stored stay readable
// and removable.
TEST_CASE("ManagementGroupStore: assign_role refuses a group-scoped ITServiceOwner grant",
          "[pg][management_group][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "ItsoGroup";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    auto make = [&](const std::string& ptype, const std::string& pid, const std::string& role) {
        GroupRoleAssignment a;
        a.group_id = *group_id;
        a.principal_type = ptype;
        a.principal_id = pid;
        a.role_name = role;
        return a;
    };
    const std::string kFixed = "this role cannot be assigned at management-group scope";

    SECTION("a user principal is refused with the fixed, non-fault message") {
        auto r = store.assign_role(make("user", "alice", "ITServiceOwner"));
        REQUIRE(!r.has_value());
        CHECK(r.error() == kFixed);
        CHECK_FALSE(mgmt_group_error_is_store_fault(r.error()));
        CHECK(store.get_group_roles(*group_id).empty());
    }

    SECTION("a group principal is refused") {
        auto r = store.assign_role(make("group", "ops-team", "ITServiceOwner"));
        REQUIRE(!r.has_value());
        CHECK(r.error() == kFixed);
        CHECK(store.get_group_roles(*group_id).empty());
    }

    SECTION("the engine refusal still wins over the deny-list (check order)") {
        auto r = store.assign_role(make("engine", "engine:nvd", "ITServiceOwner"));
        REQUIRE(!r.has_value());
        CHECK(r.error().find("cannot hold scoped") != std::string::npos);
        CHECK(r.error() != kFixed);
        CHECK(store.get_group_roles(*group_id).empty());
    }

    SECTION("Operator, Viewer and a custom role are accepted") {
        REQUIRE(store.assign_role(make("user", "alice", "Operator")).has_value());
        REQUIRE(store.assign_role(make("user", "alice", "Viewer")).has_value());
        REQUIRE(store.assign_role(make("user", "alice", "ForensicsScoped")).has_value());
        CHECK(store.get_group_roles(*group_id).size() == 3);
    }

    SECTION("variants of the name are ordinary custom roles (exact byte match)") {
        const std::vector<std::string> variants = {"itserviceowner", "ITServiceOwner "};
        for (const auto& v : variants) {
            INFO("variant size " << v.size());
            REQUIRE(store.assign_role(make("user", "bob", v)).has_value());
        }
        auto roles = store.get_group_roles(*group_id);
        REQUIRE(roles.size() == 2);
        std::vector<std::string> stored;
        for (const auto& r : roles)
            stored.push_back(r.role_name);
        CHECK(std::find(stored.begin(), stored.end(), "itserviceowner") != stored.end());
        CHECK(std::find(stored.begin(), stored.end(), "ITServiceOwner ") != stored.end());
        CHECK(std::find(stored.begin(), stored.end(), "ITServiceOwner") == stored.end());
        // A NUL form is refused outright (the key-field bound requires clean text, so it is never
        // sanitised into a stored U+FFFD variant) and nothing more is stored.
        const std::string nul_form("ITServiceOwner\0", 15);
        auto r = store.assign_role(make("user", "bob", nul_form));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == std::string(yuzu::server::kMgmtGroupRoleFieldsInvalidText));
        CHECK(store.get_group_roles(*group_id).size() == 2);
    }

    SECTION("an already-stored row is still read and still removable") {
        const auto planted = make("user", "carol", "ITServiceOwner");
        yuzu::test::plant_group_role_row(db.dsn(), planted);
        auto roles = store.get_group_roles(*group_id);
        REQUIRE(roles.size() == 1);
        CHECK(roles[0].role_name == "ITServiceOwner");
        // The refusal does not touch it; the same assign is still refused.
        CHECK_FALSE(store.assign_role(planted).has_value());
        auto d = store.unassign_role(*group_id, "user", "carol", "ITServiceOwner");
        REQUIRE(d.has_value());
        CHECK(*d);
        CHECK(store.get_group_roles(*group_id).empty());
    }
}

TEST_CASE("ManagementGroupStore: get_assignments_for_principal unions user and group arms",
          "[pg][management_group][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "AssignGroup";
    g.membership_type = "static";
    auto gid = store.create_group(g);
    REQUIRE(gid.has_value());

    GroupRoleAssignment ua;
    ua.group_id = *gid;
    ua.principal_type = "user";
    ua.principal_id = "alice";
    ua.role_name = "Operator";
    REQUIRE(store.assign_role(ua).has_value());
    GroupRoleAssignment gaR;
    gaR.group_id = *gid;
    gaR.principal_type = "group";
    gaR.principal_id = "ops-team";
    gaR.role_name = "Viewer";
    REQUIRE(store.assign_role(gaR).has_value());

    auto both = store.get_assignments_for_principal("alice", {"ops-team"});
    REQUIRE(both.has_value());
    CHECK(both->size() == 2);

    // No rbac groups → only the user arm.
    auto user_only = store.get_assignments_for_principal("alice", {});
    REQUIRE(user_only.has_value());
    CHECK(user_only->size() == 1);
}

TEST_CASE("ManagementGroupStore: get_member_agents_in_subtrees walks descendants",
          "[pg][management_group][hierarchy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup parent;
    parent.name = "SubParent";
    parent.membership_type = "static";
    auto pid = store.create_group(parent);
    REQUIRE(pid.has_value());
    ManagementGroup child;
    child.name = "SubChild";
    child.membership_type = "static";
    child.parent_id = *pid;
    auto cid = store.create_group(child);
    REQUIRE(cid.has_value());
    REQUIRE(store.add_member(*pid, "agent-p").has_value());
    REQUIRE(store.add_member(*cid, "agent-c").has_value());

    // Seed at the parent → sees both its own and the descendant's members.
    auto members = store.get_member_agents_in_subtrees({*pid});
    REQUIRE(members.has_value());
    CHECK(std::find(members->begin(), members->end(), "agent-p") != members->end());
    CHECK(std::find(members->begin(), members->end(), "agent-c") != members->end());

    // Empty seed set → empty value, no query.
    auto empty = store.get_member_agents_in_subtrees({});
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
}

TEST_CASE("ManagementGroupStore: get_visible_agents honors RBAC-disabled posture (#1453)",
          "[pg][management_group][roles][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup ga;
    ga.name = "Group A";
    ga.membership_type = "static";
    auto gid_a = store.create_group(ga);
    REQUIRE(gid_a.has_value());
    ManagementGroup gb;
    gb.name = "Group B";
    gb.membership_type = "static";
    auto gid_b = store.create_group(gb);
    REQUIRE(gid_b.has_value());
    store.add_member(*gid_a, "agent-001");
    store.add_member(*gid_a, "agent-002");
    store.add_member(*gid_b, "agent-003");

    SECTION("probe unset → fail-closed role-scoped join (empty without a role)") {
        auto v = store.get_visible_agents("admin");
        REQUIRE(v.has_value());
        CHECK(v->empty());
    }

    SECTION("RBAC enabled → role-scoped join, strict subset (no cross-group leak)") {
        store.set_rbac_enabled_probe([] { return true; });
        auto none = store.get_visible_agents("admin");
        REQUIRE(none.has_value());
        CHECK(none->empty());
        GroupRoleAssignment a;
        a.group_id = *gid_a;
        a.principal_type = "user";
        a.principal_id = "admin";
        a.role_name = "Operator";
        REQUIRE(store.assign_role(a).has_value());
        auto visible = store.get_visible_agents("admin");
        REQUIRE(visible.has_value());
        CHECK(visible->size() == 2);
        CHECK(std::find(visible->begin(), visible->end(), "agent-003") == visible->end());
    }

    SECTION("RBAC disabled → full enrolled set regardless of role rows") {
        store.set_rbac_enabled_probe([] { return false; });
        auto visible = store.get_visible_agents("admin");
        REQUIRE(visible.has_value());
        REQUIRE(visible->size() == 3);
        CHECK(std::find(visible->begin(), visible->end(), "agent-003") != visible->end());
        auto nobody = store.get_visible_agents("nobody");
        REQUIRE(nobody.has_value());
        CHECK(nobody->size() == 3);
    }

    SECTION("RBAC disabled → an engine principal sees no agents (#6204), a human still sees all") {
        store.set_rbac_enabled_probe([] { return false; });
        auto engine = store.get_visible_agents("engine:vuln");
        REQUIRE(engine.has_value()); // present-EMPTY, never nullopt and never the fleet
        CHECK(engine->empty());
        auto human = store.get_visible_agents("admin");
        REQUIRE(human.has_value());
        CHECK(human->size() == 3);
    }

    SECTION("RBAC disabled → DISTINCT dedups an agent in multiple groups") {
        store.add_member(*gid_b, "agent-001"); // agent-001 now in A and B
        store.set_rbac_enabled_probe([] { return false; });
        auto v = store.get_visible_agents("admin");
        REQUIRE(v.has_value());
        CHECK(v->size() == 3);
    }
}

TEST_CASE("ManagementGroupStore: RBAC disabled → empty fleet yields empty set",
          "[pg][management_group][roles][rbac]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    store.set_rbac_enabled_probe([] { return false; });
    auto v = store.get_visible_agents("admin");
    REQUIRE(v.has_value());
    CHECK(v->empty());
}

TEST_CASE("ManagementGroupStore: find_group_by_name", "[pg][management_group][crud]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Service: CRM";
    g.membership_type = "dynamic";
    g.scope_expression = R"(tag:service == "CRM")";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());

    auto found = store.find_group_by_name("Service: CRM");
    REQUIRE(found.has_value());
    CHECK(found->id == *id);
    CHECK(found->name == "Service: CRM");
    CHECK(found->membership_type == "dynamic");

    auto not_found = store.find_group_by_name("Service: ERP");
    CHECK(!not_found.has_value());
}

TEST_CASE("ManagementGroupStore: update_group rejects self-parent",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "Self";
    g.membership_type = "static";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());

    ManagementGroup updated;
    updated.id = *id;
    updated.name = "Self";
    updated.membership_type = "static";
    updated.parent_id = *id; // attempt to become its own parent

    auto result = store.update_group(updated);
    REQUIRE(!result.has_value());
    CHECK(result.error().find("own parent") != std::string::npos);
}

TEST_CASE("ManagementGroupStore: update_group rejects re-parenting cycle",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "A";
    a.membership_type = "static";
    auto a_id = store.create_group(a);
    REQUIRE(a_id.has_value());

    ManagementGroup b;
    b.name = "B";
    b.membership_type = "static";
    b.parent_id = *a_id;
    auto b_id = store.create_group(b);
    REQUIRE(b_id.has_value());

    // Attempt to set A.parent = B, which would form the cycle A->B->A.
    ManagementGroup a_update;
    a_update.id = *a_id;
    a_update.name = "A";
    a_update.membership_type = "static";
    a_update.parent_id = *b_id;

    auto result = store.update_group(a_update);
    REQUIRE(!result.has_value());
    CHECK(result.error().find("cycle") != std::string::npos);
}

TEST_CASE("ManagementGroupStore: update_group rejects depth overflow",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    // Build a 5-deep chain: root -> L1 -> L2 -> L3 -> L4.
    std::string prev;
    std::vector<std::string> chain;
    for (int i = 0; i < 5; ++i) {
        ManagementGroup g;
        g.name = "L" + std::to_string(i);
        g.membership_type = "static";
        g.parent_id = prev;
        auto result = store.create_group(g);
        REQUIRE(result.has_value());
        chain.push_back(*result);
        prev = *result;
    }

    ManagementGroup orphan;
    orphan.name = "Orphan";
    orphan.membership_type = "static";
    auto orphan_id = store.create_group(orphan);
    REQUIRE(orphan_id.has_value());

    ManagementGroup reparent;
    reparent.id = *orphan_id;
    reparent.name = "Orphan";
    reparent.membership_type = "static";
    reparent.parent_id = chain.back();

    auto result = store.update_group(reparent);
    REQUIRE(!result.has_value());
    CHECK(result.error().find("depth") != std::string::npos);
}

TEST_CASE("ManagementGroupStore: recursive CTE terminates on injected 2-node cycle",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "Cycle-A";
    a.membership_type = "static";
    auto r1 = store.create_group(a);
    REQUIRE(r1.has_value());
    ManagementGroup b;
    b.name = "Cycle-B";
    b.membership_type = "static";
    b.parent_id = *r1;
    auto r2 = store.create_group(b);
    REQUIRE(r2.has_value());
    const std::string a_id = *r1, b_id = *r2;

    // Inject A.parent = B → the cycle A->B->A (a value the API rejects).
    exec_sql(db.dsn(), "UPDATE management_group_store.management_groups SET parent_id = '" + b_id +
                           "' WHERE id = '" + a_id + "'");

    // The bounded recursive CTE MUST terminate (not spin) and DISTINCT out any
    // phantom cycle IDs — the ADR-0042 cycle guard.
    auto descendants = store.get_descendant_ids(a_id);
    REQUIRE(descendants.has_value());
    CHECK(std::find(descendants->begin(), descendants->end(), b_id) != descendants->end());
    std::vector<std::string> sorted = *descendants;
    std::sort(sorted.begin(), sorted.end());
    CHECK(std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end());
}

TEST_CASE("ManagementGroupStore: recursive CTE terminates on injected 3-node cycle",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "Three-A";
    a.membership_type = "static";
    auto r1 = store.create_group(a);
    REQUIRE(r1.has_value());
    ManagementGroup b;
    b.name = "Three-B";
    b.membership_type = "static";
    b.parent_id = *r1;
    auto r2 = store.create_group(b);
    REQUIRE(r2.has_value());
    ManagementGroup c;
    c.name = "Three-C";
    c.membership_type = "static";
    c.parent_id = *r2;
    auto r3 = store.create_group(c);
    REQUIRE(r3.has_value());
    const std::string a_id = *r1, b_id = *r2, c_id = *r3;

    // Inject A.parent = C → A->B->C->A.
    exec_sql(db.dsn(), "UPDATE management_group_store.management_groups SET parent_id = '" + c_id +
                           "' WHERE id = '" + a_id + "'");

    auto descendants = store.get_descendant_ids(a_id);
    REQUIRE(descendants.has_value());
    CHECK(std::find(descendants->begin(), descendants->end(), b_id) != descendants->end());
    CHECK(std::find(descendants->begin(), descendants->end(), c_id) != descendants->end());
    CHECK(descendants->size() <= 3); // the depth bound keeps it small
    std::vector<std::string> dsorted = *descendants;
    std::sort(dsorted.begin(), dsorted.end());
    CHECK(std::adjacent_find(dsorted.begin(), dsorted.end()) == dsorted.end());

    // Ancestor walk from C must also terminate and return at most 3 unique IDs.
    auto ancestors = store.get_ancestor_ids(c_id);
    REQUIRE(ancestors.has_value());
    CHECK(ancestors->size() <= 3);
    std::vector<std::string> asorted = *ancestors;
    std::sort(asorted.begin(), asorted.end());
    CHECK(std::adjacent_find(asorted.begin(), asorted.end()) == asorted.end());
}

TEST_CASE("ManagementGroupStore: recursive CTE terminates on self-loop row",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "SelfLoop";
    a.membership_type = "static";
    auto r = store.create_group(a);
    REQUIRE(r.has_value());
    const std::string a_id = *r;

    // parent_id = id — the degenerate 1-row cycle.
    exec_sql(db.dsn(), "UPDATE management_group_store.management_groups SET parent_id = '" + a_id +
                           "' WHERE id = '" + a_id + "'");

    auto descendants = store.get_descendant_ids(a_id);
    REQUIRE(descendants.has_value());
    // A is its own child; the outer DISTINCT ... need not exclude it here, but
    // the walk terminates. Assert it does not blow up past the seed.
    CHECK(descendants->size() <= 1);
    auto ancestors = store.get_ancestor_ids(a_id);
    REQUIRE(ancestors.has_value());
    CHECK(ancestors->empty()); // self filtered by WHERE id <> $1
}

TEST_CASE("ManagementGroupStore: get_member_agents_in_subtrees terminates on injected cycle",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup a;
    a.name = "SubCyc-A";
    a.membership_type = "static";
    auto r1 = store.create_group(a);
    REQUIRE(r1.has_value());
    ManagementGroup b;
    b.name = "SubCyc-B";
    b.membership_type = "static";
    b.parent_id = *r1;
    auto r2 = store.create_group(b);
    REQUIRE(r2.has_value());
    const std::string a_id = *r1, b_id = *r2;
    REQUIRE(store.add_member(a_id, "agent-a").has_value());
    REQUIRE(store.add_member(b_id, "agent-b").has_value());

    exec_sql(db.dsn(), "UPDATE management_group_store.management_groups SET parent_id = '" + b_id +
                           "' WHERE id = '" + a_id + "'");

    auto members = store.get_member_agents_in_subtrees({a_id});
    REQUIRE(members.has_value()); // terminates (no hang), fully-read result
    CHECK(std::find(members->begin(), members->end(), "agent-a") != members->end());
    CHECK(std::find(members->begin(), members->end(), "agent-b") != members->end());
}

TEST_CASE("ManagementGroupStore: update_group accepts reparent-to-root",
          "[pg][management_group][hierarchy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup root;
    root.name = "RootParent";
    root.membership_type = "static";
    auto root_id = store.create_group(root);
    REQUIRE(root_id.has_value());

    ManagementGroup child;
    child.name = "MovableChild";
    child.membership_type = "static";
    child.parent_id = *root_id;
    auto child_id = store.create_group(child);
    REQUIRE(child_id.has_value());

    ManagementGroup moved;
    moved.id = *child_id;
    moved.name = "MovableChild";
    moved.membership_type = "static";
    moved.parent_id = "";
    auto result = store.update_group(moved);
    REQUIRE(result.has_value());

    auto retrieved = store.get_group(*child_id);
    REQUIRE(retrieved.has_value());
    CHECK(retrieved->parent_id.empty());
}

TEST_CASE("ManagementGroupStore: create_group rejects caller-supplied self-parent",
          "[pg][management_group][hierarchy][cycle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.id = "abcdef012345"; // caller-supplied id
    g.parent_id = g.id;    // self-parent
    g.name = "SelfCreate";
    g.membership_type = "static";

    auto result = store.create_group(g);
    REQUIRE(!result.has_value());
    CHECK(result.error().find("own parent") != std::string::npos);
}

TEST_CASE("ManagementGroupStore: cascade delete removes members and roles",
          "[pg][management_group][cascade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};

    ManagementGroup g;
    g.name = "CascadeTest";
    g.membership_type = "static";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    store.add_member(*group_id, "agent-001");

    GroupRoleAssignment a;
    a.group_id = *group_id;
    a.principal_type = "user";
    a.principal_id = "bob";
    a.role_name = "Viewer";
    store.assign_role(a);

    store.delete_group(*group_id);

    auto members = store.get_members(*group_id);
    CHECK(members.empty());

    auto roles = store.get_group_roles(*group_id);
    CHECK(roles.empty());
}

// #7074 (C1): validate_new_group exposes the pre-insert refusals of create_group so a caller can refuse
// BEFORE writing an audit row. create_group runs the same function, so each refusal text is identical.
TEST_CASE("ManagementGroupStore: validate_new_group refusals match create_group text, write nothing",
          "[pg][management_group][crud][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    const auto baseline = store.list_groups_checked();
    REQUIRE(baseline.has_value());

    // Each case: the input, and the exact text create_group has always returned for it.
    ManagementGroup empty_name;
    empty_name.membership_type = "static";

    ManagementGroup self_parent;
    self_parent.id = "abcdef012345";
    self_parent.parent_id = self_parent.id;
    self_parent.name = "SelfParent";
    self_parent.membership_type = "static";

    ManagementGroup missing_parent;
    missing_parent.name = "OrphanChild";
    missing_parent.parent_id = "does-not-exist";
    missing_parent.membership_type = "static";

    // A chain of five groups, the five levels below the root the manual allows (the deepest has
    // four ancestors): a child below it exceeds the cap, as it does when re-parenting there.
    std::string prev_id;
    for (int i = 0; i < 5; ++i) {
        ManagementGroup g;
        g.name = "Chain " + std::to_string(i);
        g.membership_type = "static";
        g.parent_id = prev_id;
        auto r = store.create_group(g);
        REQUIRE(r.has_value());
        prev_id = *r;
    }
    ManagementGroup too_deep;
    too_deep.name = "Chain 5";
    too_deep.parent_id = prev_id;
    too_deep.membership_type = "static";

    const auto after_chain = store.list_groups_checked();
    REQUIRE(after_chain.has_value());
    REQUIRE(after_chain->size() == baseline->size() + 5);

    struct Case {
        const ManagementGroup* group;
        const char* text;
    };
    const Case cases[] = {
        {&empty_name, "group name cannot be empty"},
        {&self_parent, "group cannot be its own parent"},
        {&missing_parent, "parent group not found"},
        {&too_deep, "maximum hierarchy depth (5) exceeded"},
    };
    for (const auto& c : cases) {
        INFO("expected refusal: " << c.text);
        auto v = store.validate_new_group(*c.group);
        REQUIRE(!v.has_value());
        CHECK(v.error() == c.text);

        // create_group re-runs the same checks and returns the identical text.
        auto created = store.create_group(*c.group);
        REQUIRE(!created.has_value());
        CHECK(created.error() == c.text);
    }

    // Neither call wrote a row.
    const auto after = store.list_groups_checked();
    REQUIRE(after.has_value());
    CHECK(after->size() == after_chain->size());
}

TEST_CASE("ManagementGroupStore: validate_new_group accepts valid input without writing",
          "[pg][management_group][crud][mgmt-audit-first]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    ManagementGroup parent;
    parent.name = "ValidateParent";
    parent.membership_type = "static";
    auto parent_id = store.create_group(parent);
    REQUIRE(parent_id.has_value());

    const auto baseline = store.list_groups_checked();
    REQUIRE(baseline.has_value());

    ManagementGroup root;
    root.name = "ValidateRoot";
    root.membership_type = "static";
    ManagementGroup child;
    child.name = "ValidateChild";
    child.parent_id = *parent_id;
    child.membership_type = "static";

    CHECK(store.validate_new_group(root).has_value());
    CHECK(store.validate_new_group(child).has_value());
    // A name conflict is a write-time outcome, not a pre-insert check: validation does not see it.
    ManagementGroup dup;
    dup.name = "ValidateParent";
    dup.membership_type = "static";
    CHECK(store.validate_new_group(dup).has_value());

    const auto after = store.list_groups_checked();
    REQUIRE(after.has_value());
    CHECK(after->size() == baseline->size());
    CHECK(!store.find_group_by_name("ValidateRoot").has_value());
    CHECK(!store.find_group_by_name("ValidateChild").has_value());

    // create_group still creates on the same inputs, and still reports the conflict itself.
    auto root_id = store.create_group(root);
    REQUIRE(root_id.has_value());
    auto child_id = store.create_group(child);
    REQUIRE(child_id.has_value());
    auto child_row = store.get_group(*child_id);
    REQUIRE(child_row.has_value());
    CHECK(child_row->parent_id == *parent_id);
    auto dup_result = store.create_group(dup);
    REQUIRE(!dup_result.has_value());
    CHECK(dup_result.error() == "a group with that name already exists");
}

// No database: the not-open refusal comes first and is the same text from both entry points.
TEST_CASE("ManagementGroupStore: validate_new_group and create_group refuse a closed store alike",
          "[management_group][degrade][mgmt-audit-first]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    ManagementGroup g;
    g.name = "ClosedStore";
    g.membership_type = "static";
    auto v = store.validate_new_group(g);
    REQUIRE(!v.has_value());
    CHECK(v.error() == "database not open");
    auto c = store.create_group(g);
    REQUIRE(!c.has_value());
    CHECK(c.error() == "database not open");
}

// Degrade-distinguishable fail-closed path (ADR-0042). Deliberately NOT [pg]:
// it needs NO database — a construct-invalid pool makes is_open() false, and
// every confinement read must then report a degrade (nullopt / unexpected),
// NEVER a silent empty. This is the load-bearing property RbacStore consumes as
// DenyAll, so it must hold in every shard.
TEST_CASE("ManagementGroupStore: confinement reads degrade-distinguishable when store not open",
          "[management_group][degrade]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    CHECK(!store.get_agent_groups("agent-x").has_value());
    CHECK(!store.get_ancestor_ids("group-x").has_value());
    CHECK(!store.get_descendant_ids("group-x").has_value());
    CHECK(!store.get_visible_agents("user-x").has_value());
    CHECK(!store.get_assignments_for_principal("user-x", {}).has_value());
    // A non-empty seed set must report the degrade (a silent empty deny-set is
    // the fail-OPEN ADR-0042 exists to prevent).
    CHECK(!store.get_member_agents_in_subtrees({"group-x"}).has_value());
    // Empty seeds is a genuine no-query empty, not a degrade.
    auto empty = store.get_member_agents_in_subtrees({});
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
}

// #1762: a member-read degrade must be distinguishable from a genuinely
// empty group. get_members_checked() reports the degrade (nullopt); the
// LEGACY get_members() stays fail-soft (empty vector) for its render-only
// callers, but MUST NOT be mistaken for "the group has zero members" by any
// caller that needs to fail closed instead (dex_perf_api's group_trend,
// verify_api's compare — both now use get_members_checked).
TEST_CASE("ManagementGroupStore: get_members_checked degrades on a closed store, "
         "get_members stays fail-soft (#1762)",
         "[management_group][degrade]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    CHECK(!store.get_members_checked("group-x").has_value());
    // The legacy wrapper renders the SAME degrade as an empty vector — that is
    // the documented fail-soft behaviour, not a regression.
    CHECK(store.get_members("group-x").empty());
}

// #1762 (governance round-2): a group-row read degrade must be distinguishable
// from a genuine not-found. get_group_checked() reports the degrade
// (unexpected); the LEGACY get_group() stays fail-soft (nullopt, collapsing
// the two) for callers that keep the old semantics (parent-id validation in
// create_group/update_group), but MUST NOT be mistaken for "no such group" by
// a caller that needs to fail closed instead (the REST GET route and its MCP
// twin, both now on get_group_checked).
TEST_CASE("ManagementGroupStore: get_group_checked degrades on a closed store, "
         "get_group stays fail-soft (#1762)",
         "[management_group][degrade]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    CHECK(!store.get_group_checked("group-x").has_value());
    // The legacy wrapper renders the SAME degrade as nullopt — that is the
    // documented fail-soft behaviour, not a regression.
    CHECK(!store.get_group("group-x").has_value());
}

TEST_CASE("ManagementGroupStore: get_group_checked distinguishes a genuine "
         "not-found from a degrade on an open store (#1762)",
         "[pg][management_group][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    // A genuine not-found on a healthy store is a value (present, nullopt
    // inside) — never `unexpected`.
    auto missing = store.get_group_checked("deadbeef0000");
    REQUIRE(missing.has_value());
    CHECK(!missing->has_value());

    ManagementGroup g;
    g.name = "get-group-checked-found";
    g.membership_type = "static";
    g.created_by = "tester";
    auto created = store.create_group(g);
    REQUIRE(created.has_value());

    auto found = store.get_group_checked(*created);
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    CHECK((*found)->name == "get-group-checked-found");
}


// #7858: the role LISTING is the remediation read for a leftover row, so a degrade must never read
// as "this group has no roles". get_group_roles_checked() reports it; the legacy get_group_roles()
// stays fail-soft (empty vector) for the fixtures that only count rows.
TEST_CASE("ManagementGroupStore: get_group_roles_checked degrades on a closed store, "
          "get_group_roles stays fail-soft (#7858)",
          "[management_group][degrade][roles]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    CHECK(!store.get_group_roles_checked("deadbeef0000").has_value());
    CHECK(store.get_group_roles("deadbeef0000").empty());
    // Two degraded reads, two counts: the fail-soft wrapper delegates to the checked read.
    CHECK(metrics
              .counter("yuzu_server_mgmt_group_read_degrade_total", {{"reason", "store_not_open"}})
              .value() == 2.0);
}

TEST_CASE("ManagementGroupStore: get_group_roles_checked separates an empty group from a "
          "populated one and still lists a leftover row (#7858)",
          "[pg][management_group][degrade][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    ManagementGroup g;
    g.name = "roles-checked";
    g.membership_type = "static";
    g.created_by = "tester";
    auto group_id = store.create_group(g);
    REQUIRE(group_id.has_value());

    // A genuinely empty group, and a group id that names nothing, are values, never `unexpected`.
    auto empty = store.get_group_roles_checked(*group_id);
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
    auto absent = store.get_group_roles_checked("deadbeef0000");
    REQUIRE(absent.has_value());
    CHECK(absent->empty());

    GroupRoleAssignment viewer{*group_id, "user", "alice", "Viewer"};
    REQUIRE(store.assign_role(viewer).has_value());
    // Planted by SQL: the store refuses a group-scoped ITServiceOwner. The listing is unfiltered.
    yuzu::test::plant_group_role_row_confirmed(
        db.dsn(), store, GroupRoleAssignment{*group_id, "user", "bob", "ITServiceOwner"});

    auto roles = store.get_group_roles_checked(*group_id);
    REQUIRE(roles.has_value());
    REQUIRE(roles->size() == 2);
    CHECK((*roles)[0].role_name == "ITServiceOwner"); // ORDER BY role_name
    CHECK((*roles)[1].role_name == "Viewer");
}

// The groups page reads the tree and the per-group member counts through degrade-distinguishable
// twins, so a failed read cannot render as "no groups" or "0 members".
TEST_CASE("ManagementGroupStore: list_groups_checked and count_members_by_group_checked degrade "
          "on a closed store; list_groups stays fail-soft",
          "[management_group][degrade]") {
    PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
    ManagementGroupStore store{pool};
    REQUIRE(!store.is_open());

    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    CHECK(!store.list_groups_checked().has_value());
    CHECK(!store.count_members_by_group_checked().has_value());
    CHECK(store.list_groups().empty());
    // Three degraded reads, three counts: the legacy list_groups() now delegates to the checked
    // twin, so its degrade is counted too (it was silent before).
    CHECK(metrics
              .counter("yuzu_server_mgmt_group_read_degrade_total", {{"reason", "store_not_open"}})
              .value() == 3.0);
}

TEST_CASE("ManagementGroupStore: a failed query degrades both checked reads and is counted",
          "[pg][management_group][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);
    const auto query_errors = [&] {
        return metrics
            .counter("yuzu_server_mgmt_group_read_degrade_total", {{"reason", "query_error"}})
            .value();
    };

    // DROP ... CASCADE on the groups table removes only the foreign keys that reference it, so
    // the members table survives: the group list degrades while the member counts still answer.
    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_groups CASCADE");
    CHECK(!store.list_groups_checked().has_value());
    CHECK(query_errors() == 1.0);
    CHECK(store.count_members_by_group_checked().has_value());

    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_group_members");
    CHECK(!store.count_members_by_group_checked().has_value());
    CHECK(query_errors() == 2.0);
}

TEST_CASE("ManagementGroupStore: a pool timeout degrades the checked group-role listing and is "
          "counted (#7858)",
          "[pg][management_group][degrade][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    auto held = pool.acquire(); // the one connection of this pool
    REQUIRE(held);
    CHECK(!store.get_group_roles_checked("deadbeef0000").has_value());
    CHECK(metrics
              .counter("yuzu_server_mgmt_group_read_degrade_total",
                       {{"reason", "pool_acquire_timeout"}})
              .value() == 1.0);
}

TEST_CASE("ManagementGroupStore: a failed group-role query degrades the checked listing and is "
          "counted (#7858)",
          "[pg][management_group][degrade][roles]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    store.set_metrics(&metrics);

    exec_sql(db.dsn(), "DROP TABLE management_group_store.management_group_roles");
    CHECK(!store.get_group_roles_checked("deadbeef0000").has_value());
    CHECK(metrics
              .counter("yuzu_server_mgmt_group_read_degrade_total", {{"reason", "query_error"}})
              .value() == 1.0);
}

TEST_CASE("ManagementGroupStore: list_groups_checked lists groups and "
          "count_members_by_group_checked counts members in one read",
          "[pg][management_group][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    const auto baseline = store.list_groups_checked();
    REQUIRE(baseline.has_value());

    ManagementGroup full;
    full.name = "counts-full";
    full.membership_type = "static";
    full.created_by = "tester";
    auto full_id = store.create_group(full);
    REQUIRE(full_id.has_value());
    ManagementGroup empty;
    empty.name = "counts-empty";
    empty.membership_type = "static";
    empty.created_by = "tester";
    auto empty_id = store.create_group(empty);
    REQUIRE(empty_id.has_value());
    REQUIRE(store.add_member(*full_id, "agent-a").has_value());
    REQUIRE(store.add_member(*full_id, "agent-b").has_value());
    REQUIRE(store.add_member(*full_id, "agent-c").has_value());

    const auto groups = store.list_groups_checked();
    REQUIRE(groups.has_value());
    CHECK(groups->size() == baseline->size() + 2);

    const auto counts = store.count_members_by_group_checked();
    REQUIRE(counts.has_value());
    REQUIRE(counts->contains(*full_id));
    CHECK(counts->at(*full_id) == 3);
    CHECK_FALSE(counts->contains(*empty_id));
}

// ── delete_group_recording_grants: the delete and the list of grants it removes see the same rows ──

namespace {
GroupRoleAssignment dg_grant(const std::string& group, const std::string& who,
                             const std::string& role) {
    GroupRoleAssignment a;
    a.group_id = group;
    a.principal_type = "user";
    a.principal_id = who;
    a.role_name = role;
    return a;
}
std::string dg_group(ManagementGroupStore& store, const std::string& name,
                     const std::string& parent = {}) {
    ManagementGroup g;
    g.name = name;
    g.parent_id = parent;
    g.membership_type = "static";
    g.created_by = "tester";
    auto id = store.create_group(g);
    REQUIRE(id.has_value());
    return *id;
}
} // namespace

TEST_CASE("ManagementGroupStore: delete_group_recording_grants returns the grants of the group "
          "and every descendant, ordered, and leaves other groups alone",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "dg-parent");
    const auto child = dg_group(store, "dg-child", parent);
    const auto grandchild = dg_group(store, "dg-grandchild", child);
    const auto other = dg_group(store, "dg-other");
    REQUIRE(store.assign_role(dg_grant(parent, "bob", "Viewer")).has_value());
    REQUIRE(store.assign_role(dg_grant(parent, "alice", "Operator")).has_value());
    REQUIRE(store.assign_role(dg_grant(grandchild, "carol", "Operator")).has_value());
    REQUIRE(store.assign_role(dg_grant(other, "dave", "Viewer")).has_value());

    auto res = store.delete_group_recording_grants(parent, 100);
    REQUIRE(res.has_value());
    CHECK(res->total == 3);
    REQUIRE(res->grants.size() == 3);
    std::vector<std::string> got;
    for (const auto& g : res->grants)
        got.push_back(g.group_id + "|" + g.principal_id + "|" + g.role_name);
    std::vector<std::string> want{parent + "|alice|Operator", parent + "|bob|Viewer",
                                  grandchild + "|carol|Operator"};
    std::sort(want.begin(), want.end());
    // Ordered by group id first, so compare as sets of the same rows in the store's order.
    auto sorted = got;
    std::sort(sorted.begin(), sorted.end());
    CHECK(sorted == want);
    CHECK(std::is_sorted(res->grants.begin(), res->grants.end(), [](const auto& a, const auto& b) {
        return std::tie(a.group_id, a.principal_type, a.principal_id, a.role_name) <
               std::tie(b.group_id, b.principal_type, b.principal_id, b.role_name);
    }));

    CHECK_FALSE(store.get_group(parent).has_value());
    CHECK_FALSE(store.get_group(child).has_value());
    CHECK_FALSE(store.get_group(grandchild).has_value());
    CHECK(store.get_group(other).has_value());
    CHECK(store.get_group_roles(other).size() == 1);
}

TEST_CASE("ManagementGroupStore: delete_group_recording_grants reports the full count when the "
          "list is cut at the limit",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto gid = dg_group(store, "dg-limit");
    for (int i = 0; i < 7; ++i)
        REQUIRE(store.assign_role(dg_grant(gid, "user" + std::to_string(i), "Viewer")).has_value());

    auto res = store.delete_group_recording_grants(gid, 3);
    REQUIRE(res.has_value());
    CHECK(res->total == 7);
    CHECK(res->grants.size() == 3);
    CHECK_FALSE(store.get_group(gid).has_value()); // all seven grants went with the group
}

TEST_CASE("ManagementGroupStore: delete_group_recording_grants refuses the root, an unknown group "
          "and a failed read, and deletes nothing on a failure",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    auto root = store.delete_group_recording_grants(ManagementGroupStore::kRootGroupId, 10);
    REQUIRE_FALSE(root.has_value());
    CHECK(root.error() == "cannot delete root group");
    auto missing = store.delete_group_recording_grants("deadbeef0000", 10);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == "group not found");
    CHECK_FALSE(mgmt_group_error_is_store_fault(missing.error()));

    const auto gid = dg_group(store, "dg-fail");
    REQUIRE(store.assign_role(dg_grant(gid, "alice", "Operator")).has_value());
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult d{PQexec(conn.get(), "ALTER TABLE management_group_store.management_group_roles "
                                      "RENAME TO mg_roles_renamed")};
        REQUIRE(d.ok());
    }
    auto failed = store.delete_group_recording_grants(gid, 10);
    REQUIRE_FALSE(failed.has_value());
    CHECK(mgmt_group_error_is_store_fault(failed.error()));
    CHECK(failed.error().find("mg_roles_renamed") == std::string::npos);
    CHECK(failed.error().find("ERROR") == std::string::npos);
    CHECK(store.get_group(gid).has_value()); // rolled back: nothing deleted
}

namespace {

/// An open transaction on its own pooled connection that holds whatever `sql` took, until
/// `commit()` / `rollback()` (the destructor rolls back, so a failing REQUIRE cannot leave a lock
/// behind or hang a joining worker: declare it BEFORE the `yuzu::test::Workers` that wait on it).
class OpenTxn {
public:
    OpenTxn(PgPool& pool, const std::string& sql) : lease_(pool.acquire()) {
        REQUIRE(lease_);
        PgResult b{PQexec(lease_.get(), "BEGIN")};
        REQUIRE(b.ok());
        open_ = true;
        PgResult r{PQexec(lease_.get(), sql.c_str())};
        REQUIRE(r.ok());
    }
    OpenTxn(const OpenTxn&) = delete;
    OpenTxn& operator=(const OpenTxn&) = delete;
    ~OpenTxn() { finish("ROLLBACK"); }
    /// The id of this transaction, as the text `pg_locks.transactionid` is compared with.
    std::string xid() {
        PgResult r{PQexec(lease_.get(), "SELECT pg_current_xact_id()::xid::text")};
        REQUIRE(r.ok());
        return PQgetvalue(r.get(), 0, 0);
    }
    void commit() { finish("COMMIT"); }
    void rollback() { finish("ROLLBACK"); }
    /// Run one more statement in the open transaction. False when it failed; the SQLSTATE of the
    /// failure is then `last_sqlstate()` (the transaction is aborted and `rollback()` ends it).
    bool try_statement(const std::string& sql) {
        PgResult r{PQexec(lease_.get(), sql.c_str())};
        const char* st = r.get() ? PQresultErrorField(r.get(), PG_DIAG_SQLSTATE) : nullptr;
        last_sqlstate_ = st ? st : "";
        return r.ok();
    }
    [[nodiscard]] const std::string& last_sqlstate() const { return last_sqlstate_; }

private:
    void finish(const char* sql) noexcept {
        if (!open_)
            return;
        open_ = false;
        PgResult r{PQexec(lease_.get(), sql)};
        if (!r.ok())
            std::fprintf(stderr, "OpenTxn: %s failed\n", sql);
    }
    PgPool::Lease lease_;
    bool open_{false};
    std::string last_sqlstate_;
};

std::string grant_insert_sql(const std::string& group, const std::string& who) {
    return "INSERT INTO management_group_store.management_group_roles "
           "(group_id, principal_type, principal_id, role_name) VALUES ('" +
           group + "', 'user', '" + who + "', 'Viewer')";
}

/// True once some backend is waiting for the transaction `xid` to end.
bool wait_for_waiter_on_xid(PgPool& pool, const std::string& xid) {
    const auto end = std::chrono::steady_clock::now() + yuzu::test::kLockWaitDeadline;
    const std::string sql = "SELECT count(*) FROM pg_locks WHERE locktype = 'transactionid' AND "
                            "NOT granted AND transactionid::text = '" +
                            xid + "'";
    while (std::chrono::steady_clock::now() < end) {
        if (auto probe = pool.try_acquire_for(std::chrono::milliseconds(100))) {
            PgResult r{PQexec(probe.get(), sql.c_str())};
            if (r.ok() && PQntuples(r.get()) == 1 && std::atoi(PQgetvalue(r.get(), 0, 0)) > 0)
                return true;
        }
        std::this_thread::sleep_for(yuzu::test::kLockWaitPoll);
    }
    return false;
}

/// How many backends of this database wait on a row lock: the first waiter on a row waits on the
/// holder's transaction (`transactionid`), later ones queue on the row's tuple lock (`tuple`).
int transaction_waiters(PgPool& pool) {
    auto probe = pool.try_acquire_for(std::chrono::milliseconds(500));
    if (!probe)
        return -1;
    PgResult r{PQexec(probe.get(),
                      "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                      "AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple')")};
    return r.ok() && PQntuples(r.get()) == 1 ? std::atoi(PQgetvalue(r.get(), 0, 0)) : -1;
}

/// True once at least `n` backends of this database are waiting on a row lock.
bool wait_for_transaction_waiters(PgPool& pool, int n) {
    const auto end = std::chrono::steady_clock::now() + yuzu::test::kLockWaitDeadline;
    while (std::chrono::steady_clock::now() < end) {
        if (transaction_waiters(pool) >= n)
            return true;
        std::this_thread::sleep_for(yuzu::test::kLockWaitPoll);
    }
    return false;
}

} // namespace

TEST_CASE("ManagementGroupStore: a grant insert in flight on the group makes the delete wait and "
          "then list the grant",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto gid = dg_group(store, "dg-race");
    REQUIRE(store.assign_role(dg_grant(gid, "alice", "Operator")).has_value());

    // An uncommitted insert of a grant on the group holds a KEY SHARE lock on the group row. The
    // delete locks the group FOR UPDATE, so it waits for the insert and then sees the grant.
    OpenTxn writer(pool, grant_insert_sql(gid, "latecomer"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> res;
    yuzu::test::Workers workers([&] { writer.rollback(); });
    workers.add([&] { res = store.delete_group_recording_grants(gid, 100); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    writer.commit();
    workers.join_all();

    REQUIRE(res.has_value());
    CHECK(res->outcome == ManagementGroupStore::DeleteOutcome::kCommitted);
    CHECK(res->total == 2);
    bool saw_latecomer = false;
    for (const auto& g : res->grants)
        saw_latecomer = saw_latecomer || g.principal_id == "latecomer";
    CHECK(saw_latecomer);
    CHECK_FALSE(store.get_group(gid).has_value());
}

TEST_CASE("ManagementGroupStore: a group created under the subtree while the delete waited for "
          "its first lock is locked by the next pass, so its grant is listed",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "dg-window-parent");

    // writer1 holds KEY SHARE on the parent: the delete's FIRST lock pass (whose snapshot is
    // already taken) waits for it.
    OpenTxn writer1(pool, grant_insert_sql(parent, "first"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> res;
    yuzu::test::Workers workers([&] { writer1.rollback(); });
    workers.add([&] { res = store.delete_group_recording_grants(parent, 100); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));

    // In that window a child appears under the parent and a second writer holds an uncommitted
    // grant on it. The first pass never saw the child; a second pass locks it and waits there.
    const auto child = dg_group(store, "dg-window-child", parent);
    OpenTxn writer2(pool, grant_insert_sql(child, "second"));
    const std::string xid2 = writer2.xid();
    writer1.commit();
    // The delete is now waiting for writer2 (the transaction that holds the child's grant).
    REQUIRE(wait_for_waiter_on_xid(pool, xid2));
    writer2.commit();
    workers.join_all();

    REQUIRE(res.has_value());
    CHECK(res->total == 2);
    std::set<std::string> who;
    for (const auto& g : res->grants)
        who.insert(g.principal_id);
    CHECK(who == std::set<std::string>{"first", "second"}); // the child's grant is listed
    CHECK_FALSE(store.get_group(parent).has_value());
    CHECK_FALSE(store.get_group(child).has_value());
}

TEST_CASE("ManagementGroupStore: a grant added to a locked descendant waits for the delete and is "
          "refused after it, never removed unlisted",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "dg-lock-parent");
    const auto d1 = dg_group(store, "dg-lock-d1", parent);
    const auto d2 = dg_group(store, "dg-lock-d2", parent);
    std::vector<std::string> ids{parent, d1, d2};
    std::sort(ids.begin(), ids.end());
    // The locks are taken in id order: park the delete at the LAST id (a held grant insert there)
    // with the earlier ids already locked, then try to grant a role on the FIRST id.
    const std::string last = ids.back();
    const std::string first = ids.front();
    OpenTxn holder(pool, grant_insert_sql(last, "holder"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> res;
    std::expected<void, std::string> late;
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { res = store.delete_group_recording_grants(parent, 100); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    workers.add([&] { late = store.assign_role(dg_grant(first, "late", "Viewer")); });
    // Two backends now wait: the delete (on the holder) and the grant (on the delete).
    REQUIRE(wait_for_transaction_waiters(pool, 2));
    holder.commit();
    workers.join_all();

    REQUIRE(res.has_value());
    CHECK(res->total == 1); // only the holder's grant: the late one was not in the delete
    CHECK_FALSE(late.has_value()); // it failed its key check once the group was gone
    CHECK_FALSE(store.get_group(parent).has_value());
}

TEST_CASE("ManagementGroupStore: deleting a parent and its child at the same time loses no grant "
          "and records each grant once",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "dg-both-parent");
    const auto child = dg_group(store, "dg-both-child", parent);
    REQUIRE(store.assign_role(dg_grant(parent, "p-user", "Viewer")).has_value());
    REQUIRE(store.assign_role(dg_grant(child, "c-user", "Viewer")).has_value());

    OpenTxn holder(pool, grant_insert_sql(child, "holder"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> r_parent, r_child;
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { r_parent = store.delete_group_recording_grants(parent, 100); });
    workers.add([&] { r_child = store.delete_group_recording_grants(child, 100); });
    // Both deletes need the child's row (the parent's delete locks the whole subtree), so both
    // park behind the holder; releasing it only then makes the outcome independent of timing.
    REQUIRE(wait_for_transaction_waiters(pool, 2));
    holder.commit();
    workers.join_all();

    // Whichever delete won the child, it is deleted once: the other either did not see it or
    // answers "not found". No grant is listed twice and none is missing.
    std::multiset<std::string> seen;
    for (const auto* r : {&r_parent, &r_child}) {
        if (r->has_value())
            for (const auto& g : (*r)->grants)
                seen.insert(g.principal_id);
        else
            CHECK(((*r).error() == "group not found" ||
                   mgmt_group_error_is_store_fault((*r).error())));
    }
    CHECK(seen.count("c-user") == 1);
    CHECK(seen.count("holder") == 1);
    CHECK(seen.count("p-user") == (r_parent.has_value() ? 1u : 0u));
    CHECK_FALSE(store.get_group(child).has_value()); // gone however the two interleaved
    CHECK_FALSE((store.get_group(parent).has_value() && r_parent.has_value()));
}

TEST_CASE("ManagementGroupStore: an unacknowledged COMMIT is resolved by the transaction status; "
          "only 'committed' with the group gone is a delete",
          "[pg][management_group][delete_grants]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    using XactStatus = ManagementGroupStore::XactStatusFaultForTest;
    using Outcome = ManagementGroupStore::DeleteOutcome;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    int fired = 0; // declared before the store, which holds hooks that capture it
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    SECTION("it did commit and pg_xact_status says so: committed") {
        const auto gid = dg_group(store, "dg-lost-ack");
        REQUIRE(store.assign_role(dg_grant(gid, "alice", "Operator")).has_value());
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit,
                                        [&fired] { ++fired; });
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
        CHECK(res->total == 1);
        CHECK(res->grants.size() == 1);
        CHECK(fired == 1);
        CHECK_FALSE(store.get_group(gid).has_value());
    }
    SECTION("it aborted and pg_xact_status says so: rolled back, definitively") {
        const auto gid = dg_group(store, "dg-failed-commit");
        REQUIRE(store.assign_role(dg_grant(gid, "alice", "Operator")).has_value());
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kRolledBack);
        CHECK(store.get_group(gid).has_value());
        CHECK(store.get_group_roles(gid).size() == 1); // nothing was removed
    }
    SECTION("pg_xact_status unavailable and the group is gone: unknown, never committed") {
        // A group that is gone may have been deleted by a different transaction, so without a
        // "committed" status the gone read confirms nothing.
        const auto gid = dg_group(store, "dg-status-gone");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kSkip);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK_FALSE(store.get_group(gid).has_value());
    }
    SECTION("pg_xact_status unavailable and the group is still there: unknown, never rolled back") {
        // The CHAOS-1b shape: after a client-observed failure a row that is still present does
        // not prove the transaction aborted (it may land later).
        const auto gid = dg_group(store, "dg-status-present");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete, {}, XactStatus::kSkip);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(store.get_group(gid).has_value());
    }
    SECTION("pg_xact_status unavailable and the group table is broken: unknown, no read is made") {
        // kSkip answers unknown before any read, so the broken table is never touched by the
        // resolution (the hook runs, proving the break happened first).
        const auto gid = dg_group(store, "dg-status-read-fails");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete, [&db, &fired] {
            ++fired;
            PgConn conn{PQconnectdb(db.dsn().c_str())};
            CHECK(PQstatus(conn.get()) == CONNECTION_OK);
            PgResult d{PQexec(conn.get(), "ALTER TABLE management_group_store.management_groups "
                                          "RENAME TO mg_renamed")};
            CHECK(d.ok());
        }, XactStatus::kSkip);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(fired == 1);
        CHECK(res->outcome == Outcome::kUnknown);
    }
    SECTION("the hook is off by default") {
        const auto gid = dg_group(store, "dg-no-fault");
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
    }
}

TEST_CASE("ManagementGroupStore: an exception inside the delete transaction rolls it back and is "
          "the fixed fault; a lock set that never settles is refused",
          "[pg][management_group][delete_grants]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto gid = dg_group(store, "dg-throws");
    REQUIRE(store.assign_role(dg_grant(gid, "alice", "Operator")).has_value());

    SECTION("a throw after the delete statement") {
        store.set_commit_fault_for_test(Fault::kThrowAfterDelete);
        yuzu::test::LogCapture cap(spdlog::level::err);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE_FALSE(res.has_value());
        CHECK(mgmt_group_error_is_store_fault(res.error()));
        CHECK(res.error().find("test fault") == std::string::npos); // never the cause
        CHECK(cap.text().find("test fault: thrown inside the delete transaction") !=
              std::string::npos);
        CHECK(store.get_group(gid).has_value());
        CHECK(store.get_group_roles(gid).size() == 1);
    }
    SECTION("the lock set never settles") {
        store.set_commit_fault_for_test(Fault::kNeverSettle);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE_FALSE(res.has_value());
        CHECK(mgmt_group_error_is_store_fault(res.error()));
        CHECK(store.get_group(gid).has_value());
    }
}

TEST_CASE("ManagementGroupStore: a limit of 0 is read as 1 and the total is still the whole count",
          "[pg][management_group][delete_grants]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto gid = dg_group(store, "dg-limit-zero");
    for (int i = 0; i < 4; ++i)
        REQUIRE(store.assign_role(dg_grant(gid, "u" + std::to_string(i), "Viewer")).has_value());
    auto res = store.delete_group_recording_grants(gid, 0);
    REQUIRE(res.has_value());
    CHECK(res->grants.size() == 1);
    CHECK(res->total == 4);
}

// ── update_group: the cycle check and the UPDATE run in one transaction with the rows locked ──

namespace {
std::string row_lock_sql(const std::string& id) {
    return "SELECT 1 FROM management_group_store.management_groups WHERE id = '" + id +
           "' FOR UPDATE";
}
ManagementGroup with_parent(ManagementGroupStore& store, const std::string& id,
                            const std::string& parent) {
    auto g = store.get_group(id);
    REQUIRE(g.has_value());
    g->parent_id = parent;
    return *g;
}
} // namespace

TEST_CASE("ManagementGroupStore: two concurrent re-parents that would form a cycle together leave "
          "exactly one committed and the tree acyclic",
          "[pg][management_group][update_group_race]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto a = dg_group(store, "ug-a");
    const auto b = dg_group(store, "ug-b");
    // Each update needs both rows (the group it moves and the new parent), locked in id order.
    // A holder on the LOWER id parks both updates on the same row until it commits.
    const std::string lower = std::min(a, b);
    OpenTxn holder(pool, row_lock_sql(lower));
    std::expected<void, std::string> a_under_b, b_under_a;
    // Read both rows on this thread, declared before `workers` so they outlive its join:
    // with_parent asserts, and Catch2 assertions are not thread-safe on a worker.
    const auto a_moved = with_parent(store, a, b);
    const auto b_moved = with_parent(store, b, a);
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { a_under_b = store.update_group(a_moved); });
    workers.add([&] { b_under_a = store.update_group(b_moved); });
    REQUIRE(wait_for_transaction_waiters(pool, 2));
    holder.commit();
    workers.join_all();

    // Exactly one committed; the other was refused as a cycle (never a store fault).
    CHECK(a_under_b.has_value() != b_under_a.has_value());
    const auto& loser = a_under_b.has_value() ? b_under_a : a_under_b;
    REQUIRE_FALSE(loser.has_value());
    CHECK(loser.error() == "re-parenting would create a cycle");
    // The tree is acyclic: not both pointers set, and one of them holds.
    const auto ga = store.get_group(a);
    const auto gb = store.get_group(b);
    REQUIRE((ga.has_value() && gb.has_value()));
    const bool a_in_b = ga->parent_id == b;
    const bool b_in_a = gb->parent_id == a;
    CHECK((a_in_b != b_in_a));
}

TEST_CASE("ManagementGroupStore: a re-parent racing the delete of its old parent ends in one "
          "consistent state with no store fault",
          "[pg][management_group][update_group_race]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "ug-old-parent");
    const auto x = dg_group(store, "ug-x", parent);
    const auto y = dg_group(store, "ug-y");
    REQUIRE(store.assign_role(dg_grant(x, "alice", "Viewer")).has_value());
    // Both need x's row (the delete locks the subtree, the update locks the moved group):
    // park both behind a holder on x.
    OpenTxn holder(pool, row_lock_sql(x));
    std::expected<void, std::string> moved;
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> deleted;
    // Read on this thread, declared before `workers` so it outlives its join: a Catch2
    // assertion is not safe on a worker.
    const auto x_moved = with_parent(store, x, y);
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { moved = store.update_group(x_moved); });
    workers.add([&] { deleted = store.delete_group_recording_grants(parent, 100); });
    REQUIRE(wait_for_transaction_waiters(pool, 2));
    holder.commit();
    workers.join_all();

    // Neither side was aborted by the database (no deadlock, no fault).
    if (!moved.has_value())
        CHECK(moved.error() == "group not found"); // the delete removed x first
    REQUIRE(deleted.has_value());
    CHECK_FALSE(store.get_group(parent).has_value());
    if (moved.has_value()) {
        // The move won: x survives under y, and the delete did not remove it or its grant.
        const auto gx = store.get_group(x);
        REQUIRE(gx.has_value());
        CHECK(gx->parent_id == y);
        CHECK(store.get_group_roles(x).size() == 1);
        CHECK(deleted->total == 0);
    } else {
        CHECK_FALSE(store.get_group(x).has_value());
        CHECK(deleted->total == 1); // the delete removed x's grant and listed it
    }
}

TEST_CASE("ManagementGroupStore: update_group keeps its answers, and a lock set that never "
          "settles is the store fault with nothing changed",
          "[pg][management_group][update_group_race]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto p = dg_group(store, "ug-p");
    const auto c = dg_group(store, "ug-c", p);
    const auto other = dg_group(store, "ug-other");

    SECTION("the existing refusals") {
        auto self = store.update_group(with_parent(store, p, p));
        REQUIRE_FALSE(self.has_value());
        CHECK(self.error() == "group cannot be its own parent");
        auto cycle = store.update_group(with_parent(store, p, c));
        REQUIRE_FALSE(cycle.has_value());
        CHECK(cycle.error() == "re-parenting would create a cycle");
        auto missing = store.update_group(with_parent(store, other, "deadbeef0000"));
        REQUIRE_FALSE(missing.has_value());
        CHECK(missing.error() == "parent group not found");
        auto gone = with_parent(store, other, p);
        gone.id = "deadbeef0001";
        auto no_group = store.update_group(gone);
        REQUIRE_FALSE(no_group.has_value());
        CHECK(no_group.error() == "group not found");
        CHECK(store.update_group(with_parent(store, other, p)).has_value());
        CHECK(store.get_group(other)->parent_id == p);
        // Un-parenting is the single-statement path.
        CHECK(store.update_group(with_parent(store, other, "")).has_value());
        CHECK(store.get_group(other)->parent_id.empty());
    }
    SECTION("the lock set never settles") {
        store.set_commit_fault_for_test(Fault::kNeverSettle);
        auto res = store.update_group(with_parent(store, other, p));
        REQUIRE_FALSE(res.has_value());
        CHECK(mgmt_group_error_is_store_fault(res.error()));
        CHECK(store.get_group(other)->parent_id.empty());
    }
}

// ── round 8: the group is read only after a committed status, a broken status call runs the real
//    failed branch, a throwing hook never escapes, the re-parent's lock does not stall
//    foreign-key checks, and the update path's own failure cases ──

TEST_CASE("ManagementGroupStore: a committed status is confirmed by a read of the group, and a "
          "failed or absent status never counts as a delete",
          "[pg][management_group][delete_grants]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    using XactStatus = ManagementGroupStore::XactStatusFaultForTest;
    using Outcome = ManagementGroupStore::DeleteOutcome;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    int fired = 0; // declared before the store, which holds hooks that capture it
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());

    SECTION("status committed and the group is gone: committed") {
        const auto gid = dg_group(store, "dg-c-gone");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
    }
    SECTION("status committed but the group is present again: unknown") {
        const auto gid = dg_group(store, "dg-c-present");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, [&] {
            ++fired;
            ManagementGroup g;
            g.id = gid; // a group with the deleted id exists again by the time we read
            g.name = "dg-c-present-again";
            g.membership_type = "static";
            g.created_by = "tester";
            CHECK(store.create_group(g).has_value());
        });
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(fired == 1);
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(cap.text().find("reported committed but the group exists") != std::string::npos);
        CHECK(cap.text().find("could not be read") == std::string::npos);
    }
    SECTION("status committed but the read fails: unknown") {
        const auto gid = dg_group(store, "dg-c-unreadable");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, [&db] {
            PgConn conn{PQconnectdb(db.dsn().c_str())};
            CHECK(PQstatus(conn.get()) == CONNECTION_OK);
            PgResult d{PQexec(conn.get(), "ALTER TABLE management_group_store.management_groups "
                                          "RENAME TO mg_renamed")};
            CHECK(d.ok());
        });
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(cap.text().find("reported committed but the group could not be read") !=
              std::string::npos);
        CHECK(cap.text().find("the group exists") == std::string::npos);
    }
    SECTION("the status call is made and FAILS (a refused argument): unknown, the read is moot") {
        // The failed lookup is observable in the log, so a regression that maps kBreak to the
        // skipped branch (which logs nothing) fails here.
        const auto gone = dg_group(store, "dg-b-gone");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kBreak);
        yuzu::test::LogCapture cap1(spdlog::level::warn);
        auto r1 = store.delete_group_recording_grants(gone, 10);
        cap1.stop();
        REQUIRE(r1.has_value());
        CHECK(r1->outcome == Outcome::kUnknown); // the group IS gone, and that is not enough
        CHECK_FALSE(store.get_group(gone).has_value());
        CHECK(cap1.text().find("transaction status lookup") != std::string::npos);
        CHECK(cap1.text().find("failed or answered NULL") != std::string::npos);

        const auto there = dg_group(store, "dg-b-present");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete, {}, XactStatus::kBreak);
        auto r2 = store.delete_group_recording_grants(there, 10);
        REQUIRE(r2.has_value());
        CHECK(r2->outcome == Outcome::kUnknown); // never rolled back on a failed status
        CHECK(store.get_group(there).has_value());
    }
    SECTION("the status call is skipped: nothing is logged about a lookup") {
        const auto gone = dg_group(store, "dg-s-gone");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kSkip);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gone, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(cap.text().find("transaction status lookup") == std::string::npos);
        CHECK(cap.text().find("no transaction id") == std::string::npos);
    }
    SECTION("no transaction id was captured: unknown, whatever the read says") {
        const auto there = dg_group(store, "dg-e-present");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete, {}, XactStatus::kEmptyXid);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(there, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(cap.text().find("no transaction id") != std::string::npos);

        const auto gone = dg_group(store, "dg-e-gone");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kEmptyXid);
        auto r2 = store.delete_group_recording_grants(gone, 10);
        REQUIRE(r2.has_value());
        CHECK(r2->outcome == Outcome::kUnknown);
        CHECK_FALSE(store.get_group(gone).has_value());
    }
    SECTION("a hook that throws never escapes: unknown") {
        const auto gid = dg_group(store, "dg-throwing-hook");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete, [] {
            throw std::runtime_error("test fault: the hook throws");
        });
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
    }
}

TEST_CASE("ManagementGroupStore: a re-parent holding its locks does not stall a foreign-key check "
          "on a group it locked",
          "[pg][management_group][update_group_race]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto top = dg_group(store, "ug-nk-top");
    const auto p = dg_group(store, "ug-nk-p", top);
    const auto g = dg_group(store, "ug-nk-g");
    // The re-parent of g under p locks {g, p, top} in id order. A holder on the HIGHEST of the
    // three parks it there, with the lower rows already locked.
    std::vector<std::string> ids{top, p, g};
    std::sort(ids.begin(), ids.end());
    OpenTxn holder(pool, row_lock_sql(ids.back()));
    std::expected<void, std::string> moved;
    std::atomic<bool> added{false};
    std::expected<void, std::string> add_result;
    // Read on this thread, declared before `workers` so it outlives its join: a Catch2
    // assertion is not safe on a worker.
    const auto g_moved = with_parent(store, g, p);
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { moved = store.update_group(g_moved); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool)); // the re-parent is parked, holding the rest
    // add_member takes FOR KEY SHARE on the group row (the foreign key): it must not wait for
    // the re-parent, which holds FOR NO KEY UPDATE on that row.
    workers.add([&] {
        add_result = store.add_member(ids.front(), "agent-nk");
        added.store(true);
    });
    for (int i = 0; i < 300 && !added.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    CHECK(added.load());
    holder.commit();
    workers.join_all();
    CHECK(add_result.has_value());
    CHECK(moved.has_value());
    CHECK(store.get_group(g)->parent_id == p);
}

TEST_CASE("ManagementGroupStore: update_group failures inside the transaction roll back with the "
          "existing answers",
          "[pg][management_group][update_group_race]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto old_parent = dg_group(store, "ug-f-old");
    const auto new_parent = dg_group(store, "ug-f-new");
    dg_group(store, "ug-f-taken");
    const auto g = dg_group(store, "ug-f-g", old_parent);

    SECTION("a re-parent that also renames onto an existing name: the conflict, nothing changed") {
        auto upd = with_parent(store, g, new_parent);
        upd.name = "ug-f-taken";
        auto res = store.update_group(upd);
        REQUIRE_FALSE(res.has_value());
        CHECK(res.error() == "a group with that name already exists");
        const auto after = store.get_group(g);
        REQUIRE(after.has_value());
        CHECK(after->parent_id == old_parent); // the move rolled back with the failed rename
        CHECK(after->name == "ug-f-g");
    }
    SECTION("a throw after the UPDATE: the fixed fault, rolled back") {
        store.set_commit_fault_for_test(Fault::kThrowAfterDelete);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.update_group(with_parent(store, g, new_parent));
        cap.stop();
        REQUIRE_FALSE(res.has_value());
        CHECK(mgmt_group_error_is_store_fault(res.error()));
        CHECK(res.error().find("test fault") == std::string::npos);
        CHECK(cap.text().find("test fault: thrown inside the update transaction") !=
              std::string::npos);
        CHECK(cap.text().find("rolled back") != std::string::npos);
        CHECK(store.get_group(g)->parent_id == old_parent);
    }
    SECTION("no connection can be had: pool acquire timed out, nothing changed") {
        const auto upd = with_parent(store, g, new_parent); // read before the pool is drained
        auto held = pool.acquire(); // the one connection of this pool
        REQUIRE(held);
        // The failed acquire inside update_group is a real bounded wait (measured: about 0.5 s). The
        // pool is already saturated at entry, so the wait is clamped to the pool's
        // saturated_fast_fail (500 ms) instead of kWriteTimeout (4 s). The wait is the behaviour
        // under test; do not replace it with a shortened timeout or a stub.
        auto res = store.update_group(upd);
        REQUIRE_FALSE(res.has_value());
        CHECK(res.error() == "pool acquire timed out");
        held = {};
        CHECK(store.get_group(g)->parent_id == old_parent);
    }
}

// ── Follow-ups to the unconfirmed-COMMIT resolution: one bounded retry of a failed status
//    lookup, a counter of every resolution, and a count read that tells failure from empty ──

TEST_CASE("ManagementGroupStore: a failed status lookup is retried once, and every resolution is "
          "counted",
          "[pg][management_group][delete_grants]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    using XactStatus = ManagementGroupStore::XactStatusFaultForTest;
    using Outcome = ManagementGroupStore::DeleteOutcome;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics; // before the store, which holds a pointer to it
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto count = [&](const char* outcome) {
        return metrics
            .counter("yuzu_server_mgmt_group_delete_unconfirmed_total", {{"outcome", outcome}})
            .value();
    };

    SECTION("the first lookup fails, the second answers committed: the delete is confirmed") {
        const auto gid = dg_group(store, "dg-retry-ok");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kBreakOnce);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
        CHECK(cap.text().find("failed or answered NULL") != std::string::npos); // attempt 1 logged
        CHECK(count("committed") == 1.0);
        CHECK(count("unknown") == 0.0);
    }
    SECTION("both lookups fail: still unknown, after exactly two attempts") {
        const auto gid = dg_group(store, "dg-retry-twice");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, {},
                                        XactStatus::kBreak);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        std::size_t lines = 0;
        for (std::size_t at = cap.text().find("failed or answered NULL"); at != std::string::npos;
             at = cap.text().find("failed or answered NULL", at + 1))
            ++lines;
        CHECK(lines == 2);
        CHECK(count("unknown") == 1.0);
    }
    SECTION("a throw while resolving is still counted as unknown") {
        const auto gid = dg_group(store, "dg-count-throw");
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit,
                                        [] { throw std::runtime_error("test fault in the hook"); });
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        CHECK(count("unknown") == 1.0);
    }
    SECTION("no connection can be had for the lookup: tried twice, then unknown") {
        const auto gid = dg_group(store, "dg-retry-lease");
        std::vector<PgPool::Lease> held; // declared before the store's hook runs, freed at section end
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit, [&] {
            // Take every free connection, so the lookups below cannot get a lease. A saturated
            // pool fails the wait fast (saturated_fast_fail), so this is not a 2 s wait per try.
            while (auto lease = pool.try_acquire_for(std::chrono::milliseconds(50)))
                held.push_back(std::move(lease));
        });
        yuzu::test::LogCapture cap(spdlog::level::warn);
        auto res = store.delete_group_recording_grants(gid, 10);
        cap.stop();
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kUnknown);
        std::size_t lines = 0;
        const std::string needle = "no connection for the transaction status lookup";
        for (std::size_t at = cap.text().find(needle); at != std::string::npos;
             at = cap.text().find(needle, at + 1))
            ++lines;
        CHECK(lines == 2);
        CHECK(count("unknown") == 1.0);
    }
    SECTION("an aborted status is counted as rolled_back and is not retried") {
        const auto gid = dg_group(store, "dg-count-rb");
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete);
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kRolledBack);
        CHECK(count("rolled_back") == 1.0);
    }
    SECTION("an acknowledged delete counts nothing") {
        const auto gid = dg_group(store, "dg-count-none");
        auto res = store.delete_group_recording_grants(gid, 10);
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
        CHECK(count("committed") == 0.0);
    }
}

TEST_CASE("ManagementGroupStore: count_members_checked counts in SQL and reports a failed read",
          "[pg][management_group][degrade]") {
    SECTION("a closed store is a failed read, counted, never zero") {
        yuzu::MetricsRegistry metrics; // before the store, which holds a pointer to it
        PgPool pool{{.conninfo = "yuzu_invalid_keyword=1", .size = 1}};
        ManagementGroupStore store{pool};
        REQUIRE(!store.is_open());
        store.set_metrics(&metrics);
        CHECK(!store.count_members_checked("any").has_value());
        CHECK(metrics
                  .counter("yuzu_server_mgmt_group_read_degrade_total",
                           {{"reason", "store_not_open"}})
                  .value() == 1.0);
    }
    SECTION("an open store answers the real count, zero included") {
        YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
        PgPool pool{{.conninfo = db.dsn(), .size = 4}};
        REQUIRE(pool.valid());
        ManagementGroupStore store{pool};
        REQUIRE(store.is_open());
        const auto gid = dg_group(store, "dg-count-members");
        REQUIRE(store.count_members_checked(gid).has_value());
        CHECK(*store.count_members_checked(gid) == 0);
        REQUIRE(store.add_member(gid, "agent-a").has_value());
        REQUIRE(store.add_member(gid, "agent-b").has_value());
        CHECK(*store.count_members_checked(gid) == 2);
    }
}

// ── #8703: the membership deletes are bounded, ordered and classified ───────────────────────────

namespace {

using namespace std::chrono_literals;

double member_fault_count(yuzu::MetricsRegistry& m, const char* method, const char* reason) {
    return m
        .counter("yuzu_server_mgmt_group_member_write_fault_total",
                 {{"method", method}, {"reason", reason}})
        .value();
}

/// Every series of the fault family, summed (a test that expects NO fault asserts this is zero).
double member_fault_total(yuzu::MetricsRegistry& m) {
    double sum = 0;
    for (const auto method : ManagementGroupStore::kMemberWriteMethods)
        for (const auto reason : ManagementGroupStore::kMemberFaultReasons)
            sum += member_fault_count(m, std::string(method).c_str(), std::string(reason).c_str());
    return sum;
}

std::string member_row_lock_sql(const std::string& group, const std::string& agent) {
    return "SELECT 1 FROM management_group_store.management_group_members WHERE group_id = '" +
           group + "' AND agent_id = '" + agent + "' FOR UPDATE";
}

std::string group_row_lock_sql(const std::string& group) {
    return "SELECT 1 FROM management_group_store.management_groups WHERE id = '" + group +
           "' FOR UPDATE";
}

/// A group with a caller-chosen id (so a test controls the ascending lock order).
std::string mg_group_with_id(ManagementGroupStore& store, const std::string& id,
                             const std::string& name, const std::string& parent = {}) {
    ManagementGroup g;
    g.id = id;
    g.name = name;
    g.parent_id = parent;
    g.membership_type = "static";
    g.created_by = "tester";
    auto made = store.create_group(g);
    REQUIRE(made.has_value());
    return *made;
}

/// The value of a setting on a connection leased from `pool`.
std::string show_setting(PgPool& pool, const char* name) {
    auto lease = pool.try_acquire_for(2s);
    REQUIRE(lease);
    PgResult r{PQexec(lease.get(), (std::string("SHOW ") + name).c_str())};
    REQUIRE(r.ok());
    return PQgetvalue(r.get(), 0, 0);
}

std::size_t member_rows_of(PgPool& pool, const std::string& agent) {
    auto lease = pool.try_acquire_for(2s);
    REQUIRE(lease);
    PgResult r{PQexec(lease.get(),
                      ("SELECT count(*) FROM management_group_store.management_group_members "
                       "WHERE agent_id = '" +
                       agent + "'")
                          .c_str())};
    REQUIRE(r.ok());
    return static_cast<std::size_t>(std::atoi(PQgetvalue(r.get(), 0, 0)));
}

} // namespace

static_assert(ManagementGroupStore::kMemberLockTimeout == 2000ms);
static_assert(ManagementGroupStore::kMemberStatementTimeout == 3000ms);
static_assert(ManagementGroupStore::kMemberFaultReasons.size() == 6);
static_assert(ManagementGroupStore::kMemberWriteMethods.size() == 2);

TEST_CASE("ManagementGroupStore: delete_agent and remove_member end at the lock bound, never report "
          "success, and leave the rows",
          "[pg][management_group][members][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics; // before the store, which holds a pointer to it
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto f = seed_delete_agent(store);
    const auto all_a1 = sorted_ids({f.root, f.s1, f.s2, f.dyn});
    // The production bound (2 s), not the test seam: a row held by another transaction ends the
    // call at about that bound, far below the pool's 10 s lock_timeout it would wait otherwise.
    constexpr auto kBound = ManagementGroupStore::kMemberLockTimeout;

    SECTION("delete_agent") {
        OpenTxn locker(pool, member_row_lock_sql(f.s1, "a1"));
        std::vector<std::string> removed{"stale"};
        std::size_t removed_count = 99;
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = store.delete_agent("a1", &removed, &removed_count);
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        CHECK_FALSE(ok);
        CHECK(elapsed >= kBound - 150ms);
        CHECK(elapsed < kBound + 6s); // generous slack: a held row on a healthy connection
        CHECK(removed.empty());
        CHECK(removed_count == 0);
        CHECK(member_fault_count(metrics, "delete_agent", "lock_timeout") == 1.0);
        CHECK(member_fault_count(metrics, "remove_member", "lock_timeout") == 0.0);
        locker.rollback();
        // The transaction rolled back as a whole: every membership of a1 is still there.
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
        CHECK(store.delete_agent("a1")); // the retry after the lock clears succeeds
        CHECK(store.get_agent_groups("a1").value().empty());
    }
    SECTION("remove_member") {
        OpenTxn locker(pool, member_row_lock_sql(f.s1, "a1"));
        const auto t0 = std::chrono::steady_clock::now();
        const auto r = store.remove_member(f.s1, "a1");
        const auto elapsed = std::chrono::steady_clock::now() - t0;
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "remove_member failed: lock_timeout");
        CHECK(mgmt_group_error_is_store_fault(r.error()));
        CHECK(elapsed >= kBound - 150ms);
        CHECK(elapsed < kBound + 6s);
        CHECK(member_fault_count(metrics, "remove_member", "lock_timeout") == 1.0);
        locker.rollback();
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1); // row still present
        const auto retry = store.remove_member(f.s1, "a1");
        REQUIRE(retry.has_value());
        CHECK(*retry);
    }
}

TEST_CASE("ManagementGroupStore: a statement timeout below the lock bound ends the call as "
          "query_canceled",
          "[pg][management_group][members][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto f = seed_delete_agent(store);
    store.set_member_timeouts_for_test(5000ms, 300ms);

    OpenTxn locker(pool, member_row_lock_sql(f.s1, "a1"));
    const auto t0 = std::chrono::steady_clock::now();
    CHECK_FALSE(store.delete_agent("a1"));
    const auto removed = store.remove_member(f.s1, "a1");
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    REQUIRE_FALSE(removed.has_value());
    CHECK(removed.error() == "remove_member failed: query_canceled");
    CHECK(elapsed < 4s); // two statement timeouts of 300 ms, not the 5 s lock bound
    CHECK(member_fault_count(metrics, "delete_agent", "query_canceled") == 1.0);
    CHECK(member_fault_count(metrics, "remove_member", "query_canceled") == 1.0);
    CHECK(member_fault_count(metrics, "delete_agent", "lock_timeout") == 0.0);
}

TEST_CASE("ManagementGroupStore: delete_agent waiting at a GROUP row lock holds no member row",
          "[pg][management_group][members][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto f = seed_delete_agent(store);
    store.set_member_timeouts_for_test(20s, 30s); // the locker, not the bound, ends the wait

    OpenTxn group_locker(pool, group_row_lock_sql(f.s1));
    bool ok = false;
    std::vector<std::string> removed;
    yuzu::test::Workers workers([&] { group_locker.rollback(); });
    workers.add([&] { ok = store.delete_agent("a1", &removed); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));

    // The call is parked on the group row, so it holds no member row yet: NOWAIT row locks on
    // every member row of a1 succeed. (A delete that took the member rows first would make this
    // statement fail with 55P03.)
    {
        auto lease = pool.try_acquire_for(2s);
        REQUIRE(lease);
        PgResult begin{PQexec(lease.get(), "BEGIN")};
        REQUIRE(begin.ok());
        PgResult nowait{PQexec(lease.get(),
                               "SELECT 1 FROM management_group_store.management_group_members "
                               "WHERE agent_id = 'a1' FOR UPDATE NOWAIT")};
        INFO(PQresultErrorMessage(nowait.get()));
        CHECK(nowait.ok());
        CHECK(PQntuples(nowait.get()) == 4);
        PgResult end{PQexec(lease.get(), "ROLLBACK")};
        CHECK(end.ok());
    }
    group_locker.rollback();
    workers.join_all();
    CHECK(ok);
    CHECK(sorted_ids(removed) == sorted_ids({f.root, f.s1, f.s2, f.dyn}));
    CHECK(store.get_agent_groups("a1").value().empty());
}

TEST_CASE("ManagementGroupStore: delete_agent against the real subtree delete waits behind it and "
          "neither deadlocks",
          "[pg][management_group][members][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    store.set_member_timeouts_for_test(20s, 30s);
    const auto parent = dg_group(store, "nd-parent");
    const auto c1 = dg_group(store, "nd-c1", parent);
    const auto c2 = dg_group(store, "nd-c2", parent);
    const auto other = dg_group(store, "nd-other");
    for (const auto& g : {parent, c1, c2, other})
        REQUIRE(store.add_member(g, "a1").has_value());
    REQUIRE(store.add_member(c1, "a2").has_value());
    std::vector<std::string> subtree{parent, c1, c2};
    std::sort(subtree.begin(), subtree.end());
    const std::string last = subtree.back();

    // The group delete locks the subtree in id order and is parked at the LAST id by a held grant
    // insert, so it already holds the earlier ids when delete_agent starts. delete_agent must wait
    // at the first subtree group it needs and hold nothing the delete wants.
    OpenTxn holder(pool, grant_insert_sql(last, "holder"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> res;
    bool agent_ok = false;
    std::vector<std::string> removed;
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { res = store.delete_group_recording_grants(parent, 100); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    workers.add([&] { agent_ok = store.delete_agent("a1", &removed); });
    REQUIRE(wait_for_transaction_waiters(pool, 2)); // the delete on the holder, delete_agent on it
    holder.commit();
    workers.join_all();

    REQUIRE(res.has_value());
    CHECK(res->outcome == ManagementGroupStore::DeleteOutcome::kCommitted);
    CHECK(agent_ok);
    // The subtree's member rows went with the cascade; delete_agent removed the one it still saw.
    CHECK(removed == std::vector<std::string>{other});
    CHECK(member_fault_total(metrics) == 0.0); // in particular no deadlock
    CHECK(store.get_agent_groups("a1").value().empty());
    CHECK(store.get_agent_groups("a2").value().empty()); // c1 was deleted with the parent
    CHECK(store.get_group(other).has_value());
}

TEST_CASE("ManagementGroupStore: a group that joins the subtree during a lock pass can deadlock "
          "with delete_agent; exactly one side fails and the state stays consistent",
          "[pg][management_group][members][member_bounds][deadlock]") {
    using Outcome = ManagementGroupStore::DeleteOutcome;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 10}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    store.set_member_timeouts_for_test(20s, 30s); // a lock bound must not pre-empt the detector
    // Ids chosen so the ascending order is A < B < P: the delete's first pass locks {B, P}.
    const std::string A = mg_group_with_id(store, "aa0000000001", "dl-a");
    const std::string P = mg_group_with_id(store, "cc0000000001", "dl-p");
    const std::string B = mg_group_with_id(store, "bb0000000001", "dl-b", P);
    REQUIRE(store.add_member(A, "a1").has_value());
    REQUIRE(store.add_member(B, "a1").has_value());

    // 1. The group delete locks B (pass 1) and parks at P behind a held grant insert.
    OpenTxn holder(pool, grant_insert_sql(P, "holder"));
    std::expected<ManagementGroupStore::DeletedGroupGrants, std::string> res;
    bool agent_ok = false;
    std::vector<std::string> removed;
    yuzu::test::Workers workers([&] { holder.rollback(); });
    workers.add([&] { res = store.delete_group_recording_grants(P, 100); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    // 2. delete_agent locks A (KEY SHARE) and waits for B, which the delete holds.
    workers.add([&] { agent_ok = store.delete_agent("a1", &removed); });
    REQUIRE(wait_for_transaction_waiters(pool, 2));
    // 3. A is re-parented under P: the delete's pass 1 never saw it.
    auto a_group = store.get_group(A);
    REQUIRE(a_group.has_value());
    a_group->parent_id = P;
    const auto moved = store.update_group(*a_group);
    REQUIRE(moved.has_value());
    // 4. The holder lets go: the delete locks P, its next pass sees A under P and wants A, which
    //    delete_agent holds while it waits for B: a cycle the database must break.
    holder.commit();
    workers.join_all();

    const bool agent_failed = !agent_ok;
    const bool group_failed = !res.has_value();
    INFO("agent_failed=" << agent_failed << " group_failed=" << group_failed);
    // Neither failing is the inconclusive case (the interleaving did not form the cycle): fail
    // loudly instead of passing. Both failing would be a second fault.
    REQUIRE(agent_failed != group_failed);
    if (agent_failed) {
        CHECK(member_fault_count(metrics, "delete_agent", "deadlock") == 1.0);
        CHECK(removed.empty());
        REQUIRE(res.has_value());
        CHECK(res->outcome == Outcome::kCommitted);
        CHECK_FALSE(store.get_group(P).has_value());
        CHECK_FALSE(store.get_group(A).has_value()); // A was under P when P was deleted
        CHECK(store.delete_agent("a1")); // retry: nothing left, idempotent
    } else {
        CHECK(mgmt_group_error_is_store_fault(res.error()));
        CHECK(member_fault_total(metrics) == 0.0);
        CHECK(sorted_ids(removed) == sorted_ids({A, B}));
        // The delete rolled back: P, B and A (now under P) are all still there.
        CHECK(store.get_group(P).has_value());
        CHECK(store.get_group(B).has_value());
        REQUIRE(store.get_group(A).has_value());
        CHECK(store.get_group(A)->parent_id == P);
        const auto retry = store.delete_group_recording_grants(P, 100);
        REQUIRE(retry.has_value());
        CHECK(retry->outcome == Outcome::kCommitted);
    }
    CHECK(member_rows_of(pool, "a1") == 0);
}

TEST_CASE("ManagementGroupStore: delete_agent reports a deadlock with a transaction it does not "
          "control as the deadlock reason",
          "[pg][management_group][members][member_bounds][deadlock]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    store.set_member_timeouts_for_test(20s, 30s);
    const std::string A = mg_group_with_id(store, "aa0000000002", "dd-a");
    const std::string B = mg_group_with_id(store, "bb0000000002", "dd-b");
    REQUIRE(store.add_member(A, "a1").has_value());
    REQUIRE(store.add_member(B, "a1").has_value());

    // The locker holds B's row FOR UPDATE; delete_agent takes A's KEY SHARE and waits on B. The
    // locker then asks for A FOR UPDATE: a cycle. The call that waited first is the one whose
    // detector fires first, but either side may be chosen, so the case accepts either and requires
    // exactly one failure.
    OpenTxn locker(pool, group_row_lock_sql(B));
    bool agent_ok = false;
    yuzu::test::Workers workers([&] { locker.rollback(); });
    workers.add([&] { agent_ok = store.delete_agent("a1"); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    const bool locker_failed = !locker.try_statement(group_row_lock_sql(A));
    locker.rollback();
    workers.join_all();
    INFO("agent_ok=" << agent_ok << " locker_failed=" << locker_failed);
    REQUIRE((!agent_ok) != locker_failed);             // exactly one side failed
    if (!agent_ok) {
        CHECK(member_fault_count(metrics, "delete_agent", "deadlock") == 1.0);
        CHECK(member_rows_of(pool, "a1") == 2);
    } else {
        CHECK(locker.last_sqlstate() == "40P01");
        CHECK(member_rows_of(pool, "a1") == 0);
    }
}

TEST_CASE("ManagementGroupStore: every membership-write fault is counted under its own reason",
          "[pg][management_group][members][member_bounds]") {
    using Fault = ManagementGroupStore::CommitFaultForTest;
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    // The store's pool has ONE connection, so the settings check after a fault reads the same
    // connection the failed transaction ran on; a second pool holds the lockers.
    PgPool lock_pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(lock_pool.valid());
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto f = seed_delete_agent(store);
    const auto all_a1 = sorted_ids({f.root, f.s1, f.s2, f.dyn});
    const std::string lock_before = show_setting(pool, "lock_timeout");
    const std::string stmt_before = show_setting(pool, "statement_timeout");

    SECTION("lock_timeout, and the bounds are back to the pool's values afterwards") {
        store.set_member_timeouts_for_test(300ms, 5000ms);
        {
            OpenTxn locker(lock_pool, member_row_lock_sql(f.s1, "a1"));
            CHECK_FALSE(store.delete_agent("a1"));
            CHECK_FALSE(store.remove_member(f.s1, "a1").has_value());
        }
        CHECK(member_fault_count(metrics, "delete_agent", "lock_timeout") == 1.0);
        CHECK(member_fault_count(metrics, "remove_member", "lock_timeout") == 1.0);
        CHECK(show_setting(pool, "lock_timeout") == lock_before);
        CHECK(show_setting(pool, "statement_timeout") == stmt_before);
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    }
    SECTION("other: an id the database refuses (an embedded NUL) is a fault, never a truncation") {
        CHECK_FALSE(store.delete_agent(std::string_view("a1\0x", 4)));
        const auto r = store.remove_member(f.s1, std::string("a1\0x", 4));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "remove_member failed: other");
        CHECK(member_fault_count(metrics, "delete_agent", "other") == 1.0);
        CHECK(member_fault_count(metrics, "remove_member", "other") == 1.0);
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    }
    SECTION("no_connection: the only pooled connection is held") {
        auto held = pool.try_acquire_for(2s);
        REQUIRE(held);
        CHECK_FALSE(store.delete_agent("a1"));
        const auto r = store.remove_member(f.s1, "a1");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "remove_member failed: no_connection");
        CHECK(mgmt_group_error_is_store_fault(r.error()));
        held = {};
        CHECK(member_fault_count(metrics, "delete_agent", "no_connection") == 1.0);
        CHECK(member_fault_count(metrics, "remove_member", "no_connection") == 1.0);
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    }
    SECTION("commit_unconfirmed, the transaction rolled back: nothing removed") {
        store.set_commit_fault_for_test(Fault::kRollBackAfterDelete);
        CHECK_FALSE(store.delete_agent("a1"));
        const auto r = store.remove_member(f.s1, "a1");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "remove_member failed: commit_unconfirmed");
        CHECK(member_fault_count(metrics, "delete_agent", "commit_unconfirmed") == 1.0);
        CHECK(member_fault_count(metrics, "remove_member", "commit_unconfirmed") == 1.0);
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    }
    SECTION("commit_unconfirmed, the commit landed: false, the ids are logged as PROVISIONAL") {
        store.set_commit_fault_for_test(Fault::kReportUnconfirmedAfterCommit);
        std::vector<std::string> removed{"stale"};
        std::size_t removed_count = 99;
        yuzu::test::LogCapture cap(spdlog::level::warn);
        const bool ok = store.delete_agent("a1", &removed, &removed_count);
        cap.stop();
        CHECK_FALSE(ok);                  // not confirmed
        CHECK(removed.empty());           // never published without a confirmed commit
        CHECK(removed_count == 0);
        CHECK(cap.text().find("PROVISIONAL") != std::string::npos);
        CHECK(cap.text().find("(first 4 of 4)") != std::string::npos);
        for (const auto& gid : {f.root, f.s1, f.s2, f.dyn})
            CHECK(cap.text().find(gid) != std::string::npos); // the ids the DELETE returned
        CHECK(cap.text().find("reason=commit_unconfirmed") != std::string::npos);
        CHECK(member_fault_count(metrics, "delete_agent", "commit_unconfirmed") == 1.0);
        CHECK(store.get_agent_groups("a1").value().empty()); // the rows ARE gone
        store.set_commit_fault_for_test(Fault::kNone);
        CHECK(store.delete_agent("a1")); // the retry is a clean no-op
    }
    SECTION("an exception inside the transaction rolls it back as an other fault") {
        store.set_commit_fault_for_test(Fault::kThrowAfterDelete);
        CHECK_FALSE(store.delete_agent("a1"));
        const auto r = store.remove_member(f.s1, "a1");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "remove_member failed: other");
        CHECK(member_fault_count(metrics, "delete_agent", "other") == 1.0);
        CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    }
    SECTION("no fault counts nothing") {
        CHECK(store.delete_agent("a1"));
        CHECK(member_fault_total(metrics) == 0.0);
    }
}

TEST_CASE("ManagementGroupStore: a membership committed after the lock statement is not removed by "
          "that delete_agent call",
          "[pg][management_group][members][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_member_timeouts_for_test(20s, 30s);
    const std::string A = mg_group_with_id(store, "aa0000000003", "lm-a");
    const std::string B = mg_group_with_id(store, "bb0000000003", "lm-b");
    const std::string C = mg_group_with_id(store, "cc0000000003", "lm-c");
    REQUIRE(store.add_member(A, "a1").has_value());
    REQUIRE(store.add_member(B, "a1").has_value());

    // delete_agent locks A and parks on B. While it waits, a1 joins C: the lock statement's
    // snapshot (A, B) is already fixed, so C is not in the set the DELETE is restricted to.
    OpenTxn locker(pool, group_row_lock_sql(B));
    bool ok = false;
    std::vector<std::string> removed;
    yuzu::test::Workers workers([&] { locker.rollback(); });
    workers.add([&] { ok = store.delete_agent("a1", &removed); });
    REQUIRE(yuzu::test::wait_for_lock_waiter(pool));
    REQUIRE(store.add_member(C, "a1").has_value());
    locker.rollback();
    workers.join_all();

    CHECK(ok);
    CHECK(sorted_ids(removed) == sorted_ids({A, B}));
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) == std::vector<std::string>{C});
}

TEST_CASE("ManagementGroupStore: a lock fault on delete_group_recording_grants is a store fault, "
          "not 'group not found'",
          "[pg][management_group][delete_grants][member_bounds]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    // A short pool lock_timeout: the group delete waits the POOL value (its own waits are not
    // bounded by kMemberLockTimeout).
    PgPool pool{{.conninfo = db.dsn(), .size = 6, .lock_timeout_ms = 500}};
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto gid = dg_group(store, "lt-delete");
    OpenTxn writer(pool, grant_insert_sql(gid, "holder")); // KEY SHARE on the group row
    // Source-only, not tested here (plan item 17): the HTTP mapping of this store fault to a 503
    // `store_error` answer (the `else if (!deleted)` arm of the REST and Settings delete
    // handlers, which sends only the exact text "group not found" to the 404). It is pinned
    // here at the seam it depends on: the error is a store fault and is not that exact text.
    const auto res = store.delete_group_recording_grants(gid, 10);
    REQUIRE_FALSE(res.has_value());
    CHECK(mgmt_group_error_is_store_fault(res.error()));
    CHECK(res.error() != "group not found");
    writer.rollback();
    CHECK(store.get_group(gid).has_value()); // rolled back: nothing deleted
}

// -- The idle-in-transaction bound of the membership-delete transactions (UP-7) ------------------

TEST_CASE("ManagementGroupStore: a delete_agent transaction left idle past the bound is cut by the "
          "server, its group locks are freed and the answer is 'other', never a hang",
          "[pg][management_group][members][member_bounds][idle_in_txn]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool lock_pool{{.conninfo = db.dsn(), .size = 3}};
    REQUIRE(lock_pool.valid());
    // ONE store connection, so the pool-recovery check below uses the connection the server cut.
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto f = seed_delete_agent(store);
    const auto all_a1 = sorted_ids({f.root, f.s1, f.s2, f.dyn});
    // Idle bound lowered for the test, but kept 2.5 s wide: the transaction is idle between its
    // statements too, and a stall of more than the bound there on a loaded runner would cut it
    // before the hook runs. The margin over a normal gap is at least 2 s.
    store.set_member_timeouts_for_test(5000ms, 5000ms, 2500ms);

    // The hook stands in for a client that vanished after taking the group locks: it holds the
    // transaction idle for 4.5 s (the bound plus 2 s). Then, from another connection, it
    // asks whether a group delete's lock (FOR UPDATE on a group the agent belongs to) is free.
    bool group_lock_free = false;
    std::string probe_state;
    store.set_member_mid_txn_hook_for_test([&] {
        std::this_thread::sleep_for(4500ms);
        auto lease = lock_pool.try_acquire_for(2s);
        if (!lease)
            return;
        PgResult b{PQexec(lease.get(), "BEGIN")};
        PgResult p{PQexec(lease.get(),
                          ("SELECT 1 FROM management_group_store.management_groups WHERE id = '" +
                           f.s1 + "' FOR UPDATE NOWAIT")
                              .c_str())};
        const char* st = p.get() ? PQresultErrorField(p.get(), PG_DIAG_SQLSTATE) : nullptr;
        probe_state = st ? st : "";
        group_lock_free = p.ok();
        PgResult e{PQexec(lease.get(), "ROLLBACK")};
    });

    const auto t0 = std::chrono::steady_clock::now();
    CHECK_FALSE(store.delete_agent("a1"));
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    store.set_member_mid_txn_hook_for_test({});

    INFO("probe SQLSTATE: " << probe_state); // 55P03 would mean the zombie still held the lock
    CHECK(group_lock_free);
    CHECK(elapsed < 20s);
    CHECK(member_fault_count(metrics, "delete_agent", "other") == 1.0);
    // Nothing was deleted, and the store recovers: the next call (on a fresh connection) works.
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) == all_a1);
    std::vector<std::string> removed;
    CHECK(store.delete_agent("a1", &removed));
    CHECK(sorted_ids(removed) == all_a1);
}

TEST_CASE("ManagementGroupStore: a stricter operator-set idle-in-transaction timeout is kept, "
          "never raised",
          "[pg][management_group][members][member_bounds][idle_in_txn]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    {
        // An operator's per-database setting: 2 s, stricter than the store's 15 s default (a 2 s
        // margin over a normal gap between statements, as in the first case, with a 4 s hold).
        PgPool admin{{.conninfo = db.dsn(), .size = 1}};
        REQUIRE(admin.valid());
        auto lease = admin.acquire();
        REQUIRE(lease);
        PgResult r{PQexec(lease.get(),
                          "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET "
                          "idle_in_transaction_session_timeout = 2000', current_database()); "
                          "END $$")};
        INFO(PQerrorMessage(lease.get()));
        REQUIRE(r.ok());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 1}}; // connects after the setting: it inherits it
    REQUIRE(pool.valid());
    yuzu::MetricsRegistry metrics;
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    store.set_metrics(&metrics);
    const auto f = seed_delete_agent(store);
    REQUIRE(show_setting(pool, "idle_in_transaction_session_timeout") == "2s");
    // The store's own bound is the 15 s default here; the idle hold is 4 s. A raised bound
    // would let the hold pass and the delete succeed; the kept 2 s cuts it.
    store.set_member_mid_txn_hook_for_test([] { std::this_thread::sleep_for(4000ms); });
    CHECK_FALSE(store.delete_agent("a1"));
    store.set_member_mid_txn_hook_for_test({});
    CHECK(member_fault_count(metrics, "delete_agent", "other") == 1.0);
    CHECK(sorted_ids(store.get_agent_groups("a1").value()) ==
          sorted_ids({f.root, f.s1, f.s2, f.dyn}));
}

TEST_CASE("ManagementGroupStore: the idle-in-transaction bound does not leak past COMMIT or "
          "ROLLBACK to the next lease",
          "[pg][management_group][members][member_bounds][idle_in_txn]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool lock_pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(lock_pool.valid());
    PgPool pool{{.conninfo = db.dsn(), .size = 1}}; // the same connection every time
    REQUIRE(pool.valid());
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto f = seed_delete_agent(store);
    const std::string idle_before = show_setting(pool, "idle_in_transaction_session_timeout");
    store.set_member_timeouts_for_test(300ms, 5000ms, 7777ms);

    SECTION("after a committed delete_agent and remove_member") {
        CHECK(store.delete_agent("a1"));
        CHECK(store.remove_member(f.s1, "a2").has_value());
        CHECK(show_setting(pool, "idle_in_transaction_session_timeout") == idle_before);
    }
    SECTION("after a failed (rolled back) delete_agent and remove_member") {
        OpenTxn locker(lock_pool, member_row_lock_sql(f.s1, "a1"));
        CHECK_FALSE(store.delete_agent("a1"));
        CHECK_FALSE(store.remove_member(f.s1, "a1").has_value());
        locker.rollback();
        CHECK(show_setting(pool, "idle_in_transaction_session_timeout") == idle_before);
    }
}

// ── #7858: a group role row the store refuses to create confers no authority ───────────────────
//
// `kRefusedGroupScopedRoles` is the list `assign_role` refuses from. The two AUTHORITY reads of
// the table (`get_assignments_for_principal`, which feeds the scoped resolver, and
// `get_visible_agents`, the visibility join) skip a row of such a role; the LISTING reads do not,
// so a leftover row stays visible and removable. Refused rows are stood up ONLY through
// `plant_group_role_row_confirmed`, which proves the row is stored (through the listing read)
// before any case asserts it confers nothing.

namespace {
GroupRoleAssignment pa_row(const std::string& group, const std::string& ptype,
                           const std::string& pid, const std::string& role) {
    GroupRoleAssignment a;
    a.group_id = group;
    a.principal_type = ptype;
    a.principal_id = pid;
    a.role_name = role;
    return a;
}

// "group|type|principal|role" for every row, sorted: the exact set, never "non-empty".
std::vector<std::string> row_keys(const std::vector<GroupRoleAssignment>& rows) {
    std::vector<std::string> out;
    for (const auto& r : rows)
        out.push_back(r.group_id + "|" + r.principal_type + "|" + r.principal_id + "|" + r.role_name);
    std::sort(out.begin(), out.end());
    return out;
}
} // namespace

TEST_CASE("ManagementGroupStore (#7858): get_assignments_for_principal skips a row of a refused "
          "role, on the user arm and on the group arm",
          "[pg][management_group][roles][authority_filter]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto g1 = dg_group(store, "pa-g1");
    const auto g2 = dg_group(store, "pa-g2");

    SECTION("S1: a user row is skipped, the same user's other row on the same group is kept") {
        yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                   pa_row(g1, "user", "alice", "ITServiceOwner"));
        REQUIRE(store.assign_role(pa_row(g1, "user", "alice", "Operator")).has_value());
        REQUIRE(store.get_group_roles(g1).size() == 2); // both rows exist

        auto r = store.get_assignments_for_principal("alice", {});
        REQUIRE(r.has_value());
        CHECK(row_keys(*r) == std::vector<std::string>{g1 + "|user|alice|Operator"});
    }

    SECTION("S1: only the refused row exists, so the answer is a value and it is empty") {
        yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                   pa_row(g1, "user", "alice", "ITServiceOwner"));
        auto r = store.get_assignments_for_principal("alice", {});
        REQUIRE(r.has_value()); // a genuine empty answer, not a degrade
        CHECK(r->empty());
    }

    SECTION("S2: the filter binds BOTH arms of the OR (the outer parentheses)") {
        // A user row and a group row, both refused, plus one kept row on each arm. A filter that
        // bound only to the group arm would leave alice's user row; one bound only to the user
        // arm would leave the group row.
        yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                   pa_row(g1, "user", "bob", "ITServiceOwner"));
        yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                   pa_row(g1, "group", "ops", "ITServiceOwner"));
        REQUIRE(store.assign_role(pa_row(g2, "group", "ops", "Viewer")).has_value());
        REQUIRE(store.assign_role(pa_row(g2, "user", "bob", "Operator")).has_value());

        auto r = store.get_assignments_for_principal("bob", {"ops"});
        REQUIRE(r.has_value());
        CHECK(row_keys(*r) == std::vector<std::string>{g2 + "|group|ops|Viewer",
                                                       g2 + "|user|bob|Operator"});
        // And with no RBAC groups the user arm alone is still filtered.
        auto user_only = store.get_assignments_for_principal("bob", {});
        REQUIRE(user_only.has_value());
        CHECK(row_keys(*user_only) == std::vector<std::string>{g2 + "|user|bob|Operator"});
    }

    SECTION("S3: variants of the name are ordinary custom roles and are returned (exact bytes)") {
        REQUIRE(store.assign_role(pa_row(g1, "user", "carol", "itserviceowner")).has_value());
        REQUIRE(store.assign_role(pa_row(g1, "user", "carol", "ITServiceOwner ")).has_value());
        auto r = store.get_assignments_for_principal("carol", {});
        REQUIRE(r.has_value());
        CHECK(row_keys(*r) == std::vector<std::string>{g1 + "|user|carol|ITServiceOwner ",
                                                       g1 + "|user|carol|itserviceowner"});
    }

    SECTION("a degraded read is still an error, not an empty answer (S7)") {
        yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                   pa_row(g1, "user", "alice", "ITServiceOwner"));
        exec_sql(db.dsn(), "DROP TABLE management_group_store.management_group_roles");
        auto r = store.get_assignments_for_principal("alice", {"ops"});
        CHECK_FALSE(r.has_value());
    }
}

TEST_CASE("ManagementGroupStore (#7858): get_visible_agents skips a row of a refused role",
          "[pg][management_group][roles][rbac][authority_filter]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto g1 = dg_group(store, "pv-g1");
    const auto g2 = dg_group(store, "pv-g2");
    REQUIRE(store.add_member(g1, "a1").has_value());
    REQUIRE(store.add_member(g1, "a2").has_value());
    REQUIRE(store.add_member(g2, "a3").has_value());
    yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                               pa_row(g1, "user", "alice", "ITServiceOwner"));

    SECTION("S4: RBAC on: the only row is refused, so the answer is engaged and empty") {
        store.set_rbac_enabled_probe([] { return true; });
        auto v = store.get_visible_agents("alice");
        REQUIRE(v.has_value()); // not nullopt: this is an answer, not a degrade
        CHECK(v->empty());
    }

    SECTION("S4b: a kept row on another group is still honoured") {
        store.set_rbac_enabled_probe([] { return true; });
        REQUIRE(store.assign_role(pa_row(g2, "user", "alice", "Viewer")).has_value());
        auto v = store.get_visible_agents("alice");
        REQUIRE(v.has_value());
        CHECK(sorted_ids(*v) == std::vector<std::string>{"a3"});
    }

    SECTION("S4b: a kept row on the SAME group restores that group's members") {
        store.set_rbac_enabled_probe([] { return true; });
        REQUIRE(store.assign_role(pa_row(g1, "user", "alice", "Operator")).has_value());
        auto v = store.get_visible_agents("alice");
        REQUIRE(v.has_value());
        CHECK(sorted_ids(*v) == std::vector<std::string>{"a1", "a2"});
    }

    SECTION("S4c: RBAC off: the legacy full-fleet answer is unchanged, an engine still sees none") {
        store.set_rbac_enabled_probe([] { return false; });
        auto v = store.get_visible_agents("alice");
        REQUIRE(v.has_value());
        CHECK(sorted_ids(*v) == std::vector<std::string>{"a1", "a2", "a3"});
        auto engine = store.get_visible_agents("engine:x");
        REQUIRE(engine.has_value());
        CHECK(engine->empty());
    }

    SECTION("S4d: probe unset: role-scoped and fail-closed, the refused row gives nothing") {
        auto v = store.get_visible_agents("alice");
        REQUIRE(v.has_value());
        CHECK(v->empty());
    }

    SECTION("an engine user row of a refused role is filtered too") {
        store.set_rbac_enabled_probe([] { return true; });
        yuzu::test::plant_group_role_row_confirmed(
            db.dsn(), store, pa_row(g2, "user", "engine:vuln", "ITServiceOwner"));
        auto v = store.get_visible_agents("engine:vuln");
        REQUIRE(v.has_value());
        CHECK(v->empty());
    }
}

TEST_CASE("ManagementGroupStore (#7858): the listing reads and the delete still see a refused "
          "role's row, and it stays removable",
          "[pg][management_group][roles][authority_filter]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto parent = dg_group(store, "pl-parent");
    const auto child = dg_group(store, "pl-child", parent);
    yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                               pa_row(child, "user", "alice", "ITServiceOwner"));
    REQUIRE(store.assign_role(pa_row(child, "user", "alice", "Viewer")).has_value());

    // The authority read skips the refused row; the listing shows both.
    auto auth = store.get_assignments_for_principal("alice", {});
    REQUIRE(auth.has_value());
    CHECK(row_keys(*auth) == std::vector<std::string>{child + "|user|alice|Viewer"});
    CHECK(store.get_group_roles(child).size() == 2);

    SECTION("S5: deleting the parent records the refused row among the removed grants") {
        auto res = store.delete_group_recording_grants(parent, 100);
        REQUIRE(res.has_value());
        CHECK(res->total == 2);
        CHECK(row_keys(res->grants) == std::vector<std::string>{child + "|user|alice|ITServiceOwner",
                                                                child + "|user|alice|Viewer"});
    }

    SECTION("unassign_role removes it") {
        auto d = store.unassign_role(child, "user", "alice", "ITServiceOwner");
        REQUIRE(d.has_value());
        CHECK(*d);
        CHECK(store.get_group_roles(child).size() == 1);
    }
}

// S6: the list is ONE list. For each role name, `assign_role` refuses it at group scope IF AND ONLY
// IF a planted row of that name is absent from `get_assignments_for_principal`. Pins "the filter
// drops a row exactly when the store would refuse to create it" by behaviour, without exporting
// the list.
TEST_CASE("ManagementGroupStore (#7858): a role is refused by assign_role if and only if a planted "
          "row of it confers nothing (one list)",
          "[pg][management_group][roles][authority_filter][parity]") {
    YUZU_REQUIRE_PG_DB_TPL(db, mgmt_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ManagementGroupStore store{pool};
    REQUIRE(store.is_open());
    const auto g = dg_group(store, "parity-g");
    const std::string kFixedRefusal = "this role cannot be assigned at management-group scope";

    const std::vector<std::string> names = {
        "ITServiceOwner",   "Administrator",   "Operator",        "Viewer",
        "PlatformEngineer", "ApiTokenManager", "Auditor",         "Reviewer",
        "ForensicsAnalyst", "SecurityAnalyst", "itserviceowner",  "ITSERVICEOWNER",
        "ITServiceOwner ",  " ITServiceOwner", "ITServiceOwner2", "ITServiceOwne",
        "administrator",    "Administrator ",  "CustomRole"};
    int refused_count = 0;
    int i = 0;
    for (const auto& role : names) {
        INFO("role [" << role << "]");
        const std::string user = "parity-user-" + std::to_string(i++);
        auto assigned = store.assign_role(pa_row(g, "user", user, role));
        const bool refused = !assigned.has_value();
        if (refused) {
            // Only the role refusal counts here, not the field bounds or the engine refusal.
            REQUIRE(assigned.error() == kFixedRefusal);
            ++refused_count;
            yuzu::test::plant_group_role_row_confirmed(db.dsn(), store,
                                                       pa_row(g, "user", user, role));
        }
        auto r = store.get_assignments_for_principal(user, {});
        REQUIRE(r.has_value());
        const bool present = std::any_of(r->begin(), r->end(), [&](const GroupRoleAssignment& a) {
            return a.role_name == role;
        });
        CHECK(present == !refused);
    }
    // Exactly the six built-in roles other than Operator and Viewer; every variant and custom name
    // stores and is read back.
    CHECK(refused_count == 6);
}
