/**
 * test_collection_settings_orphan_owner.cpp - `CollectionSettingsOrphanOwner` (#7274): the
 * cross-store query owner that reaps the collection settings and settings history of a management
 * group that no longer exists.
 *
 * Covers (real Postgres, ONE database holding BOTH stores' schemas, the production shape; a SKIP
 * is not a pass):
 *  - the post-delete trigger over a REAL `delete_group_recording_grants` (a parent with a
 *    descendant, a live group and the root keeping their rows);
 *  - the guard variants (no root: declined everywhere; only root: the boot guard declines and the
 *    root-only guard reaps the last-deleted group's rows);
 *  - ONE cap over settings orphans and history-only orphans (cap exact, `capped` exact, history
 *    arm off, boot passes);
 *  - `SKIP LOCKED` (a held orphan row is skipped, not waited on, and its history is kept);
 *  - the targeted statement (live group, root, orphan, history-only, no root, lock wait bound);
 *  - failure (a table renamed aside, an unacknowledged COMMIT): `failed`, counts not published;
 *  - the settings PUT wiring: a group deleted between the PUT's reads and its write is reaped
 *    after a success AND after an unacknowledged COMMIT, a live group keeps its rows, and a null
 *    owner leaves the orphan for the boot pass;
 *  - the two group-delete handlers (REST and Settings) are covered where their harnesses live
 *    (`test_rest_mgmt_group_audit_first.cpp`, `test_settings_routes_management_groups.cpp`).
 * The metric pre-seed and the server.cpp wiring are pinned lexically in
 * `tests/test_collection_settings_wiring_lexical.py`.
 */

#include "collection_settings_orphan_owner.hpp"

#include "management_group_store.hpp"
#include "software_collection_settings_api.hpp"
#include "software_collection_settings_store.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <yuzu/metrics.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "test_principal_lock_gate.hpp"

using yuzu::server::CollectionSettingsOrphanOwner;
using yuzu::server::ManagementGroup;
using yuzu::server::ManagementGroupStore;
using yuzu::server::SoftwareCollectionSettingsStore;
using yuzu::server::pg::PgPool;
namespace sca = yuzu::server::software_collection_settings_api;
using Outcome = CollectionSettingsOrphanOwner::Outcome;
using Guard = CollectionSettingsOrphanOwner::Guard;
using Trigger = CollectionSettingsOrphanOwner::Trigger;

namespace {

// One migrated database holding BOTH schemas (the production shape: one pool).
void setup_orphan_tpl(const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 2}};
    ManagementGroupStore groups{pool};
    if (!groups.is_open())
        throw std::runtime_error("orphan owner template: management group store failed to migrate");
    SoftwareCollectionSettingsStore settings{pool};
    if (!settings.is_open())
        throw std::runtime_error("orphan owner template: settings store failed to migrate");
}

yuzu::test::PgTestTemplate orphan_tpl{"collsettingsorphan", &setup_orphan_tpl};

const std::string kRoot = ManagementGroupStore::kRootGroupId;

struct Rig {
    PgPool pool;
    ManagementGroupStore groups;
    SoftwareCollectionSettingsStore settings;
    yuzu::MetricsRegistry metrics;
    CollectionSettingsOrphanOwner owner;

    explicit Rig(const std::string& dsn)
        : pool({.conninfo = dsn, .size = 6}), groups(pool), settings(pool),
          owner(pool, &metrics) {
        REQUIRE(pool.valid());
        REQUIRE(groups.is_open());
        REQUIRE(settings.is_open());
    }

    std::string make_group(const std::string& id, const std::string& parent) {
        ManagementGroup g;
        g.id = id;
        g.name = "grp " + id;
        g.parent_id = parent;
        g.created_by = "test";
        auto r = groups.create_group(g);
        INFO("create_group(" << id << "): " << (r ? "ok" : r.error()));
        REQUIRE(r.has_value());
        return *r;
    }
    void make_root() {
        ManagementGroup g;
        g.id = kRoot;
        g.name = "All Devices";
        g.membership_type = "dynamic";
        g.scope_expression = "*";
        g.created_by = "system";
        REQUIRE(groups.create_group(g).has_value());
    }

    void exec(const std::string& sql, std::vector<std::string> params = {}) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(lease.get(), sql.c_str(), params);
        INFO(sql << " -> " << PQresultErrorMessage(r.get()));
        REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
    }
    std::int64_t scalar(const std::string& sql, std::vector<std::string> params = {}) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(lease.get(), sql.c_str(), params);
        INFO(sql << " -> " << PQresultErrorMessage(r.get()));
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(r.get()) == 1);
        return std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10);
    }

    // A settings row (when `with_settings`) plus `history` history rows for `gid`, written by
    // direct SQL: the shapes the store API cannot author (a row whose group does not exist).
    void seed(const std::string& gid, int history, bool with_settings = true) {
        if (with_settings)
            exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
                 "plugins_json, version, updated_at) VALUES ($1, 86400, '{}', repeat('a', 64), 1)",
                 {gid});
        if (history > 0)
            exec("INSERT INTO software_collection_settings_store.settings_history (group_id, "
                 "after_json, actor, at) SELECT $1, '{}', 'someone', 1 FROM generate_series(1, $2::int)",
                 {gid, std::to_string(history)});
    }
    std::int64_t n_settings(const std::string& gid) {
        return scalar("SELECT count(*) FROM software_collection_settings_store.settings "
                      "WHERE group_id = $1",
                      {gid});
    }
    std::int64_t n_history(const std::string& gid) {
        return scalar("SELECT count(*) FROM software_collection_settings_store.settings_history "
                      "WHERE group_id = $1",
                      {gid});
    }
    double counter(const char* trigger, const char* result) {
        return metrics
            .counter("yuzu_server_collection_settings_orphan_sweep_total",
                     {{"trigger", trigger}, {"result", result}})
            .value();
    }
    double reaped() {
        return metrics.counter("yuzu_server_collection_settings_orphan_groups_reaped_total").value();
    }
};

const std::string kParent = "aaaa00000001";
const std::string kChild = "aaaa00000002";
const std::string kLive = "bbbb00000001";

} // namespace

namespace {

std::string put_body(int interval = 86400) {
    return R"({"interval_s":)" + std::to_string(interval) +
           R"(,"window":null,"timezone":"","priority":0,"expected_version":"none",)"
           R"("plugins":{"installed_apps":true,"middleware":true,"msi_packages":true,)"
           R"("pkg_inventory":true,"runtimes":true,"windows_optional_features":true}})";
}

} // namespace

TEST_CASE("orphan owner: a real group delete, then the post-delete pass reaps the group and its "
          "descendant, and nothing else (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kParent, kRoot);
    r.make_group(kChild, kParent);
    r.make_group(kLive, kRoot);
    for (const auto& g : {kRoot, kParent, kChild, kLive})
        r.seed(g, 3);

    const auto deleted = r.groups.delete_group_recording_grants(kParent, 100);
    REQUIRE(deleted.has_value());
    // The delete itself touches no settings: both rows are orphans until the owner runs.
    CHECK(r.n_settings(kParent) == 1);
    CHECK(r.n_settings(kChild) == 1);

    const auto res = r.owner.sweep_after_group_delete();
    CHECK(res.outcome == Outcome::kOk);
    CHECK(res.groups == 2);
    CHECK(res.settings_rows == 2);
    CHECK(res.history_rows == 6);
    CHECK(res.skipped_locked == 0);
    for (const auto& g : {kParent, kChild}) {
        CHECK(r.n_settings(g) == 0);
        CHECK(r.n_history(g) == 0);
    }
    for (const auto& g : {kRoot, kLive}) { // the root and an undeleted group keep both
        CHECK(r.n_settings(g) == 1);
        CHECK(r.n_history(g) == 3);
    }
    CHECK(r.counter("group_delete", "ok") == 1.0);
    CHECK(r.reaped() == 2.0);

    // Idempotent: a second pass finds nothing and says ok.
    const auto again = r.owner.sweep_after_group_delete();
    CHECK(again.outcome == Outcome::kOk);
    CHECK(again.groups == 0);
}

TEST_CASE("orphan owner: the guard variants (#7274)", "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};

    SECTION("no root group: every pass and the targeted statement decline and reap nothing") {
        // A non-root group exists, the root row does not: a degraded or lost read, never "every
        // group is gone".
        r.make_group(kLive, "");
        r.seed("dead00000001", 2);
        CHECK(r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200).outcome ==
              Outcome::kGuardDeclined);
        CHECK(r.owner.sweep_after_group_delete().outcome == Outcome::kGuardDeclined);
        CHECK(r.owner.reap_group("dead00000001").outcome == Outcome::kGuardDeclined);
        CHECK(r.n_settings("dead00000001") == 1);
        CHECK(r.n_history("dead00000001") == 2);
        CHECK(r.counter("group_delete", "guard_declined") == 1.0);
        CHECK(r.counter("put_recheck", "guard_declined") == 1.0);
        CHECK(r.reaped() == 0.0);
    }

    SECTION("only the root remains: the boot guard declines, the root-only guard reaps the "
            "last-deleted group's rows") {
        r.make_root();
        r.seed("dead00000001", 2);
        r.seed(kRoot, 1);
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kGuardDeclined);
        CHECK(boot.groups == 0);
        CHECK(r.n_settings("dead00000001") == 1);
        CHECK(r.counter("boot", "guard_declined") == 1.0);

        const auto post = r.owner.sweep_after_group_delete();
        CHECK(post.outcome == Outcome::kOk);
        CHECK(post.groups == 1);
        CHECK(r.n_settings("dead00000001") == 0);
        CHECK(r.n_history("dead00000001") == 0);
        CHECK(r.n_settings(kRoot) == 1); // the root is never an orphan
    }

    SECTION("the root and one non-root group exist: the boot pass runs and reaps") {
        r.make_root();
        r.make_group(kLive, kRoot);
        r.seed("dead00000001", 2);
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kOk);
        CHECK(boot.groups == 1);
        CHECK(r.n_settings("dead00000001") == 0);
    }
}

TEST_CASE("orphan owner: ONE cap over settings orphans and history-only orphans (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    // Sorted ids alternate: settings orphans d01 d03 d05, history-only orphans d02 d04.
    for (const char* g : {"d01", "d03", "d05"})
        r.seed(g, 2);
    for (const char* g : {"d02", "d04"})
        r.seed(g, 2, /*with_settings=*/false);

    SECTION("cap 3 takes the first three of the mixed list, the rest follow, the last pass is ok") {
        const auto first = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 3);
        CHECK(first.outcome == Outcome::kCapped);
        CHECK(first.groups == 3);
        CHECK(r.n_history("d01") == 0);
        CHECK(r.n_history("d02") == 0);
        CHECK(r.n_history("d03") == 0);
        CHECK(r.n_history("d04") == 2);
        CHECK(r.n_settings("d05") == 1);
        const auto second = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 3);
        CHECK(second.outcome == Outcome::kOk); // two candidates left, under the cap
        CHECK(second.groups == 2);
        CHECK(r.counter("boot", "capped") == 1.0);
        CHECK(r.counter("boot", "ok") == 1.0);
        CHECK(r.reaped() == 5.0);
    }

    SECTION("a pass whose candidates exactly fill the cap is not capped") {
        const auto res = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 5);
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 5);
    }

    SECTION("a cap below one is raised to one") {
        const auto res = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 0);
        CHECK(res.outcome == Outcome::kCapped);
        CHECK(res.groups == 1);
    }

    SECTION("with the history arm off a history-only orphan is not a candidate") {
        const auto res = r.owner.sweep_pass(Trigger::kGroupDelete, Guard::kRootExists, false, 200);
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 3); // d01 d03 d05 (their history goes with them)
        CHECK(r.n_history("d02") == 2);
        CHECK(r.n_history("d04") == 2);
    }
}

TEST_CASE("orphan owner: the boot trigger runs further passes while capped (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'f' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 450) g");
    r.exec("INSERT INTO software_collection_settings_store.settings_history (group_id, after_json, "
           "actor, at) SELECT 'f' || lpad(g::text, 5, '0'), '{}', 'someone', 1 FROM "
           "generate_series(1, 450) g");

    const auto res = r.owner.sweep_at_boot();
    CHECK(res.outcome == Outcome::kOk);
    CHECK(res.groups == 450);
    CHECK(res.settings_rows == 450);
    CHECK(res.history_rows == 450);
    CHECK(r.counter("boot", "capped") == 2.0); // 200 + 200, then 50
    CHECK(r.counter("boot", "ok") == 1.0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 0);
}

TEST_CASE("orphan owner: a settings row another transaction holds is skipped, not waited on, and "
          "its history is kept (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed("e01", 2);
    r.seed("e02", 2);

    yuzu::test::HeldLocks held{r.pool};
    held.run("SELECT 1 FROM software_collection_settings_store.settings WHERE group_id = 'e01' "
             "FOR UPDATE");

    const auto t0 = std::chrono::steady_clock::now();
    const auto res = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    // Well under the 1000 ms lock_timeout: the held row was skipped, never waited on.
    CHECK(elapsed < std::chrono::milliseconds(800));
    CHECK(res.outcome == Outcome::kOk);
    CHECK(res.groups == 1);
    CHECK(res.skipped_locked == 1);
    CHECK(r.n_settings("e02") == 0);
    CHECK(r.n_history("e02") == 0);
    CHECK(r.n_history("e01") == 2); // the history stays with its settings row
    held.rollback();
    CHECK(r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200).groups == 1);
    CHECK(r.n_settings("e01") == 0);
    CHECK(r.n_history("e01") == 0);
}

TEST_CASE("orphan owner: a history-only row is reaped by the boot pass and by the targeted "
          "cleanup, not by the request-path pass (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);

    r.seed("g01", 1, /*with_settings=*/false); // what a put that lost the race to a delete leaves
    CHECK(r.owner.sweep_after_group_delete().groups == 0);
    CHECK(r.n_history("g01") == 1);
    const auto boot = r.owner.sweep_at_boot();
    CHECK(boot.groups == 1);
    CHECK(r.n_history("g01") == 0);

    r.seed("g02", 1, /*with_settings=*/false);
    const auto targeted = r.owner.reap_group("g02");
    CHECK(targeted.outcome == Outcome::kOk);
    CHECK(targeted.groups == 1);
    CHECK(targeted.settings_rows == 0);
    CHECK(targeted.history_rows == 1);
    CHECK(r.n_history("g02") == 0);
}

TEST_CASE("orphan owner: the targeted statement (#7274)", "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed(kLive, 3);
    r.seed(kRoot, 3);
    r.seed("h01", 3);

    SECTION("a live group and the root are left alone") {
        for (const auto& g : {kLive, kRoot}) {
            const auto res = r.owner.reap_group(g);
            CHECK(res.outcome == Outcome::kOk);
            CHECK(res.groups == 0);
            CHECK(res.settings_rows == 0);
            CHECK(res.history_rows == 0);
            CHECK(r.n_settings(g) == 1);
            CHECK(r.n_history(g) == 3);
        }
    }
    SECTION("an absent group's settings and history go") {
        const auto res = r.owner.reap_group("h01");
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 1);
        CHECK(res.settings_rows == 1);
        CHECK(res.history_rows == 3);
        CHECK(r.n_settings("h01") == 0);
        CHECK(r.n_history("h01") == 0);
        CHECK(r.counter("put_recheck", "ok") == 1.0);
        CHECK(r.reaped() == 1.0);
    }
    SECTION("an empty id does nothing and counts nothing") {
        const auto res = r.owner.reap_group("");
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 0);
        CHECK(r.counter("put_recheck", "ok") == 0.0);
    }
    SECTION("a group row created after the put is a live group: the cleanup leaves it") {
        // The statement reads the group table in the same snapshot it deletes under, so a group
        // that exists when the statement starts is never reaped, whatever rows it has.
        r.make_group("h01", kRoot);
        CHECK(r.owner.reap_group("h01").groups == 0);
        CHECK(r.n_settings("h01") == 1);
    }
}

TEST_CASE("orphan owner: the targeted statement waits up to the lock bound for a held row, then "
          "fails and leaves it (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.seed("i01", 2);
    r.owner.set_timeouts_for_test(std::chrono::milliseconds(150), std::chrono::milliseconds(3000));

    yuzu::test::HeldLocks held{r.pool};
    held.run("SELECT 1 FROM software_collection_settings_store.settings WHERE group_id = 'i01' "
             "FOR UPDATE");
    const auto t0 = std::chrono::steady_clock::now();
    const auto res = r.owner.reap_group("i01");
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK(res.outcome == Outcome::kFailed);
    CHECK(elapsed >= std::chrono::milliseconds(100)); // it waited (no SKIP LOCKED)
    CHECK(elapsed < std::chrono::milliseconds(2500)); // and gave up at the lock bound
    CHECK(r.counter("put_recheck", "failed") == 1.0);
    held.rollback();
    CHECK(r.n_settings("i01") == 1); // nothing was deleted by the failed pass
    CHECK(r.n_history("i01") == 2);
    CHECK(r.owner.reap_group("i01").groups == 1);
}

TEST_CASE("orphan owner: a failed or unacknowledged pass is `failed` and publishes no count "
          "(#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed("j01", 2);

    SECTION("a statement failure (a table renamed aside)") {
        r.exec("ALTER TABLE software_collection_settings_store.settings RENAME TO settings_gone");
        const auto res = r.owner.sweep_after_group_delete();
        const auto boot = r.owner.sweep_at_boot();
        const auto targeted = r.owner.reap_group("j01");
        r.exec("ALTER TABLE software_collection_settings_store.settings_gone RENAME TO settings");
        CHECK(res.outcome == Outcome::kFailed);
        CHECK(boot.outcome == Outcome::kFailed);
        CHECK(targeted.outcome == Outcome::kFailed);
        CHECK(r.counter("group_delete", "failed") == 1.0);
        CHECK(r.counter("boot", "failed") == 1.0); // a failed pass is not `capped`: no second pass
        CHECK(r.counter("put_recheck", "failed") == 1.0);
        CHECK(r.reaped() == 0.0);
        CHECK(r.n_settings("j01") == 1);
        CHECK(r.n_history("j01") == 2);
    }
    SECTION("a COMMIT whose acknowledgement is lost") {
        r.owner.set_report_unconfirmed_after_commit_for_test(true);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kFailed);
        CHECK(res.groups == 0); // never reports what it cannot confirm
        CHECK(r.counter("group_delete", "failed") == 1.0);
        CHECK(r.reaped() == 0.0);
        CHECK(r.n_settings("j01") == 0); // the rows really are gone: boot would find nothing
    }
}

TEST_CASE("orphan owner: a settings PUT whose group is deleted before the write is cleaned up "
          "(#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot); // keeps the boot guard satisfied
    const std::string gid = "cccc00000001";
    r.make_group(gid, kRoot);

    int calls = 0;
    bool delete_before_write = false;
    const sca::AuthorityFn authority = [&](const char*) {
        // The second call is the one made immediately ahead of the store write.
        if (++calls == 2 && delete_before_write)
            REQUIRE(r.groups.delete_group_recording_grants(gid, 100).has_value());
        return sca::Authority::Admit;
    };
    const sca::AuditSink audit = [](const char*, const char*, const std::string&,
                                    const std::string&, bool) { return true; };

    SECTION("a live group keeps what the PUT wrote, with the owner wired") {
        const sca::Stores stores{&r.settings, &r.groups, nullptr, &r.owner};
        const auto reply = sca::put(stores, gid, put_body(), "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::Ok);
        CHECK(r.n_settings(gid) == 1);
        CHECK(r.n_history(gid) == 1);
        CHECK(r.counter("put_recheck", "ok") == 1.0); // the cleanup ran and found a live group
        CHECK(r.reaped() == 0.0);
    }
    SECTION("a group deleted between the reads and the write: the success reply stands and the "
            "rows are reaped") {
        delete_before_write = true;
        const sca::Stores stores{&r.settings, &r.groups, nullptr, &r.owner};
        const auto reply = sca::put(stores, gid, put_body(), "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::Ok);
        CHECK(r.n_settings(gid) == 0);
        CHECK(r.n_history(gid) == 0);
        CHECK(r.reaped() == 1.0);
    }
    SECTION("the same race with an unacknowledged COMMIT: the reply says outcome unknown and the "
            "rows are reaped all the same") {
        delete_before_write = true;
        r.settings.set_report_unconfirmed_after_commit_for_test(true);
        const sca::Stores stores{&r.settings, &r.groups, nullptr, &r.owner};
        const auto reply = sca::put(stores, gid, put_body(), "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::Unavailable);
        CHECK(reply.message.find("outcome unknown") != std::string::npos);
        CHECK(r.n_settings(gid) == 0);
        CHECK(r.n_history(gid) == 0);
    }
    SECTION("an unacknowledged COMMIT on a live group: the write is live and stays") {
        r.settings.set_report_unconfirmed_after_commit_for_test(true);
        const sca::Stores stores{&r.settings, &r.groups, nullptr, &r.owner};
        const auto reply = sca::put(stores, gid, put_body(), "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::Unavailable);
        CHECK(r.n_settings(gid) == 1);
    }
    SECTION("a refused PUT (a write that did not land) runs no cleanup") {
        const sca::Stores stores{&r.settings, &r.groups, nullptr, &r.owner};
        const auto reply = sca::put(stores, gid, R"({"interval_s":1})", "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::BadRequest);
        CHECK(r.counter("put_recheck", "ok") == 0.0);
    }
    SECTION("a null owner leaves the orphan for the boot pass, and the reply is unchanged") {
        delete_before_write = true;
        const sca::Stores stores{&r.settings, &r.groups, nullptr, nullptr};
        const auto reply = sca::put(stores, gid, put_body(), "tester", authority, audit);
        CHECK(reply.kind == sca::Reply::Kind::Ok);
        CHECK(r.n_settings(gid) == 1);
        CHECK(r.owner.sweep_at_boot().groups == 1);
        CHECK(r.n_settings(gid) == 0);
        CHECK(r.n_history(gid) == 0);
    }
    SECTION("the default Stores holds no owner") {
        const sca::Stores unwired;
        CHECK(unwired.orphan_owner == nullptr);
        CHECK(unwired.store == nullptr);
    }
}
