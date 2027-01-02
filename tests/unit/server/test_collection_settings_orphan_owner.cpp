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
 *  - the would-wipe guard (EVERY general pass, inside the sweep statement: boot and the post-delete
 *    pass decline over the threshold and not below it, both limbs at the boundary; a 250-group
 *    subtree delete still reaps while enough groups stay alive; the request path counts settings
 *    groups only; a pass the guard declines is the guard's own `guard_declined`, never a would-wipe
 *    verdict, but a delete that empties the tree to the root is judged by the verdict alone);
 *  - the hardened denominator ([up4], hardened): a live group counts towards the verdict's total
 *    only when its settings row is at least a day old by the database clock, so fresh live groups
 *    never dilute it (the boundary is pinned at +/- one hour around the day: the database clock
 *    cannot be frozen from a test, so the exact cutoff second is not pinned), the boot count and
 *    the statement agree, and a decline logs the first 50 orphan ids;
 *  - the root-only boot decline is decided once on the count's snapshot: the sweep statement is
 *    never issued (a test-only counter), and the guard_declined line carries the orphan count
 *    (WARN above the would-wipe floor, with the restore advice);
 *  - the two WARN lines (a would-wipe decline, a pass reaping 50 or more groups) say to restore
 *    the whole database from one dump with the server stopped, asserted on a captured log; the
 *    `failed` and info lines are source-only;
 *  - failure (a table renamed aside, an unacknowledged COMMIT, an exception thrown inside the
 *    transaction): `failed`, counts not published; the transaction-local timeouts do not reach
 *    the next lease; two sweeps racing on two threads reap every group once;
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
#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <yuzu/metrics.hpp>

#include <atomic>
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
           R"("pkg_inventory":true,"runtimes":true,"windows_optional_features":true},)"
           R"("watched_services":[]})";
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
    // 460 LIVE groups holding settings keep the first pass's would-wipe check quiet (450 orphans
    // of 910 groups holding rows is below half): this case is about the further passes.
    r.exec("INSERT INTO management_group_store.management_groups (id, name) SELECT 'l' || "
           "lpad(g::text, 5, '0'), 'live ' || g FROM generate_series(1, 460) g");
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'l' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 460) g");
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
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings WHERE "
                   "group_id LIKE 'f%'") == 0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings WHERE "
                   "group_id LIKE 'l%'") == 460); // the live groups keep theirs
    CHECK(r.counter("boot", "would_wipe") == 0.0);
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

    // Generous bounds: a wait on the held row would run to the 10 s lock timeout, so a 5 s bound
    // proves "skipped, never waited on" without a wall-clock figure a loaded runner can miss.
    r.owner.set_timeouts_for_test(std::chrono::seconds(10), std::chrono::seconds(20));
    yuzu::test::HeldLocks held{r.pool};
    held.run("SELECT 1 FROM software_collection_settings_store.settings WHERE group_id = 'e01' "
             "FOR UPDATE");

    const auto t0 = std::chrono::steady_clock::now();
    const auto res = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200);
    const auto elapsed = std::chrono::steady_clock::now() - t0;
    CHECK(elapsed < std::chrono::seconds(5));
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

TEST_CASE("orphan owner: the would-wipe threshold (#7274)", "[orphan_owner][7274]") {
    using O = CollectionSettingsOrphanOwner;
    static_assert(O::kWouldWipeMinOrphans == 50);
    static_assert(O::kWouldWipeMaxFraction == 0.5);
    // At or below the floor never declines, whatever the total.
    CHECK_FALSE(O::would_wipe(0, 0));
    CHECK_FALSE(O::would_wipe(50, 50));
    CHECK_FALSE(O::would_wipe(50, 51));
    // Above the floor: more than half of all groups holding rows declines.
    CHECK(O::would_wipe(51, 51));
    CHECK(O::would_wipe(51, 100));      // the floor, 50, is the larger threshold
    CHECK_FALSE(O::would_wipe(100, 200)); // exactly half is not more than half
    CHECK(O::would_wipe(101, 200));
    CHECK_FALSE(O::would_wipe(60, 200));
    // total = orphans + aged live groups: 51 orphans decline against 50 aged live, not against 51.
    CHECK(O::would_wipe(51, 101));
    CHECK_FALSE(O::would_wipe(51, 102));
    CHECK(O::would_wipe(61, 121));       // odd total: 61 > 60.5
    CHECK_FALSE(O::would_wipe(60, 121)); // 60 > 60.5 is false
    static_assert(O::kWouldWipeLiveMinAgeSeconds == 86400);
}

TEST_CASE("orphan owner: the boot pass declines a would-wipe set, counts it and deletes nothing "
          "(#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed(kLive, 1);
    // 60 groups whose settings and history survive a groups table that lost them.
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 60) g");
    r.exec("INSERT INTO software_collection_settings_store.settings_history (group_id, after_json, "
           "actor, at) SELECT 'w' || lpad(g::text, 5, '0'), '{}', 'someone', 1 FROM "
           "generate_series(1, 60) g");

    const auto boot = r.owner.sweep_at_boot();
    CHECK(boot.outcome == Outcome::kWouldWipe);
    CHECK(boot.groups == 0);
    CHECK(boot.wipe_orphans == 60);
    CHECK(boot.wipe_total == 61); // the 60 orphans and the live group
    CHECK(r.counter("boot", "would_wipe") == 1.0);
    CHECK(r.counter("boot", "ok") == 0.0);
    CHECK(r.reaped() == 0.0);
    CHECK(r.owner.sweep_statements_run_for_test() == 0); // the verdict stops before the sweep
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 61);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings_history") ==
          61);

    SECTION("a pass that does not ask for the count is still blocked by the statement's own "
            "verdict") {
        const auto pass = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200);
        CHECK(pass.outcome == Outcome::kWouldWipe);
        CHECK(pass.groups == 0);
        CHECK(pass.wipe_orphans == 60);
        CHECK(pass.wipe_total == 61);
        CHECK(r.owner.sweep_statements_run_for_test() == 1); // the statement ran and deleted nothing
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 61);
    }
    SECTION("the request-path pass is blocked too (60 orphans of 61 settings groups)") {
        const auto pass = r.owner.sweep_after_group_delete();
        CHECK(pass.outcome == Outcome::kWouldWipe);
        CHECK(pass.groups == 0);
        CHECK(pass.wipe_orphans == 60);
        CHECK(pass.wipe_total == 61);
        CHECK(r.counter("group_delete", "would_wipe") == 1.0);
        CHECK(r.counter("group_delete", "ok") == 0.0);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 61);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings_history") ==
              61);
    }
    SECTION("the WARN tells the operator to restore the whole database and not to delete groups") {
        yuzu::test::LogCapture cap(spdlog::level::warn);
        const auto again = r.owner.sweep_at_boot();
        cap.stop();
        CHECK(again.outcome == Outcome::kWouldWipe);
        const std::string text = cap.text();
        CHECK(text.find("DECLINED (would wipe)") != std::string::npos);
        CHECK(text.find("restore the whole database from one dump with the server stopped") !=
              std::string::npos);
        CHECK(text.find("do not delete groups or restart repeatedly") != std::string::npos);
        CHECK(text.find("orphans 60, live groups with settings at least 1 day old 1;") !=
              std::string::npos);
        CHECK(text.find("orphan group ids (first 50 of 60): [w00001,") != std::string::npos);
    }
    SECTION("a no-root database is the guard's decline, never a would-wipe verdict") {
        r.exec("DELETE FROM management_group_store.management_groups"); // the root and, by cascade, all
        const auto again = r.owner.sweep_at_boot();
        CHECK(again.outcome == Outcome::kGuardDeclined);
        CHECK(r.counter("boot", "would_wipe") == 1.0); // still the one from above
    }
}

TEST_CASE("orphan owner: a deployment holding only the root group is the guard's decline, never a "
          "would-wipe verdict, however many orphans it holds (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root(); // no non-root group
    // 60 orphans among 60 groups holding rows: over the floor and over half, the numbers that
    // decline a deployment which HAS a non-root group (see the case above).
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 60) g");

    const auto boot = r.owner.sweep_at_boot();
    CHECK(boot.outcome == Outcome::kGuardDeclined);
    CHECK(boot.groups == 0);
    CHECK(r.counter("boot", "guard_declined") == 1.0);
    CHECK(r.counter("boot", "would_wipe") == 0.0);
    CHECK(r.counter("boot", "failed") == 0.0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 60);
    // The decline is decided once, on the count statement's snapshot: the sweep statement is never
    // issued (it would re-evaluate the guard on a second snapshot, so a non-root group committed
    // in the gap could make the pass run under a different guard verdict than the logged counts).
    // The counter is a deterministic proof of that, with no timing race.
    CHECK(r.owner.sweep_statements_run_for_test() == 0);
    CHECK(boot.count_known);
    CHECK(boot.count_orphans == 60);
    CHECK(boot.count_total == 60);

    SECTION("a non-root group appearing turns the same rows into a would-wipe verdict") {
        r.make_group(kLive, kRoot);
        const auto again = r.owner.sweep_at_boot();
        CHECK(again.outcome == Outcome::kWouldWipe);
        CHECK(again.wipe_orphans == 60);
        CHECK(r.counter("boot", "would_wipe") == 1.0);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 60);
    }
}

TEST_CASE("orphan owner: the boot guard_declined line carries the orphan count, and WARNs above "
          "the would-wipe floor (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root(); // only the root: the strong guard declines
    const auto insert_orphans = [&](int n) {
        r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, "
               "'{}', repeat('a', 64), 1 FROM generate_series(1, $1::int) g",
               {std::to_string(n)});
    };

    SECTION("51 orphans: WARN with the count and the restore advice, no metric label added") {
        insert_orphans(51);
        yuzu::test::LogCapture cap(spdlog::level::info);
        const auto boot = r.owner.sweep_at_boot();
        cap.stop();
        CHECK(boot.outcome == Outcome::kGuardDeclined);
        CHECK(boot.count_orphans == 51);
        const std::string text = cap.text();
        CHECK(text.find("declined by the guard") != std::string::npos);
        CHECK(text.find("(orphans 51, live groups with settings at least 1 day old 0)") !=
              std::string::npos);
        CHECK(text.find("groups table has only the root group") != std::string::npos);
        CHECK(text.find("51 groups' collection settings or history exist") != std::string::npos);
        CHECK(text.find("restore the whole database from one dump with the server stopped") !=
              std::string::npos);
        CHECK(text.find("do not delete groups until the groups are verified") !=
              std::string::npos);
        CHECK(text.find("boot sweep finished") != std::string::npos);
        CHECK(text.find("result=guard_declined (orphans 51, live groups with settings at least "
                        "1 day old 0)") != std::string::npos);
        CHECK(r.counter("boot", "guard_declined") == 1.0);
        CHECK(r.counter("boot", "would_wipe") == 0.0);
        CHECK(r.owner.sweep_statements_run_for_test() == 0);
    }
    SECTION("at the floor (50 orphans): the count is on the info line, no WARN") {
        insert_orphans(50);
        yuzu::test::LogCapture cap(spdlog::level::warn);
        const auto boot = r.owner.sweep_at_boot();
        cap.stop();
        CHECK(boot.outcome == Outcome::kGuardDeclined);
        CHECK(boot.count_orphans == 50);
        CHECK(cap.text().find("declined by the guard") == std::string::npos); // below warn level
        CHECK(cap.text().find("groups table has only the root group") == std::string::npos);
    }
    SECTION("at the floor (50 orphans), info level: the count is printed") {
        insert_orphans(50);
        yuzu::test::LogCapture cap(spdlog::level::info);
        (void)r.owner.sweep_at_boot();
        cap.stop();
        CHECK(cap.text().find("declined by the guard") != std::string::npos);
        CHECK(cap.text().find("(orphans 50, live groups with settings at least 1 day old 0)") !=
              std::string::npos);
    }
}

TEST_CASE("orphan owner: a pass that reaps 50 or more groups logs the restore WARN, fewer does not "
          "(#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    const auto insert_orphans = [&](int n) {
        r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, "
               "'{}', repeat('a', 64), 1 FROM generate_series(1, $1::int) g",
               {std::to_string(n)});
    };

    SECTION("50 groups: WARN with the restore advice and the group ids") {
        insert_orphans(50);
        yuzu::test::LogCapture cap(spdlog::level::info);
        const auto res = r.owner.sweep_after_group_delete();
        cap.stop();
        CHECK(res.groups == 50);
        const std::string text = cap.text();
        CHECK(text.find("pass reaped 50 groups") != std::string::npos);
        CHECK(text.find("restore the whole database from one dump with the server stopped") !=
              std::string::npos);
        CHECK(text.find("do not delete groups until the groups are verified") !=
              std::string::npos);
        CHECK(text.find("group_ids=[") != std::string::npos);
    }
    SECTION("49 groups: an info line, no restore advice") {
        insert_orphans(49);
        yuzu::test::LogCapture cap(spdlog::level::info);
        const auto res = r.owner.sweep_after_group_delete();
        cap.stop();
        CHECK(res.groups == 49);
        const std::string text = cap.text();
        CHECK(text.find("pass reaped groups=49") != std::string::npos);
        CHECK(text.find("restore") == std::string::npos);
    }
}

TEST_CASE("orphan owner: no would-wipe decline below the threshold (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);

    SECTION("at the floor (50 orphans)") {
        r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, "
               "'{}', repeat('a', 64), 1 FROM generate_series(1, 50) g");
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kOk);
        CHECK(boot.groups == 50);
        CHECK(r.counter("boot", "would_wipe") == 0.0);
    }
    SECTION("60 orphans among 200 groups holding rows (less than half)") {
        r.exec("INSERT INTO management_group_store.management_groups (id, name) SELECT 'l' || "
               "lpad(g::text, 5, '0'), 'live ' || g FROM generate_series(1, 140) g");
        r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) SELECT 'l' || lpad(g::text, 5, '0'), 86400, "
               "'{}', repeat('a', 64), 1 FROM generate_series(1, 140) g");
        r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
               "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, "
               "'{}', repeat('a', 64), 1 FROM generate_series(1, 60) g");
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kOk);
        CHECK(boot.groups == 60);
        CHECK(r.counter("boot", "would_wipe") == 0.0);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 140);
    }
}

TEST_CASE("orphan owner: a legitimate delete of a 250-group subtree still reaps on the request "
          "path, 200 then 51, while enough groups stay alive (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.make_group(kParent, kRoot);
    r.seed(kParent, 1);
    for (int i = 0; i < 250; ++i) {
        char id[16];
        std::snprintf(id, sizeof id, "c%011d", i);
        r.make_group(id, kParent);
        r.seed(id, 1);
    }
    REQUIRE(r.groups.delete_group_recording_grants(kParent, 100).has_value());
    // 260 LIVE groups holding settings keep the would-wipe verdict quiet (251 orphans of 511
    // settings groups is below half): a subtree delete larger than the threshold with nothing
    // else alive is declined, which the request-path cases below pin.
    r.exec("INSERT INTO management_group_store.management_groups (id, name) SELECT 'l' || "
           "lpad(g::text, 5, '0'), 'live ' || g FROM generate_series(1, 260) g");
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'l' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 260) g");

    const auto first = r.owner.sweep_after_group_delete();
    CHECK(first.outcome == Outcome::kCapped);
    CHECK(first.groups == 200);
    const auto second = r.owner.sweep_after_group_delete();
    CHECK(second.outcome == Outcome::kOk);
    CHECK(second.groups == 51); // the other 50 children and the parent
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings WHERE "
                   "group_id NOT LIKE 'l%'") == 0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings WHERE "
                   "group_id LIKE 'l%'") == 260);
    CHECK(r.counter("group_delete", "would_wipe") == 0.0);
    CHECK(r.counter("group_delete", "capped") == 1.0);
}

namespace {

// `n` groups with a settings row and NO group row (orphans) / `n` LIVE groups (a group row and a
// settings row), ids prefixed so the two sets never collide.
void insert_orphan_settings(Rig& r, int n) {
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'w' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, $1::int) g",
           {std::to_string(n)});
}
// `age_s` is how old the settings rows are by the DATABASE clock (a year by default: aged, so it
// counts towards the would-wipe total); `prefix` keeps two batches' ids apart.
void insert_live_settings(Rig& r, int n, std::int64_t age_s = 365LL * 86400, char prefix = 'l') {
    const std::string pre(1, prefix);
    r.exec("INSERT INTO management_group_store.management_groups (id, name) SELECT $2 || "
           "lpad(g::text, 5, '0'), $2 || ' live ' || g FROM generate_series(1, $1::int) g",
           {std::to_string(n), pre});
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT $2 || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), EXTRACT(EPOCH FROM now())::bigint - $3::bigint "
           "FROM generate_series(1, $1::int) g",
           {std::to_string(n), pre, std::to_string(age_s)});
}

} // namespace

TEST_CASE("orphan owner: the request-path pass declines a would-wipe set on the statement's own "
          "snapshot and deletes nothing (UP-4)",
          "[pg][orphan_owner][7274][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.make_group(kParent, kRoot);
    r.seed(kLive, 2);
    r.seed(kParent, 2);
    insert_orphan_settings(r, 60); // a partial loss of the groups table, the root surviving

    yuzu::test::LogCapture cap(spdlog::level::warn);
    const auto res = r.owner.sweep_after_group_delete();
    cap.stop();
    CHECK(res.outcome == Outcome::kWouldWipe);
    CHECK(res.groups == 0);
    CHECK(res.settings_rows == 0);
    CHECK(res.history_rows == 0);
    CHECK(res.wipe_orphans == 60);
    CHECK(res.wipe_total == 62);
    CHECK(res.count_known);
    CHECK(res.count_orphans == 60);
    CHECK(res.count_total == 62);
    CHECK(r.counter("group_delete", "would_wipe") == 1.0);
    CHECK(r.counter("group_delete", "ok") == 0.0);
    CHECK(r.counter("group_delete", "failed") == 0.0);
    CHECK(r.reaped() == 0.0);
    CHECK(r.owner.sweep_statements_run_for_test() == 1); // ONE statement: verdict and delete together
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 62);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings_history") == 4);

    // The WARN is truthful for a request path: it states both counts and that nothing was deleted,
    // names the restore advice, and never tells the operator to restart.
    const std::string text = cap.text();
    CHECK(text.find("group_delete pass DECLINED (would wipe): orphans 60, live groups with "
                    "settings at least 1 day old 2;") != std::string::npos);
    CHECK(text.find("orphan group ids (first 50 of 60): [w00001,") != std::string::npos);
    CHECK(text.find(" and 10 more]") != std::string::npos);
    CHECK(text.find("retry DELETE for one listed group id at a time") != std::string::npos);
    CHECK(text.find("nothing was deleted") != std::string::npos);
    CHECK(text.find("restore the whole database from one dump with the server stopped") !=
          std::string::npos);
    CHECK(text.find("do not delete groups until the groups are verified") != std::string::npos);
    CHECK(text.find("restart") == std::string::npos);

    // Each further delete repeats the verdict, never the reap.
    const auto again = r.owner.sweep_after_group_delete();
    CHECK(again.outcome == Outcome::kWouldWipe);
    CHECK(r.counter("group_delete", "would_wipe") == 2.0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 62);

    // The targeted single-group statement is one named group and has no verdict: it still reaps.
    CHECK(r.owner.reap_group("w00001", Trigger::kDeleteRetry).groups == 1);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 61);
}

TEST_CASE("orphan owner: the request-path would-wipe boundary, both limbs, and the legitimate "
          "small case (UP-4)",
          "[pg][orphan_owner][7274][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);

    SECTION("a legitimate small delete (3 orphans) reaps") {
        insert_orphan_settings(r, 3);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 3);
        CHECK(r.counter("group_delete", "would_wipe") == 0.0);
    }
    SECTION("the floor limb: 50 orphans of 50 reap") {
        insert_orphan_settings(r, 50);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 50);
    }
    SECTION("the floor limb: 51 orphans of 51 decline") {
        insert_orphan_settings(r, 51);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_orphans == 51);
        CHECK(res.wipe_total == 51);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 51);
    }
    SECTION("the fraction limb: 60 orphans of 130 (over the floor, under half) reap") {
        insert_orphan_settings(r, 60);
        insert_live_settings(r, 70);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 60);
        CHECK(r.counter("group_delete", "would_wipe") == 0.0);
    }
    SECTION("the fraction limb: exactly half (60 of 120) is not more than half and reaps") {
        insert_orphan_settings(r, 60);
        insert_live_settings(r, 60);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 60);
    }
    SECTION("the fraction limb: half plus one (61 of 121) declines") {
        insert_orphan_settings(r, 61);
        insert_live_settings(r, 60);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_orphans == 61);
        CHECK(res.wipe_total == 121);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 121);
    }
}

TEST_CASE("orphan owner: the request-path verdict counts settings groups only, the boot verdict "
          "counts history too (UP-4)",
          "[pg][orphan_owner][7274][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed(kLive, 1);
    insert_orphan_settings(r, 3);
    // 60 history-only orphan groups (what late puts that lost a race leave): they are not candidates
    // of a request-path pass, so they must count toward neither of its numbers.
    r.exec("INSERT INTO software_collection_settings_store.settings_history (group_id, after_json, "
           "actor, at) SELECT 'h' || lpad(g::text, 5, '0'), '{}', 'someone', 1 FROM "
           "generate_series(1, 60) g");

    SECTION("the request-path pass sees 3 orphans of 4 settings groups and reaps them") {
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 3);
        CHECK(r.counter("group_delete", "would_wipe") == 0.0);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings_history "
                       "WHERE group_id LIKE 'h%'") == 60);
    }
    SECTION("the boot pass sees 63 orphans of 64 groups and declines") {
        const auto res = r.owner.sweep_at_boot();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_orphans == 63);
        CHECK(res.wipe_total == 64);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 4);
    }
}

TEST_CASE("orphan owner: live groups dilute the would-wipe total only once their settings are a "
          "day old (UP-4, hardened denominator)",
          "[pg][orphan_owner][7274][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    constexpr std::int64_t kDay = 86400;
    const auto settings_rows = [&] {
        return r.scalar("SELECT count(*) FROM software_collection_settings_store.settings");
    };

    SECTION("60 orphans and 100 FRESH live settings groups: the request path declines") {
        insert_orphan_settings(r, 60);
        insert_live_settings(r, 100, 0); // written just now: not counted
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_orphans == 60);
        CHECK(res.wipe_total == 60); // 60 orphans, no aged live group
        CHECK(res.groups == 0);
        CHECK(settings_rows() == 160);
        CHECK(r.counter("group_delete", "would_wipe") == 1.0);
    }
    SECTION("60 orphans and 100 live settings groups backdated 2 days: the pass reaps") {
        insert_orphan_settings(r, 60);
        insert_live_settings(r, 100, 2 * kDay);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 60); // 60 orphans against 100 aged live
        CHECK(settings_rows() == 100);
        CHECK(r.counter("group_delete", "would_wipe") == 0.0);
    }
    SECTION("a re-created tree never raises the bar: 300 fresh live groups beside 20 aged ones") {
        insert_orphan_settings(r, 60);
        insert_live_settings(r, 20, 2 * kDay);
        insert_live_settings(r, 300, 0, 'm'); // the operator re-creates groups after the loss
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_orphans == 60);
        CHECK(res.wipe_total == 80); // 60 orphans and the 20 aged live groups
        CHECK(settings_rows() == 380);
    }
    SECTION("boundary: 51 orphans decline against 50 aged live and reap against 51") {
        insert_orphan_settings(r, 51);
        insert_live_settings(r, 50);
        insert_live_settings(r, 10, 0, 'm'); // fresh groups beside them change nothing
        const auto decline = r.owner.sweep_after_group_delete();
        CHECK(decline.outcome == Outcome::kWouldWipe);
        CHECK(decline.wipe_orphans == 51);
        CHECK(decline.wipe_total == 101);
        CHECK(settings_rows() == 111);
        insert_live_settings(r, 1, kDay * 30, 'n'); // the 51st aged live group
        const auto reap = r.owner.sweep_after_group_delete();
        CHECK(reap.outcome == Outcome::kOk);
        CHECK(reap.groups == 51);
        CHECK(settings_rows() == 61);
    }
    SECTION("50 orphans reap whatever the live groups are") {
        insert_orphan_settings(r, 50);
        insert_live_settings(r, 100, 0);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kOk);
        CHECK(res.groups == 50);
    }
    SECTION("the age cutoff, +/- one hour around a day (the database clock cannot be frozen, so "
            "the exact cutoff second is not pinned, and the hour keeps a slow runner from aging "
            "the row between its insert and the sweep)") {
        insert_orphan_settings(r, 51);
        insert_live_settings(r, 50);
        insert_live_settings(r, 1, kDay - 3600, 'm'); // an hour short of a day: not counted
        const auto decline = r.owner.sweep_after_group_delete();
        CHECK(decline.outcome == Outcome::kWouldWipe);
        CHECK(decline.wipe_total == 101);
        // The same row made an hour older than a day counts: 51 orphans of 102 total, which is not
        // more than half.
        r.exec("UPDATE software_collection_settings_store.settings SET updated_at = "
               "EXTRACT(EPOCH FROM now())::bigint - $1::bigint WHERE group_id LIKE 'm%'",
               {std::to_string(kDay + 3600)});
        const auto reap = r.owner.sweep_after_group_delete();
        CHECK(reap.outcome == Outcome::kOk);
        CHECK(reap.groups == 51);
    }
    SECTION("a live group with history only (no settings row) never counts") {
        insert_orphan_settings(r, 51);
        r.make_group("hist00000001", kRoot);
        r.seed("hist00000001", 3, /*with_settings=*/false);
        const auto res = r.owner.sweep_after_group_delete();
        CHECK(res.outcome == Outcome::kWouldWipe);
        CHECK(res.wipe_total == 51); // kLive has no settings row either
        // The boot universe includes the history table; a history-only live group still adds 0.
        const auto boot = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200);
        CHECK(boot.outcome == Outcome::kWouldWipe);
        CHECK(boot.wipe_total == 51);
    }
}

TEST_CASE("orphan owner: the boot count and the sweep statement judge the same denominator "
          "(UP-4, hardened denominator)",
          "[pg][orphan_owner][7274][up4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    insert_orphan_settings(r, 60);

    SECTION("fresh live groups: the count declines, and the statement alone declines the same") {
        insert_live_settings(r, 100, 0);
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kWouldWipe);
        CHECK(boot.wipe_orphans == 60);
        CHECK(boot.wipe_total == 60);
        CHECK(r.owner.sweep_statements_run_for_test() == 0); // the COUNT declined
        const auto stmt = r.owner.sweep_pass(Trigger::kBoot, Guard::kRootAndNonRoot, true, 200);
        CHECK(stmt.outcome == Outcome::kWouldWipe); // the statement's own verdict agrees
        CHECK(stmt.wipe_orphans == boot.wipe_orphans);
        CHECK(stmt.wipe_total == boot.wipe_total);
        CHECK(r.owner.sweep_statements_run_for_test() == 1);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 160);
    }
    SECTION("aged live groups: the count passes, and the statement reaps") {
        insert_live_settings(r, 100, 2 * 86400);
        const auto boot = r.owner.sweep_at_boot();
        CHECK(boot.outcome == Outcome::kOk);
        CHECK(boot.groups == 60);
        CHECK(boot.count_known);
        CHECK(boot.count_orphans == 60);
        CHECK(boot.count_total == 160);
        CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings") == 100);
    }
}

TEST_CASE("orphan owner: the single-group reap on a delete retry counts its own trigger (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed("k01", 2);
    r.seed("k02", 2);
    r.seed(kLive, 2);

    const auto res = r.owner.reap_group("k01", Trigger::kDeleteRetry);
    CHECK(res.outcome == Outcome::kOk);
    CHECK(res.groups == 1);
    CHECK(r.n_settings("k01") == 0);
    CHECK(r.n_history("k01") == 0);
    CHECK(r.n_settings("k02") == 1); // one group only, never the general pass
    CHECK(r.counter("delete_retry", "ok") == 1.0);
    CHECK(r.counter("put_recheck", "ok") == 0.0);
    // A live group named by a retry is left alone.
    CHECK(r.owner.reap_group(kLive, Trigger::kDeleteRetry).groups == 0);
    CHECK(r.n_settings(kLive) == 1);
}

TEST_CASE("orphan owner: the transaction-local timeouts do not reach the next lease (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    // ONE connection, so the lease taken after the pass IS the connection the pass used.
    PgPool one{{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(one.valid());
    yuzu::MetricsRegistry metrics;
    CollectionSettingsOrphanOwner owner{one, &metrics};
    owner.set_timeouts_for_test(std::chrono::milliseconds(1234), std::chrono::milliseconds(4567));

    const auto setting = [&](const char* name) {
        auto lease = one.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(), (std::string("SELECT current_setting('") + name + "')").c_str(),
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return std::string(PQgetvalue(r.get(), 0, 0));
    };
    const std::string lock_before = setting("lock_timeout");
    const std::string stmt_before = setting("statement_timeout");
    CHECK(lock_before != "1234ms");
    CHECK(stmt_before != "4567ms");

    // The passes run (they decline: no root group exists in this database) inside a transaction
    // that set the shortened timeouts; a plain lease on the same connection must see the pool
    // values again.
    (void)owner.sweep_after_group_delete();
    (void)owner.reap_group("anything");
    CHECK(setting("lock_timeout") == lock_before);
    CHECK(setting("statement_timeout") == stmt_before);
}

TEST_CASE("orphan owner: two sweeps racing on two threads reap every group exactly once (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'r' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 120) g");
    r.exec("INSERT INTO software_collection_settings_store.settings_history (group_id, after_json, "
           "actor, at) SELECT 'r' || lpad(g::text, 5, '0'), '{}', 'someone', 1 FROM "
           "generate_series(1, 120) g");
    // 130 live groups holding settings keep the would-wipe verdict quiet for both passes.
    r.exec("INSERT INTO management_group_store.management_groups (id, name) SELECT 'l' || "
           "lpad(g::text, 5, '0'), 'live ' || g FROM generate_series(1, 130) g");
    r.exec("INSERT INTO software_collection_settings_store.settings (group_id, interval_s, "
           "plugins_json, version, updated_at) SELECT 'l' || lpad(g::text, 5, '0'), 86400, '{}', "
           "repeat('a', 64), 1 FROM generate_series(1, 130) g");
    r.owner.set_timeouts_for_test(std::chrono::seconds(10), std::chrono::seconds(20));

    std::atomic<bool> go{false};
    CollectionSettingsOrphanOwner::PassResult a, b;
    std::thread ta([&] {
        while (!go.load())
            std::this_thread::yield();
        a = r.owner.sweep_pass(Trigger::kGroupDelete, Guard::kRootExists, false, 200);
    });
    std::thread tb([&] {
        while (!go.load())
            std::this_thread::yield();
        b = r.owner.sweep_pass(Trigger::kGroupDelete, Guard::kRootExists, false, 200);
    });
    go.store(true);
    ta.join();
    tb.join();

    CHECK(a.outcome != Outcome::kFailed);
    CHECK(b.outcome != Outcome::kFailed);
    // Each settings row is deleted by exactly one of the two passes (SKIP LOCKED skips a row the
    // other holds; a row the other already deleted is not locked twice).
    CHECK(a.settings_rows + b.settings_rows == 120);
    CHECK(a.groups + b.groups == 120);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings WHERE "
                   "group_id LIKE 'r%'") == 0);
    CHECK(r.scalar("SELECT count(*) FROM software_collection_settings_store.settings_history "
                   "WHERE group_id LIKE 'r%'") == 0);
    // Nothing is left for a third pass.
    CHECK(r.owner.sweep_after_group_delete().groups == 0);
}

TEST_CASE("orphan owner: an exception thrown inside the transaction is `failed`, rolls back and "
          "never escapes (#7274)",
          "[pg][orphan_owner][7274]") {
    YUZU_REQUIRE_PG_DB_TPL(db, orphan_tpl);
    Rig r{db.dsn()};
    r.make_root();
    r.make_group(kLive, kRoot);
    r.seed("t01", 2);
    r.owner.set_throw_in_transaction_for_test(true);

    CollectionSettingsOrphanOwner::PassResult general, boot, targeted;
    REQUIRE_NOTHROW(general = r.owner.sweep_after_group_delete());
    REQUIRE_NOTHROW(boot = r.owner.sweep_at_boot());
    REQUIRE_NOTHROW(targeted = r.owner.reap_group("t01"));
    CHECK(general.outcome == Outcome::kFailed);
    CHECK(boot.outcome == Outcome::kFailed);
    CHECK(targeted.outcome == Outcome::kFailed);
    CHECK(general.groups == 0);
    // The DELETE ran inside the transaction and the unwinding rolled it back.
    CHECK(r.n_settings("t01") == 1);
    CHECK(r.n_history("t01") == 2);
    CHECK(r.counter("group_delete", "failed") == 1.0);
    CHECK(r.counter("boot", "failed") == 1.0);
    CHECK(r.counter("put_recheck", "failed") == 1.0);
    CHECK(r.reaped() == 0.0);
    r.owner.set_throw_in_transaction_for_test(false);
    CHECK(r.owner.reap_group("t01").groups == 1); // the pool is still healthy afterwards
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
        const auto reply = sca::put(stores, gid, R"({"interval_s":1,"watched_services":[]})", "tester", authority, audit);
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
