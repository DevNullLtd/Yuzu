/**
 * test_baseline_store.cpp — Unit tests for BaselineStore (Guardian Baselines)
 *
 * Covers:
 *   - schema migration applies cleanly against a fresh Postgres database
 *   - baseline CRUD round-trip (create / get / list / update / delete)
 *   - create generates a 12-hex id when none is supplied, honours a caller id
 *   - UNIQUE(name) collision surfaces as a kConflictPrefix error
 *   - unknown-id update/delete return a non-conflict error
 *   - created_at/updated_at stamped by the store; updated_at advances on update
 *   - member set replace is transactional + de-duplicates; get is sorted
 *   - set_members on a non-existent baseline is a not-found error
 *   - assignment include/exclude round-trip; invalid disposition aborts cleanly;
 *     duplicate group_id collapses to the last disposition (PK invariant)
 *   - delete_baseline cascades member + assignment rows (FK ON DELETE CASCADE)
 *   - reverse lookups: baselines_containing_rule, list_deployed_baselines
 *   - cross-store cleanup: remove_rule_everywhere / remove_group_everywhere
 *   - ADR-0055 catastrophic-read set: deployed_member_rule_ids() (both
 *     overloads) source from deployed_snapshot, NOT live members; a degraded
 *     store returns std::unexpected, never a silent empty container; a
 *     malformed/empty snapshot is a successful read that skips, not a degrade
 *   - get_members_checked() degrade-distinguishable twin of get_members()
 *   - list_baselines_checked() / get_assignment_checked() / member_count_checked():
 *     the same posture for the display reads the public baseline twins consume
 *   - bad-path (unroutable DSN) yields a closed store with sentinel returns
 *   - migration idempotency: re-open the same dsn
 *
 * No legacy-SQLite backfill test coverage: the dedicated backfill TEST_CASE
 * suite (ADR-0009/0055) was removed as part of a fresh-start-by-default
 * policy change (ADR-0009 amendment, 2026-08-25) -- no production fleet has
 * ever run a pre-Postgres build. BaselineStore::migrate_from_sqlite() itself
 * was retired (chore/retire-migrate-from-sqlite-batch-b, #3623); the "bad
 * path yields a closed store" test is unaffected -- it exercises
 * construction against an unroutable DSN, one of many sentinel-return
 * checks on a closed store, unrelated to backfill correctness.
 */

#include "baseline_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "store_errors.hpp"
#include "baseline_commit_fault.hpp"
#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <thread>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): every test
// below constructs its own BaselineStore against a clone of this schema
// (ADR-0055 migration).
yuzu::test::PgTestTemplate baselinestore_tpl{"baselinestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    BaselineStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("baselinestore template: store failed to migrate");
}};

Baseline make_baseline(std::string name) {
    Baseline b;
    b.name = std::move(name);
    b.description = "desc";
    b.created_by = "alice";
    b.updated_by = "alice";
    return b;
}

void exec_sql(const std::string& dsn, const std::string& sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult r{PQexec(conn.get(), sql.c_str())};
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.ok());
}

// Like exec_sql but never throws and asserts nothing, for use in a destructor (ScopeExit) that
// may run during unwinding. A failure is swallowed: the per-test database is dropped anyway.
void exec_sql_nothrow(const std::string& dsn, const std::string& sql) noexcept {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) == CONNECTION_OK)
        pg::PgResult result{PQexec(conn.get(), sql.c_str())};
}

// Simulate guardian_routes.cpp's deploy_baseline handler: snapshot the
// current member set into deployed_snapshot and flip lifecycle to deployed.
void deploy(BaselineStore& store, const std::string& baseline_id) {
    auto members = store.get_members_checked(baseline_id);
    REQUIRE(members.has_value());
    auto b = store.get_baseline(baseline_id);
    REQUIRE(b.has_value());
    b->lifecycle = kBaselineDeployed;
    b->deployed_snapshot = nlohmann::json(*members).dump();
    b->deployed_by = "bob";
    REQUIRE(store.update_baseline(*b).has_value());
}

} // namespace

// ── CRUD ─────────────────────────────────────────────────────────────────────

TEST_CASE("BaselineStore opens and applies its schema", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    REQUIRE(store.baseline_count() == 0);
}

TEST_CASE("BaselineStore::deployed_baseline_count_checked counts only deployed Baselines and "
          "reports an error on degrade, never 0",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    auto none = store.deployed_baseline_count_checked();
    REQUIRE(none.has_value());
    CHECK(*none == 0);

    auto draft = store.create_baseline(make_baseline("draft-only"));
    auto live = store.create_baseline(make_baseline("will-deploy"));
    REQUIRE(draft.has_value());
    REQUIRE(live.has_value());
    deploy(store, *live);

    auto one = store.deployed_baseline_count_checked();
    REQUIRE(one.has_value());
    CHECK(*one == 1); // the draft is not counted
    CHECK(store.baseline_count() == 2);

    SECTION("a query-level failure") {
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines RENAME TO baselines_broken");
        auto degraded = store.deployed_baseline_count_checked();
        REQUIRE_FALSE(degraded.has_value());
        CHECK_FALSE(degraded.error().empty());
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines_broken RENAME TO baselines");
    }
    SECTION("a closed store") {
        PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
        BaselineStore bad(bad_pool);
        auto degraded = bad.deployed_baseline_count_checked();
        REQUIRE_FALSE(degraded.has_value());
        CHECK_FALSE(degraded.error().empty());
    }
}

TEST_CASE("Baseline CRUD round-trip", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    auto created = store.create_baseline(make_baseline("CIS Windows L1"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    REQUIRE_FALSE(id.empty());
    REQUIRE(store.baseline_count() == 1);

    auto got = store.get_baseline(id);
    REQUIRE(got.has_value());
    CHECK(got->name == "CIS Windows L1");
    CHECK(got->description == "desc");
    CHECK(got->lifecycle == kBaselineDraft); // defaults to draft
    CHECK(got->created_by == "alice");
    CHECK(got->created_at > 0);
    CHECK(got->updated_at > 0);
    CHECK(got->deployed_at == 0);

    auto all = store.list_baselines();
    REQUIRE(all.size() == 1);
    CHECK(all[0].baseline_id == id);

    // Update mutable scalars (e.g. a deploy flipping lifecycle).
    Baseline upd = *got;
    upd.description = "edited";
    upd.lifecycle = kBaselineDeployed;
    upd.deployed_by = "bob";
    upd.deployed_at = 1000;
    upd.updated_by = "bob";
    REQUIRE(store.update_baseline(upd).has_value());

    auto after = store.get_baseline(id);
    REQUIRE(after.has_value());
    CHECK(after->description == "edited");
    CHECK(after->lifecycle == kBaselineDeployed);
    CHECK(after->deployed_by == "bob");
    CHECK(after->deployed_at == 1000);
    CHECK(after->created_at == got->created_at); // immutable
    CHECK(after->updated_at >= got->updated_at); // re-stamped

    REQUIRE(store.delete_baseline(id).has_value());
    CHECK_FALSE(store.get_baseline(id).has_value());
    CHECK(store.baseline_count() == 0);
}

TEST_CASE("create_baseline honours a caller-supplied id", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    Baseline b = make_baseline("named");
    b.baseline_id = "fixed-id-123";
    auto created = store.create_baseline(b);
    REQUIRE(created.has_value());
    CHECK(*created == "fixed-id-123");
    CHECK(store.get_baseline("fixed-id-123").has_value());
}

TEST_CASE("Duplicate baseline name is a conflict error", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.create_baseline(make_baseline("dup")).has_value());

    auto again = store.create_baseline(make_baseline("dup"));
    REQUIRE_FALSE(again.has_value());
    CHECK(is_conflict_error(again.error()));
}

TEST_CASE("update/delete of unknown baseline are non-conflict errors", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};

    Baseline ghost = make_baseline("ghost");
    ghost.baseline_id = "no-such";
    auto u = store.update_baseline(ghost);
    REQUIRE_FALSE(u.has_value());
    CHECK_FALSE(is_conflict_error(u.error()));

    auto d = store.delete_baseline("no-such");
    REQUIRE_FALSE(d.has_value());
    CHECK_FALSE(is_conflict_error(d.error()));
}

TEST_CASE("create_baseline/update_baseline reject an invalid lifecycle", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};

    Baseline bad = make_baseline("bad-lifecycle");
    bad.lifecycle = "active"; // not draft/deployed
    auto created = store.create_baseline(bad);
    REQUIRE_FALSE(created.has_value());
    CHECK_FALSE(is_conflict_error(created.error()));
    CHECK_FALSE(store.get_baseline_by_name("bad-lifecycle", nullptr).has_value());

    const std::string id = *store.create_baseline(make_baseline("ok-lifecycle"));
    Baseline update = *store.get_baseline(id);
    update.lifecycle = "active";
    auto updated = store.update_baseline(update);
    REQUIRE_FALSE(updated.has_value());
    CHECK_FALSE(is_conflict_error(updated.error()));
    CHECK(store.get_baseline(id)->lifecycle == kBaselineDraft); // untouched
}

TEST_CASE("ADR-0055: member replacement rolls back on mid-write failure and recovers",
          "[pg][baseline_store][adr0055_members_atomicity]") {
    // ADR-0055, Decision / Posture: authoritative CRUD failures reach the caller;
    // Decision / Backfill records set_members' atomic full-replace contract.
    // Exercise the real writer. The old happy-path-only case could not detect
    // a DELETE committed separately from the replacement INSERTs.
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto created = store.create_baseline(make_baseline("members"));
    REQUIRE(created.has_value());
    const std::string id = *created;

    // Observe committed state from a separate connection, not through the
    // writer's return value or a read helper that collapses errors to empty.
    struct MemberState {
        std::string updated_at;
        std::vector<std::string> rules;
    };
    const auto read_durable_state = [&] {
        pg::PgConn observer{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(observer.get()) == CONNECTION_OK);
        const auto rows = pg::exec_params(
            observer.get(),
            "SELECT b.updated_at::text, r.rule_id FROM baseline_store.baselines b "
            "LEFT JOIN baseline_store.baseline_rules r USING (baseline_id) "
            "WHERE b.baseline_id = $1 ORDER BY r.rule_id",
            std::vector<std::string>{id});
        REQUIRE(rows.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(rows.get()) > 0); // parent must survive even an empty member set
        MemberState state{PQgetvalue(rows.get(), 0, 0), {}};
        for (int i = 0; i < PQntuples(rows.get()); ++i) {
            if (!PQgetisnull(rows.get(), i, 1))
                state.rules.emplace_back(PQgetvalue(rows.get(), i, 1));
        }
        return state;
    };

    REQUIRE(store.set_members(id, {"r1", "r2", "r1", "", "r3"}).has_value());
    auto m = store.get_members(id);
    REQUIRE(m == std::vector<std::string>{"r1", "r2", "r3"}); // sorted, de-duped, blanks dropped
    CHECK(store.member_count(id) == 3);
    REQUIRE(read_durable_state().rules == m);

    // Make the parent touch distinguishable without sleeping across its
    // second-granularity timestamp. The failed write must roll it back too.
    exec_sql(db.dsn(), "UPDATE baseline_store.baselines SET updated_at = 1 "
                       "WHERE baseline_id = '" + id + "'");
    const auto before = read_durable_state();
    REQUIRE(before.updated_at == "1");

    const std::string remove_fault =
        "DROP TRIGGER IF EXISTS yuzu_test_members_fault ON baseline_store.baseline_rules; "
        "DROP FUNCTION IF EXISTS baseline_store.yuzu_test_members_fault()";
    yuzu::test::ScopeExit restore{[&] { exec_sql_nothrow(db.dsn(), remove_fault); }};
    exec_sql(db.dsn(), R"SQL(
        CREATE FUNCTION baseline_store.yuzu_test_members_fault() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.rule_id = 'r2' THEN
                IF NOT EXISTS (SELECT 1 FROM baseline_store.baseline_rules
                               WHERE baseline_id = NEW.baseline_id AND rule_id = 'r9')
                   OR EXISTS (SELECT 1 FROM baseline_store.baseline_rules
                              WHERE baseline_id = NEW.baseline_id
                                AND rule_id IN ('r1', 'r2', 'r3')) THEN
                    RAISE EXCEPTION 'member fault did not reach the expected write boundary';
                END IF;
                RAISE EXCEPTION 'yuzu_test_members_mid_insert_failure';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER yuzu_test_members_fault BEFORE INSERT
        ON baseline_store.baseline_rules FOR EACH ROW
        EXECUTE FUNCTION baseline_store.yuzu_test_members_fault()
    )SQL");

    const auto failed = store.set_members(id, {"r9", "r2"});
    REQUIRE_FALSE(failed.has_value());
    // This exact marker also proves the fault happened AFTER the delete and
    // the first replacement insert, rather than during admission or setup.
    CHECK(failed.error().find("yuzu_test_members_mid_insert_failure") != std::string::npos);
    CHECK_FALSE(is_conflict_error(failed.error()));
    const auto after_failure = read_durable_state();
    CHECK(after_failure.rules == before.rules);
    CHECK(after_failure.updated_at == before.updated_at);

    // The same valid request succeeds once the database fault is removed;
    // the one-connection pool must remain usable after the aborted write.
    exec_sql(db.dsn(), remove_fault);
    REQUIRE(store.set_members(id, {"r9", "r2"}).has_value());
    const auto recovered = read_durable_state();
    CHECK(recovered.rules == std::vector<std::string>{"r2", "r9"});
    CHECK(recovered.updated_at != before.updated_at);
    CHECK(store.get_members(id) == recovered.rules);

    // Clear.
    REQUIRE(store.set_members(id, {}).has_value());
    CHECK(store.get_members(id).empty());
    CHECK(read_durable_state().rules.empty());
}

TEST_CASE("set_members on a non-existent baseline is not-found", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto r = store.set_members("nope", {"r1"});
    REQUIRE_FALSE(r.has_value());
    CHECK_FALSE(is_conflict_error(r.error()));
}

TEST_CASE("set_members and update_baseline_atomic store ids whose text looks like array syntax",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("Members"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    // The ids travel as one array parameter: quotes, backslashes, commas, braces, spaces and the
    // word NULL are plain text, stored as given, and duplicates and blanks still collapse.
    const std::vector<std::string> ids{"a\"b", "c\\d", "e,f", "{g}", "h i", "NULL", "a\"b", "",
                                       "caf\xC3\xA9"};
    std::vector<std::string> expected{"NULL", "a\"b", "c\\d", "caf\xC3\xA9", "e,f", "h i", "{g}"};
    std::sort(expected.begin(), expected.end());

    // The store sorts by the database's collation, so compare as sorted sets.
    const auto stored = [&] {
        auto got = store.get_members(id);
        std::sort(got.begin(), got.end());
        return got;
    };
    REQUIRE(store.set_members(id, ids).has_value());
    CHECK(stored() == expected);

    REQUIRE(store.set_members(id, {"only"}).has_value());
    const auto written = store.update_baseline_atomic(id, std::string{"Renamed"}, std::nullopt,
                                                      "alice", ids);
    REQUIRE(written.has_value());
    CHECK(written->prev_name == "Members"); // the name the row held when this write took it
    CHECK(stored() == expected);

    // An empty list clears; a list of blanks stores nothing.
    REQUIRE(store.update_baseline_atomic(id, std::nullopt, std::nullopt, "alice",
                                         std::vector<std::string>{"", ""})
                .has_value());
    CHECK(store.get_members(id).empty());
}

TEST_CASE("set_members/set_assignment with an EMPTY payload against a baseline that never "
          "existed is not-found, not a silent success",
          "[pg][baseline_store]") {
    // Regression test, NOT a TOCTOU race pin (governance Gate-8 re-review
    // correction: quality-engineer found the original comment here
    // overclaimed — a baseline_id that never existed was ALREADY caught by
    // the pre-fix code's up-front existence check; this case was never
    // racy). What this DOES pin: the post-fix touch-UPDATE's RETURNING-based
    // not-found detection still works correctly for the never-existed case,
    // now that the separate existence-check lease is gone. The actual TOCTOU
    // race — a baseline that EXISTS at call time, concurrently deleted mid-
    // operation — is pinned by the next test below, which holds the row lock
    // deliberately rather than relying on thread-scheduling luck.
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};

    auto members_r = store.set_members("nope", {});
    REQUIRE_FALSE(members_r.has_value());
    CHECK_FALSE(is_conflict_error(members_r.error()));

    auto assignment_r = store.set_assignment("nope", {});
    REQUIRE_FALSE(assignment_r.has_value());
    CHECK_FALSE(is_conflict_error(assignment_r.error()));
}

TEST_CASE("set_members correctly reports not-found when a concurrent DELETE wins the row-lock "
          "race against the touch-UPDATE (genuine TOCTOU reproduction, not thread-timing luck)",
          "[pg][baseline_store][concurrency]") {
    // This is the race the TOCTOU fix actually closes: a baseline that
    // EXISTS at call time, concurrently deleted mid-operation — NOT the
    // never-existed case in the test above (governance Gate-8 correction;
    // quality-engineer found that case was never racy). Uses a second,
    // independent connection holding an uncommitted DELETE to deterministically
    // force the interleaving via Postgres's own row lock, rather than hoping
    // two threads happen to race: store's set_members call is made to
    // genuinely BLOCK on the touch-UPDATE's row lock until this test resolves
    // the locker's transaction, so the outcome is controlled, not probabilistic.
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("race-victim"));

    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    {
        pg::PgResult r{PQexec(locker.get(), "BEGIN")};
        REQUIRE(r.ok());
    }
    {
        pg::PgResult r{PQexec(
            locker.get(),
            ("DELETE FROM baseline_store.baselines WHERE baseline_id = '" + id + "'").c_str())};
        REQUIRE(r.ok());
        CHECK(std::string(PQcmdTuples(r.get())) == "1");
    }
    // The row is now deleted-but-uncommitted: a concurrent UPDATE targeting
    // it must block until this transaction resolves (Postgres row-lock
    // semantics), then see the row is genuinely gone once we commit.
    bool set_members_ok = false;
    std::string set_members_error;
    std::chrono::steady_clock::duration call_duration{};
    std::thread t([&] {
        // Timestamped INSIDE the thread, not before spawning it — a
        // pre-spawn timestamp would still pass the >=150ms check below even
        // if the thread were scheduled so late it only reached the
        // touch-UPDATE after COMMIT already ran (quality-engineer, Gate 8
        // round 2: catches the already-deleted fast-path silently satisfying
        // the same assertion meant to prove the blocked-then-re-evaluate path).
        const auto call_start = std::chrono::steady_clock::now();
        auto r = store.set_members(id, {});
        call_duration = std::chrono::steady_clock::now() - call_start;
        set_members_ok = r.has_value();
        if (!r)
            set_members_error = r.error();
    });
    // Not load-bearing for correctness (the row lock forces the ordering
    // regardless of timing) — only gives the thread a realistic chance to
    // actually reach and block on the lock before we resolve it, rather than
    // committing before the thread has even started.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    // Join BEFORE any assertion that could throw (quality-engineer, Gate 8
    // round 2): a REQUIRE between spawning `t` and joining it would unwind
    // past a still-joinable std::thread on failure and call std::terminate,
    // aborting the whole shard instead of failing one test.
    pg::PgResult commit_result{PQexec(locker.get(), "COMMIT")};
    const bool commit_ok = commit_result.ok();
    const std::string commit_error = commit_ok ? "" : PQresultErrorMessage(commit_result.get());
    t.join();
    REQUIRE(commit_ok);
    INFO(commit_error);

    // Self-verifying against a future regression that weakens the row lock
    // (e.g. a read-committed lookup instead of the locking UPDATE): if
    // set_members's touch-UPDATE did NOT block on the held lock, it would
    // return almost immediately, well under the 200ms this test controls —
    // proving the test exercised the intended blocking path, not just a
    // coincidentally-correct fast race.
    CHECK(call_duration >= std::chrono::milliseconds(150));

    // The delete won the race: set_members must report not-found, never a
    // silent success against the now-deleted baseline (the pre-fix defect —
    // a row-count-blind touch-UPDATE reporting PGRES_COMMAND_OK on 0 rows).
    REQUIRE_FALSE(set_members_ok);
    CHECK(set_members_error.find("not found") != std::string::npos);
    CHECK(store.get_baseline(id).has_value() == false);
}

TEST_CASE("Assignment include/exclude round-trip and validation", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("assign"));

    REQUIRE(store.set_assignment(id, {{"g-prod", kAssignInclude}, {"g-jump", kAssignExclude}})
                .has_value());
    auto a = store.get_assignment(id);
    REQUIRE(a.size() == 2);
    // ORDER BY disposition, group_id → exclude sorts before include.
    CHECK(a[0].disposition == kAssignExclude);
    CHECK(a[0].group_id == "g-jump");
    CHECK(a[1].disposition == kAssignInclude);
    CHECK(a[1].group_id == "g-prod");

    // Invalid disposition aborts with nothing changed.
    auto bad = store.set_assignment(id, {{"g-x", "maybe"}});
    REQUIRE_FALSE(bad.has_value());
    CHECK_FALSE(is_conflict_error(bad.error()));
    CHECK(store.get_assignment(id).size() == 2); // untouched

    // Duplicate group_id collapses to the LAST disposition (PK invariant).
    REQUIRE(store.set_assignment(id, {{"g-dup", kAssignInclude}, {"g-dup", kAssignExclude}})
                .has_value());
    auto d = store.get_assignment(id);
    REQUIRE(d.size() == 1);
    CHECK(d[0].group_id == "g-dup");
    CHECK(d[0].disposition == kAssignExclude);
}

TEST_CASE("set_members/set_assignment advance the parent baseline's updated_at",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("touch"));

    // updated_at is a stored second-granular epoch bigint, so two writes inside one
    // second would store the same value. Rewind the stored row 2 s in SQL (no
    // production change, no sleeping) so the next write must land strictly later.
    const auto rewind_updated_at = [&] {
        exec_sql(db.dsn(), "UPDATE baseline_store.baselines SET updated_at = updated_at - 2 "
                           "WHERE baseline_id = '" + id + "'");
    };

    rewind_updated_at();
    const int64_t created_updated_at = store.get_baseline(id)->updated_at;

    REQUIRE(store.set_members(id, {"r1"}).has_value());
    const int64_t after_members = store.get_baseline(id)->updated_at;
    CHECK(after_members > created_updated_at);

    rewind_updated_at();
    const int64_t before_assignment = store.get_baseline(id)->updated_at;

    REQUIRE(store.set_assignment(id, {{"g1", kAssignInclude}}).has_value());
    const int64_t after_assignment = store.get_baseline(id)->updated_at;
    CHECK(after_assignment > before_assignment);
}

TEST_CASE("delete_baseline cascades members and assignment", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("cascade"));
    REQUIRE(store.set_members(id, {"r1", "r2"}).has_value());
    REQUIRE(store.set_assignment(id, {{"g1", kAssignInclude}}).has_value());

    REQUIRE(store.delete_baseline(id).has_value());

    // If the FK cascade did not fire, these WHERE baseline_id=? queries would
    // still return the orphaned rows.
    CHECK(store.get_members(id).empty());
    CHECK(store.get_assignment(id).empty());
}

TEST_CASE("Reverse lookups: baselines_containing_rule + list_deployed_baselines",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string a = *store.create_baseline(make_baseline("A"));
    const std::string b = *store.create_baseline(make_baseline("B"));
    REQUIRE(store.set_members(a, {"shared", "only-a"}).has_value());
    REQUIRE(store.set_members(b, {"shared"}).has_value());

    auto containing = store.baselines_containing_rule("shared");
    std::sort(containing.begin(), containing.end());
    auto expect = std::vector<std::string>{a, b};
    std::sort(expect.begin(), expect.end());
    CHECK(containing == expect);
    CHECK(store.baselines_containing_rule("only-a") == std::vector<std::string>{a});

    // Only B is deployed.
    Baseline bb = *store.get_baseline(b);
    bb.lifecycle = kBaselineDeployed;
    REQUIRE(store.update_baseline(bb).has_value());
    auto deployed = store.list_deployed_baselines();
    REQUIRE(deployed.size() == 1);
    CHECK(deployed[0].baseline_id == b);
}

TEST_CASE("Cross-store cleanup hooks remove rows from every baseline", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string a = *store.create_baseline(make_baseline("A"));
    const std::string b = *store.create_baseline(make_baseline("B"));
    REQUIRE(store.set_members(a, {"r-gone", "keep"}).has_value());
    REQUIRE(store.set_members(b, {"r-gone"}).has_value());
    REQUIRE(store.set_assignment(a, {{"g-gone", kAssignInclude}}).has_value());
    REQUIRE(store.set_assignment(b, {{"g-gone", kAssignExclude}}).has_value());

    CHECK(store.remove_rule_everywhere("r-gone") == 2);
    CHECK(store.get_members(a) == std::vector<std::string>{"keep"});
    CHECK(store.get_members(b).empty());

    CHECK(store.remove_group_everywhere("g-gone") == 2);
    CHECK(store.get_assignment(a).empty());
    CHECK(store.get_assignment(b).empty());

    // Idempotent: removing what's already gone reports zero.
    CHECK(store.remove_rule_everywhere("r-gone") == 0);
}

TEST_CASE("Baselines persist across reopen", "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    std::string id;
    {
        PgPool pool1{{.conninfo = db.dsn(), .size = 4}};
        BaselineStore store{pool1};
        REQUIRE(store.is_open());
        id = *store.create_baseline(make_baseline("persist"));
        REQUIRE(store.set_members(id, {"r1"}).has_value());
    }
    {
        PgPool pool2{{.conninfo = db.dsn(), .size = 4}};
        BaselineStore store{pool2}; // migration idempotent against the already-applied schema
        REQUIRE(store.is_open());
        auto got = store.get_baseline(id);
        REQUIRE(got.has_value());
        CHECK(got->name == "persist");
        CHECK(store.get_members(id) == std::vector<std::string>{"r1"});
    }
}

// ── Catastrophic-read set (ADR-0055, CLAUDE.md Guardian invariant) ─────────

TEST_CASE("deployed_member_rule_ids sources the deployed snapshot, not live members",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("deploy-target"));
    REQUIRE(store.set_members(id, {"guard-a", "guard-b"}).has_value());
    deploy(store, id);

    auto fleet = store.deployed_member_rule_ids();
    REQUIRE(fleet.has_value());
    CHECK(*fleet == std::unordered_set<std::string>{"guard-a", "guard-b"});

    auto per_baseline = store.deployed_member_rule_ids(id);
    REQUIRE(per_baseline.has_value());
    CHECK(*per_baseline == std::vector<std::string>{"guard-a", "guard-b"});

    // Draft-edit the live member set WITHOUT re-deploying — the catastrophic
    // invariant: the enforced set must NOT change until a Push-gated
    // re-deploy rewrites deployed_snapshot.
    REQUIRE(store.set_members(id, {"guard-c"}).has_value());
    CHECK(store.get_members(id) == std::vector<std::string>{"guard-c"}); // live members DID change

    auto fleet_after_edit = store.deployed_member_rule_ids();
    REQUIRE(fleet_after_edit.has_value());
    CHECK(*fleet_after_edit == std::unordered_set<std::string>{"guard-a", "guard-b"}); // unchanged

    auto per_baseline_after_edit = store.deployed_member_rule_ids(id);
    REQUIRE(per_baseline_after_edit.has_value());
    CHECK(*per_baseline_after_edit == std::vector<std::string>{"guard-a", "guard-b"}); // unchanged

    // Re-deploy converges the enforced set to the new live members.
    deploy(store, id);
    auto fleet_after_redeploy = store.deployed_member_rule_ids();
    REQUIRE(fleet_after_redeploy.has_value());
    CHECK(*fleet_after_redeploy == std::unordered_set<std::string>{"guard-c"});
}

TEST_CASE("deployed_member_rule_ids: a malformed/empty snapshot is a successful skip, not a "
          "degrade",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    const std::string id = *store.create_baseline(make_baseline("malformed-snap"));

    // Never deployed: draft lifecycle, empty snapshot column.
    auto never_deployed = store.deployed_member_rule_ids();
    REQUIRE(never_deployed.has_value());
    CHECK(never_deployed->empty());
    auto never_deployed_pb = store.deployed_member_rule_ids(id);
    REQUIRE(never_deployed_pb.has_value());
    CHECK(never_deployed_pb->empty());

    // Deployed with a genuinely malformed (non-JSON-array) snapshot — the
    // store's public API can never write this; simulate a corrupt row
    // directly to exercise the fail-closed parse path.
    exec_sql(db.dsn(), "UPDATE baseline_store.baselines SET lifecycle = 'deployed', "
                       "deployed_snapshot = 'not json at all' WHERE baseline_id = '" + id + "'");
    auto malformed = store.deployed_member_rule_ids();
    REQUIRE(malformed.has_value()); // successful read, NOT std::unexpected
    CHECK(malformed->empty());
    auto malformed_pb = store.deployed_member_rule_ids(id);
    REQUIRE(malformed_pb.has_value());
    CHECK(malformed_pb->empty());
}

TEST_CASE("Bad path (unroutable DSN) yields a closed store with sentinel returns",
          "[pg][baseline_store]") {
    // No live rig needed — an unroutable address fails fast everywhere
    // (mirrors GuaranteedStateStore's equivalent bad-path test, ADR-0038).
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    BaselineStore bad(bad_pool);
    CHECK_FALSE(bad.is_open());

    CHECK_FALSE(bad.create_baseline(make_baseline("x")).has_value());
    CHECK_FALSE(bad.get_baseline("x").has_value());
    bool store_ok = true;
    CHECK_FALSE(bad.get_baseline_by_name("x", &store_ok).has_value());
    CHECK_FALSE(store_ok); // fault, not a genuine miss
    CHECK(bad.list_baselines().empty());
    CHECK_FALSE(bad.update_baseline(make_baseline("x")).has_value());
    CHECK_FALSE(bad.delete_baseline("x").has_value());
    CHECK_FALSE(bad.set_members("x", {"r1"}).has_value());
    CHECK(bad.get_members("x").empty());
    // get_members_checked is degrade-distinguishable: unexpected, not empty.
    CHECK_FALSE(bad.get_members_checked("x").has_value());
    CHECK_FALSE(bad.get_baseline_with_members("x").has_value()); // a degrade, not a not-found
    CHECK(bad.baselines_containing_rule("x").empty());
    CHECK(bad.remove_rule_everywhere("x") == 0);
    CHECK_FALSE(bad.set_assignment("x", {{"g1", kAssignInclude}}).has_value());
    CHECK(bad.get_assignment("x").empty());
    CHECK(bad.remove_group_everywhere("x") == 0);
    CHECK(bad.list_deployed_baselines().empty());
    // Catastrophic-read set: unexpected on a closed store, never a silent
    // empty container.
    CHECK_FALSE(bad.deployed_member_rule_ids().has_value());
    CHECK_FALSE(bad.deployed_member_rule_ids("x").has_value());
    CHECK(bad.baseline_count() == 0);
    CHECK(bad.member_count("x") == 0);
    // The checked twins of the three display reads are degrade-distinguishable too.
    CHECK_FALSE(bad.list_baselines_checked().has_value());
    CHECK_FALSE(bad.get_assignment_checked("x").has_value());
    CHECK_FALSE(bad.member_count_checked("x").has_value());
}

TEST_CASE("BaselineStore checked display reads: values on success, error on degrade, never empty",
          "[pg][baseline_store]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    // A genuinely empty store is a SUCCESSFUL empty read, distinguishable from a degrade.
    auto none = store.list_baselines_checked();
    REQUIRE(none.has_value());
    CHECK(none->empty());

    auto b_id = store.create_baseline(make_baseline("bravo"));
    auto a_id = store.create_baseline(make_baseline("alpha"));
    REQUIRE(a_id.has_value());
    REQUIRE(b_id.has_value());
    REQUIRE(store.set_members(*a_id, {"r2", "r1"}).has_value());
    REQUIRE(store.set_assignment(*a_id, {{"g-ex", kAssignExclude}, {"g-in", kAssignInclude}})
                .has_value());

    SECTION("success matches the plain reads") {
        auto list = store.list_baselines_checked();
        REQUIRE(list.has_value());
        REQUIRE(list->size() == 2);
        CHECK((*list)[0].name == "alpha"); // ORDER BY name
        CHECK((*list)[1].name == "bravo");
        CHECK(list->size() == store.list_baselines().size());

        auto assignment = store.get_assignment_checked(*a_id);
        REQUIRE(assignment.has_value());
        REQUIRE(assignment->size() == 2);
        CHECK((*assignment)[0].group_id == "g-ex"); // 'exclude' sorts before 'include'
        CHECK((*assignment)[1].group_id == "g-in");

        auto count = store.member_count_checked(*a_id);
        REQUIRE(count.has_value());
        CHECK(*count == 2);
        CHECK(store.member_count(*a_id) == 2);

        // A baseline with no members/assignment is a successful zero, not a degrade.
        auto empty_count = store.member_count_checked(*b_id);
        REQUIRE(empty_count.has_value());
        CHECK(*empty_count == 0);
        auto empty_assign = store.get_assignment_checked(*b_id);
        REQUIRE(empty_assign.has_value());
        CHECK(empty_assign->empty());
    }
    SECTION("a query-level failure is an error, while the plain reads keep their empty fallback") {
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines RENAME TO baselines_broken");
        auto list = store.list_baselines_checked();
        REQUIRE_FALSE(list.has_value());
        CHECK_FALSE(list.error().empty());
        CHECK(store.list_baselines().empty());
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines_broken RENAME TO baselines");

        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baseline_groups RENAME TO groups_broken");
        auto assignment = store.get_assignment_checked(*a_id);
        REQUIRE_FALSE(assignment.has_value());
        CHECK_FALSE(assignment.error().empty());
        CHECK(store.get_assignment(*a_id).empty());
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.groups_broken RENAME TO baseline_groups");

        exec_sql(db.dsn(), "ALTER TABLE baseline_store.baseline_rules RENAME TO rules_broken");
        auto count = store.member_count_checked(*a_id);
        REQUIRE_FALSE(count.has_value());
        CHECK_FALSE(count.error().empty());
        CHECK(store.member_count(*a_id) == 0);
        exec_sql(db.dsn(), "ALTER TABLE baseline_store.rules_broken RENAME TO baseline_rules");

        // Recovers once the schema is back.
        CHECK(store.member_count_checked(*a_id).value_or(0) == 2);
    }
}

// ── Post-mutation hook (#5513) ─────────────────────────────────────────────────
// The heartbeat reconcile's caches are dropped by this hook on a committed update (a deploy
// rewrites the deployed snapshot) or delete, BEFORE the caller's own policy-generation bump.

TEST_CASE("BaselineStore: the baseline-mutation hook fires once per committed update and delete",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    int fired = 0;
    std::vector<bool> present_seen;       // is the row there when the hook runs
    std::vector<std::string> deployed_seen; // the deployed set the hook can already read
    std::string id;
    store.set_on_baseline_mutation([&] {
        ++fired;
        present_seen.push_back(!id.empty() && store.get_baseline(id).has_value());
        const auto d = store.deployed_member_rule_ids();
        deployed_seen.push_back(d.has_value() ? std::to_string(d->size()) : std::string("degraded"));
    });

    auto created = store.create_baseline(make_baseline("hooked"));
    REQUIRE(created.has_value());
    id = *created;
    CHECK(fired == 0);  // a create is a draft: nothing deployed changed
    REQUIRE(store.set_members(id, {"r1", "r2"}).has_value());
    REQUIRE(store.set_assignment(id, {}).has_value());
    CHECK(fired == 0);  // membership and assignment edits do not touch the deployed snapshot

    deploy(store, id);  // update_baseline writing the deployed snapshot
    CHECK(fired == 1);
    REQUIRE(deployed_seen.size() == 1);
    CHECK(deployed_seen[0] == "2");  // AFTER commit: the new deployed set is already readable
    CHECK(present_seen[0]);

    REQUIRE(store.delete_baseline(id).has_value());
    CHECK(fired == 2);
    REQUIRE(present_seen.size() == 2);
    CHECK_FALSE(present_seen[1]);  // AFTER commit: the row is already gone
    CHECK(deployed_seen[1] == "0");

    // A mutation that did not commit does not fire it.
    auto b = make_baseline("ghost");
    b.baseline_id = "does-not-exist";
    CHECK_FALSE(store.update_baseline(b).has_value());
    CHECK_FALSE(store.delete_baseline("does-not-exist").has_value());
    auto dup1 = store.create_baseline(make_baseline("dup"));
    REQUIRE(dup1.has_value());
    auto other = store.create_baseline(make_baseline("other"));
    REQUIRE(other.has_value());
    auto clash = store.get_baseline(*other);
    REQUIRE(clash.has_value());
    clash->name = "dup";
    CHECK_FALSE(store.update_baseline(*clash).has_value());  // name conflict
    CHECK(fired == 2);
}

TEST_CASE("BaselineStore: a throwing baseline-mutation hook never breaks the mutation",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    int fired = 0;
    SECTION("std::exception") {
        store.set_on_baseline_mutation([&] {
            ++fired;
            throw std::runtime_error("hook exploded");
        });
    }
    SECTION("a non-std exception") {
        store.set_on_baseline_mutation([&] {
            ++fired;
            throw 42;
        });
    }
    auto created = store.create_baseline(make_baseline("throws"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    REQUIRE(store.set_members(id, {"r1"}).has_value());
    deploy(store, id);  // update_baseline succeeds although the hook throws
    const auto got = store.get_baseline(id);
    REQUIRE(got.has_value());
    CHECK(got->lifecycle == kBaselineDeployed);  // committed
    REQUIRE(store.delete_baseline(id).has_value());
    CHECK(fired == 2);

    // No hook at all (the default, and what clearing it restores) is fine.
    store.set_on_baseline_mutation({});
    auto again = store.create_baseline(make_baseline("after"));
    REQUIRE(again.has_value());
    deploy(store, *again);
    CHECK(fired == 2);
}

TEST_CASE("BaselineStore: the baseline-mutation hook runs with no pool lease held",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    // One connection: if the mutating thread still held its lease while the hook ran, the
    // hook's own acquire could not succeed.
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    int leases_granted = 0;
    int fired = 0;
    store.set_on_baseline_mutation([&] {
        ++fired;
        if (auto lease = pool.try_acquire_for(std::chrono::milliseconds(200)))
            ++leases_granted;
    });
    auto created = store.create_baseline(make_baseline("leased"));
    REQUIRE(created.has_value());
    auto b = store.get_baseline(*created);
    REQUIRE(b.has_value());
    b->description = "edited";
    REQUIRE(store.update_baseline(*b).has_value());
    REQUIRE(store.delete_baseline(*created).has_value());
    CHECK(fired == 2);
    CHECK(leases_granted == 2);
}

TEST_CASE("BaselineStore: a mutation that fails inside the database does not fire the baseline-mutation hook",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    auto created = store.create_baseline(make_baseline("sql-error"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    auto row = store.get_baseline(id);
    REQUIRE(row.has_value());

    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });

    // Break the table from a second connection: the generic SQL-error arm of both writers. The
    // rename back runs on EVERY exit, including a failed REQUIRE below (declared after the
    // rename it undoes, so it destructs first).
    exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines RENAME TO baselines_broken");
    bool renamed_back = false;
    const auto restore_table = [&] {
        if (!renamed_back)
            exec_sql_nothrow(db.dsn(),
                             "ALTER TABLE baseline_store.baselines_broken RENAME TO baselines");
    };
    yuzu::test::ScopeExit restore{restore_table};
    row->description = "edited";
    const auto upd = store.update_baseline(*row);
    REQUIRE_FALSE(upd.has_value());
    CHECK(upd.error().find("update failed") != std::string::npos);
    const auto del = store.delete_baseline(id);
    REQUIRE_FALSE(del.has_value());
    CHECK(del.error().find("delete failed") != std::string::npos);
    CHECK(fired == 0);  // nothing committed, nothing announced

    // And once the table is back the same calls commit and fire.
    exec_sql(db.dsn(), "ALTER TABLE baseline_store.baselines_broken RENAME TO baselines");
    renamed_back = true;
    REQUIRE(store.update_baseline(*row).has_value());
    REQUIRE(store.delete_baseline(id).has_value());
    CHECK(fired == 2);
}

TEST_CASE("BaselineStore: a mutation that cannot get a connection does not fire the baseline-mutation hook",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    // One connection, held by the test, and a short saturation fast-fail: the writers' bounded
    // acquire gives up at once (the !lease arm) instead of waiting out its full write timeout.
    PgPool pool{{.conninfo = db.dsn(), .size = 1, .saturated_fast_fail = std::chrono::milliseconds{1}}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    auto created = store.create_baseline(make_baseline("no-lease"));
    REQUIRE(created.has_value());
    auto row = store.get_baseline(*created);
    REQUIRE(row.has_value());

    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    {
        auto held = pool.acquire();
        REQUIRE(held);
        const auto upd = store.update_baseline(*row);
        REQUIRE_FALSE(upd.has_value());
        CHECK(upd.error().find("no database connection") != std::string::npos);
        const auto del = store.delete_baseline(*created);
        REQUIRE_FALSE(del.has_value());
        CHECK(del.error().find("no database connection") != std::string::npos);
    }
    CHECK(fired == 0);
    REQUIRE(store.delete_baseline(*created).has_value());  // the lease is back: it commits and fires
    CHECK(fired == 1);
}

TEST_CASE("BaselineStore: a create fires the baseline-mutation hook only when the baseline is created deployed",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};  // size 1: also proves no lease is held in the hook
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    int fired = 0;
    std::vector<std::string> deployed_seen;
    store.set_on_baseline_mutation([&] {
        ++fired;
        const auto d = store.deployed_member_rule_ids();
        deployed_seen.push_back(d.has_value() ? std::to_string(d->size()) : std::string("degraded"));
    });

    // A draft create (what every route does) changes no deployed set: silent.
    REQUIRE(store.create_baseline(make_baseline("draft-one")).has_value());
    CHECK(fired == 0);

    // A create that is already deployed does change it: fires once, AFTER commit, so the hook
    // already reads the new deployed set, and with no lease held (the pool has one connection).
    auto dep = make_baseline("born-deployed");
    dep.lifecycle = kBaselineDeployed;
    dep.deployed_snapshot = nlohmann::json(std::vector<std::string>{"r1", "r2", "r3"}).dump();
    dep.deployed_by = "bob";
    REQUIRE(store.create_baseline(dep).has_value());
    CHECK(fired == 1);
    REQUIRE(deployed_seen.size() == 1);
    CHECK(deployed_seen[0] == "3");

    // A create that fails (name conflict, invalid lifecycle) fires nothing.
    CHECK_FALSE(store.create_baseline(dep).has_value());
    auto bad = make_baseline("bad-lifecycle");
    bad.lifecycle = "bogus";
    CHECK_FALSE(store.create_baseline(bad).has_value());
    CHECK(fired == 1);
}

// ── Narrow writers: update_baseline_atomic and mark_deployed
// ─────────────────────────────────────────

TEST_CASE("an update leaves deploy state untouched", "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("before"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    REQUIRE(store.set_members(id, {"r1", "r2"}).has_value());
    REQUIRE(store.mark_deployed(id, R"(["r1","r2"])", "bob").has_value());
    auto deployed = store.get_baseline(id);
    REQUIRE(deployed.has_value());

    REQUIRE(
        store.update_baseline_atomic(id, "after", std::nullopt, "carol", std::nullopt).has_value());

    auto got = store.get_baseline(id);
    REQUIRE(got.has_value());
    CHECK(got->name == "after");
    CHECK(got->updated_by == "carol");
    CHECK(got->description == "desc"); // nullopt leaves it alone
    CHECK(got->lifecycle == kBaselineDeployed);
    CHECK(got->deployed_snapshot == R"(["r1","r2"])");
    CHECK(got->deployed_by == "bob");
    CHECK(got->deployed_at == deployed->deployed_at);
    CHECK(got->created_by == "alice");
    CHECK(got->created_at == deployed->created_at);
    CHECK(store.get_members(id) == std::vector<std::string>{"r1", "r2"});
}

TEST_CASE("an update writes the description only when one is given",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("named"));
    REQUIRE(created.has_value());

    REQUIRE(store
                .update_baseline_atomic(*created, "named", std::string{"new text"}, "carol",
                                        std::nullopt)
                .has_value());
    CHECK(store.get_baseline(*created)->description == "new text");

    REQUIRE(store.update_baseline_atomic(*created, "named", std::string{}, "carol", std::nullopt)
                .has_value());
    CHECK(store.get_baseline(*created)->description.empty()); // an empty value is a value

    REQUIRE(store.update_baseline_atomic(*created, "named", std::nullopt, "dave", std::nullopt)
                .has_value());
    CHECK(store.get_baseline(*created)->description.empty());
    CHECK(store.get_baseline(*created)->updated_by == "dave");
}

TEST_CASE("mark_deployed leaves name and description untouched", "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("first"));
    REQUIRE(created.has_value());
    const std::string id = *created;

    // A rename lands after the caller last read the row; the deploy that follows must not undo it.
    REQUIRE(store.update_baseline_atomic(id, "second", std::string{"edited"}, "carol", std::nullopt)
                .has_value());
    REQUIRE(store.mark_deployed(id, R"(["r1"])", "bob").has_value());

    auto got = store.get_baseline(id);
    REQUIRE(got.has_value());
    CHECK(got->name == "second");
    CHECK(got->description == "edited");
    CHECK(got->lifecycle == kBaselineDeployed);
    CHECK(got->deployed_snapshot == R"(["r1"])");
    CHECK(got->deployed_by == "bob");
    CHECK(got->updated_by == "bob");
    CHECK(got->deployed_at > 0);
    CHECK(got->created_by == "alice");

    // A re-deploy refreshes the snapshot and the deploying principal.
    REQUIRE(store.mark_deployed(id, R"(["r1","r2"])", "erin").has_value());
    auto again = store.get_baseline(id);
    REQUIRE(again.has_value());
    CHECK(again->deployed_snapshot == R"(["r1","r2"])");
    CHECK(again->deployed_by == "erin");
    CHECK(again->name == "second");
}

TEST_CASE("mark_deployed feeds the enforced set the same way update_baseline did",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("enforced"));
    REQUIRE(created.has_value());
    REQUIRE(store.set_members(*created, {"r1", "r2", "r3"}).has_value());

    auto before = store.deployed_member_rule_ids();
    REQUIRE(before.has_value());
    CHECK(before->empty());

    REQUIRE(store.mark_deployed(*created, R"(["r1","r3"])", "bob").has_value());
    auto after = store.deployed_member_rule_ids();
    REQUIRE(after.has_value());
    CHECK(after->size() == 2);
    CHECK(after->count("r1") == 1);
    CHECK(after->count("r3") == 1);
    CHECK(store.list_deployed_baselines().size() == 1);
}

TEST_CASE("an update and mark_deployed report an unknown id and a bad name",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("present"));
    REQUIRE(created.has_value());
    auto other = store.create_baseline(make_baseline("taken"));
    REQUIRE(other.has_value());

    auto missing_rename =
        store.update_baseline_atomic("no-such", "x", std::nullopt, "carol", std::nullopt);
    REQUIRE_FALSE(missing_rename.has_value());
    CHECK_FALSE(is_conflict_error(missing_rename.error()));
    CHECK(missing_rename.error().rfind("not found:", 0) == 0);

    auto missing_deploy = store.mark_deployed("no-such", "[]", "bob");
    REQUIRE_FALSE(missing_deploy.has_value());
    CHECK_FALSE(is_conflict_error(missing_deploy.error()));
    CHECK(missing_deploy.error().rfind("not found:", 0) == 0);

    auto empty_name =
        store.update_baseline_atomic(*created, "", std::nullopt, "carol", std::nullopt);
    REQUIRE_FALSE(empty_name.has_value());
    CHECK_FALSE(is_conflict_error(empty_name.error()));

    auto clash =
        store.update_baseline_atomic(*created, "taken", std::nullopt, "carol", std::nullopt);
    REQUIRE_FALSE(clash.has_value());
    CHECK(is_conflict_error(clash.error()));
    auto got = store.get_baseline(*created);
    REQUIRE(got.has_value());
    CHECK(got->name == "present"); // the refused rename wrote nothing
    CHECK(got->updated_by == "alice");
}

TEST_CASE("a deployed update and mark_deployed fire the mutation hook once per committed write",
          "[pg][baseline_store][narrow_writes][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    BaselineStore store{pool};
    int fired = 0;
    std::vector<std::string> deployed_seen;
    store.set_on_baseline_mutation([&] {
        ++fired;
        // Reads through the single pooled connection: the lease is already released.
        const auto d = store.deployed_member_rule_ids();
        deployed_seen.push_back(d.has_value() ? std::to_string(d->size()) : std::string("degraded"));
    });
    auto created = store.create_baseline(make_baseline("hooked"));
    REQUIRE(created.has_value());
    CHECK(fired == 0);

    // A draft's edit changes nothing an agent enforces: silent.
    REQUIRE(store.update_baseline_atomic(*created, "renamed", std::nullopt, "carol", std::nullopt)
                .has_value());
    CHECK(fired == 0);

    REQUIRE(store.mark_deployed(*created, R"(["r1","r2"])", "bob").has_value());
    CHECK(fired == 1);
    REQUIRE(deployed_seen.size() == 1);
    CHECK(deployed_seen[0] == "2"); // after commit: the new deployed set is already readable

    // A deployed Baseline's edit fires once.
    REQUIRE(
        store.update_baseline_atomic(*created, "renamed again", std::nullopt, "carol", std::nullopt)
            .has_value());
    CHECK(fired == 2);

    // Writes that did not commit fire nothing.
    CHECK_FALSE(store.update_baseline_atomic("no-such", "x", std::nullopt, "carol", std::nullopt)
                    .has_value());
    CHECK_FALSE(store.update_baseline_atomic(*created, "", std::nullopt, "carol", std::nullopt)
                    .has_value());
    CHECK_FALSE(store.mark_deployed("no-such", "[]", "bob").has_value());
    CHECK(fired == 2);
}

TEST_CASE("an update and mark_deployed on a closed store are errors, not silent no-ops",
          "[pg][baseline_store][narrow_writes]") {
    PgPool bad_pool{{.conninfo = "host=192.0.2.1 port=1 connect_timeout=1", .size = 1}};
    BaselineStore store{bad_pool};
    REQUIRE_FALSE(store.is_open());
    CHECK_FALSE(
        store.update_baseline_atomic("x", "y", std::nullopt, "carol", std::nullopt).has_value());
    CHECK_FALSE(store.mark_deployed("x", "[]", "bob").has_value());
}

// ── update_baseline_atomic: the name is optional, updated_at is a version token ───────────

TEST_CASE("an update with no name leaves the name column alone",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("kept"));
    REQUIRE(created.has_value());
    REQUIRE(store
                .update_baseline_atomic(*created, std::nullopt, std::string{"only text"}, "carol",
                                        std::nullopt)
                .has_value());
    auto got = store.get_baseline(*created);
    REQUIRE(got.has_value());
    CHECK(got->name == "kept");
    CHECK(got->description == "only text");
    CHECK(got->updated_by == "carol");
    // Nothing named at all still records who touched the row, and still needs the row to exist.
    REQUIRE(store.update_baseline_atomic(*created, std::nullopt, std::nullopt, "dave", std::nullopt)
                .has_value());
    CHECK(store.get_baseline(*created)->updated_by == "dave");
    CHECK(store.get_baseline(*created)->name == "kept");
    auto gone = store.update_baseline_atomic("ffffffffffff", std::nullopt, std::nullopt, "dave",
                                             std::nullopt);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().starts_with(kBaselineRowGonePrefix));
}

TEST_CASE("every write moves updated_at strictly forward, even within one second",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto created = store.create_baseline(make_baseline("tok"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    std::int64_t last = store.get_baseline(id)->updated_at;
    const auto advanced = [&]() {
        const auto now = store.get_baseline(id)->updated_at;
        const bool ok = now > last;
        last = now;
        return ok;
    };
    REQUIRE(store.update_baseline_atomic(id, std::string{"tok2"}, std::nullopt, "u", std::nullopt)
                .has_value());
    CHECK(advanced());
    REQUIRE(store.update_baseline_atomic(id, std::nullopt, std::string{"d"}, "u", std::nullopt)
                .has_value());
    CHECK(advanced());
    REQUIRE(store.set_members(id, {"r1"}).has_value());
    CHECK(advanced());
    REQUIRE(store.set_assignment(id, {}).has_value());
    CHECK(advanced());
    REQUIRE(store.mark_deployed(id, R"(["r1"])", "u").has_value());
    CHECK(advanced());
    auto b = store.get_baseline(id);
    REQUIRE(b.has_value());
    REQUIRE(store.update_baseline(*b).has_value());
    CHECK(advanced());
}

TEST_CASE("an update with a token writes only when the row still carries it",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    auto created = store.create_baseline(make_baseline("first"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    const auto token = store.get_baseline(id)->updated_at;
    fired = 0;

    REQUIRE(store
                .update_baseline_atomic(id, std::string{"second"}, std::nullopt, "u", std::nullopt,
                                        token)
                .has_value());
    CHECK(fired == 0); // a draft's edit fires no hook
    // The same token again is stale now: refused, nothing written, no hook.
    auto stale = store.update_baseline_atomic(id, std::string{"third"}, std::nullopt, "u",
                                              std::nullopt, token);
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(id)->name == "second");
    CHECK(fired == 0);
    // A token against a row that does not exist is the row-gone refusal, not a stale one.
    auto gone = store.update_baseline_atomic("ffffffffffff", std::string{"x"}, std::nullopt, "u",
                                             std::nullopt, token);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().starts_with(kBaselineRowGonePrefix));
    // set_members moves the token as well, so a token read before it is stale after it.
    const auto before_members = store.get_baseline(id)->updated_at;
    REQUIRE(store.set_members(id, {"r1"}).has_value());
    CHECK_FALSE(store
                    .update_baseline_atomic(id, std::string{"fourth"}, std::nullopt, "u",
                                            std::nullopt, before_members)
                    .has_value());
}

TEST_CASE("mark_deployed with a token writes only when the row still carries it",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    auto created = store.create_baseline(make_baseline("first"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    const auto token = store.get_baseline(id)->updated_at;

    // A stale token is refused with the stale prefix and writes nothing, fires no hook.
    auto stale = store.mark_deployed(id, R"(["r1"])", "bob", token + 5);
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(id)->lifecycle == kBaselineDraft);
    CHECK(fired == 0);

    // The held token writes, and the statement reports the token it produced.
    std::int64_t produced = 0;
    REQUIRE(store.mark_deployed(id, R"(["r1"])", "bob", token, &produced).has_value());
    CHECK(fired == 1);
    CHECK(produced > token);
    CHECK(store.get_baseline(id)->updated_at == produced);
    CHECK(store.get_baseline(id)->lifecycle == kBaselineDeployed);

    // The same token again is stale now: the deploy moved it.
    fired = 0;
    auto again = store.mark_deployed(id, R"(["r2"])", "bob", token);
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(id)->deployed_snapshot == R"(["r1"])");
    CHECK(fired == 0);

    // A token against a row that does not exist is the row-gone refusal, not a stale one.
    auto gone = store.mark_deployed("ffffffffffff", "[]", "bob", token);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().starts_with(kBaselineRowGonePrefix));
    // Without a token the write applies whatever the row holds, as it always did.
    REQUIRE(store.mark_deployed(id, R"(["r3"])", "bob").has_value());
    CHECK(store.get_baseline(id)->deployed_snapshot == R"(["r3"])");
}

TEST_CASE("delete_baseline with a token deletes only when the row still carries it",
          "[pg][baseline_store][narrow_writes]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    auto created = store.create_baseline(make_baseline("first"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    const auto token = store.get_baseline(id)->updated_at;

    auto stale = store.delete_baseline(id, token + 5);
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(id).has_value());
    CHECK(fired == 0);

    // A write that moves the token makes the old one stale.
    REQUIRE(store.set_members(id, {"r1"}).has_value());
    auto moved = store.delete_baseline(id, token);
    REQUIRE_FALSE(moved.has_value());
    CHECK(moved.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(id).has_value());

    const auto current = store.get_baseline(id)->updated_at;
    REQUIRE(store.delete_baseline(id, current).has_value());
    CHECK_FALSE(store.get_baseline(id).has_value());
    CHECK(fired == 1);

    // Gone: a token against an absent row is the row-gone refusal; so is no token at all.
    auto gone = store.delete_baseline(id, current);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().starts_with(kBaselineRowGonePrefix));
    auto gone_untokened = store.delete_baseline(id);
    REQUIRE_FALSE(gone_untokened.has_value());
    CHECK(gone_untokened.error().starts_with(kBaselineRowGonePrefix));
    CHECK(fired == 1);
}

// ── update_baseline_atomic: fields, compare and members in one transaction ───────────────────────

TEST_CASE("update_baseline_atomic writes the given fields and members together",
          "[pg][baseline_store][narrow_writes][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    auto created = store.create_baseline(make_baseline("first"));
    REQUIRE(created.has_value());
    const std::string id = *created;
    REQUIRE(store.set_members(id, {"r1"}).has_value());
    const auto before = store.get_baseline(id)->updated_at;
    fired = 0;

    const std::optional<std::vector<std::string>> members{{"r2", "r3", "r2"}};
    auto r = store.update_baseline_atomic(id, std::string{"second"}, std::nullopt, "carol", members);
    REQUIRE(r.has_value());
    CHECK_FALSE(r->deployed);
    CHECK(r->updated_at > before);
    CHECK(r->updated_at == store.get_baseline(id)->updated_at);
    auto got = store.get_baseline(id);
    CHECK(got->name == "second");
    CHECK(got->description == "desc"); // not given, not written
    CHECK(got->updated_by == "carol");
    CHECK(store.get_members(id) == std::vector<std::string>{"r2", "r3"});
    CHECK(fired == 0); // a draft's edit changes nothing an agent enforces

    // No member list: the members stay.
    REQUIRE(store.update_baseline_atomic(id, std::nullopt, std::string{"d2"}, "dave", std::nullopt)
                .has_value());
    CHECK(store.get_members(id) == std::vector<std::string>{"r2", "r3"});
    // An empty list clears them.
    REQUIRE(store.update_baseline_atomic(id, std::nullopt, std::nullopt, "dave",
                                         std::vector<std::string>{})
                .has_value());
    CHECK(store.get_members(id).empty());
}

TEST_CASE("update_baseline_atomic leaves the deploy columns alone and fires the hook when deployed",
          "[pg][baseline_store][narrow_writes][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    auto created = store.create_baseline(make_baseline("live"));
    REQUIRE(created.has_value());
    REQUIRE(store.set_members(*created, {"r1"}).has_value());
    REQUIRE(store.mark_deployed(*created, R"(["r1"])", "bob").has_value());
    const auto deployed = store.get_baseline(*created);
    fired = 0;
    auto r = store.update_baseline_atomic(*created, std::string{"live2"}, std::nullopt, "carol",
                                          std::vector<std::string>{"r9"});
    REQUIRE(r.has_value());
    CHECK(r->deployed);
    CHECK(fired == 1);
    const auto got = store.get_baseline(*created);
    CHECK(got->lifecycle == kBaselineDeployed);
    CHECK(got->deployed_snapshot == R"(["r1"])");
    CHECK(got->deployed_by == "bob");
    CHECK(got->deployed_at == deployed->deployed_at);
}

TEST_CASE("update_baseline_atomic: a stale token, a gone row and a taken name roll everything back",
          "[pg][baseline_store][narrow_writes][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    auto a = store.create_baseline(make_baseline("A"));
    auto b = store.create_baseline(make_baseline("B"));
    REQUIRE(a.has_value());
    REQUIRE(b.has_value());
    REQUIRE(store.set_members(*a, {"r1"}).has_value());
    const auto token = store.get_baseline(*a)->updated_at;
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });

    // Stale: the members were replaced after the token was read.
    REQUIRE(store.set_members(*a, {"r1", "r2"}).has_value());
    auto stale = store.update_baseline_atomic(*a, std::string{"A2"}, std::string{"x"}, "u",
                                              std::vector<std::string>{}, token);
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error().starts_with(kBaselineStalePrefix));
    CHECK(store.get_baseline(*a)->name == "A");
    CHECK(store.get_members(*a) == std::vector<std::string>{"r1", "r2"});

    // Gone.
    auto gone = store.update_baseline_atomic("ffffffffffff", std::string{"x"}, std::nullopt, "u",
                                             std::vector<std::string>{"r1"}, token);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().starts_with(kBaselineRowGonePrefix));

    // A taken name: the member replace in the same call is rolled back with it.
    auto taken = store.update_baseline_atomic(*a, std::string{"B"}, std::nullopt, "u",
                                              std::vector<std::string>{"r9"});
    REQUIRE_FALSE(taken.has_value());
    CHECK(is_conflict_error(taken.error()));
    CHECK(store.get_members(*a) == std::vector<std::string>{"r1", "r2"});

    // A failing member insert (the table is gone) rolls the field write back.
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult drop{PQexec(conn.get(), "ALTER TABLE baseline_store.baseline_rules RENAME TO yuzu_test_gone")};
        REQUIRE(drop.ok());
    }
    auto broken = store.update_baseline_atomic(*a, std::string{"A3"}, std::nullopt, "u",
                                               std::vector<std::string>{"r9"});
    REQUIRE_FALSE(broken.has_value());
    CHECK(store.get_baseline(*a)->name == "A");
    CHECK(fired == 0);
}

// ── update_baseline_atomic: how each failure is told apart ──────────────────────────────────────
// Only a transaction that reached its COMMIT and did not confirm it may be reported as an
// unconfirmed outcome. Every failure before that point changed nothing and is a plain refusal.

TEST_CASE("update_baseline_atomic: a refused COMMIT is an unconfirmed outcome and keeps nothing",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    REQUIRE(store.set_members(*a, {"r1"}).has_value());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    // Every statement of the update succeeds; the commit itself is refused by a deferred trigger.
    yuzu::test::install_baseline_commit_fault(db.dsn());

    auto r = store.update_baseline_atomic(*a, std::string{"A2"}, std::nullopt, "u",
                                          std::vector<std::string>{"r9"});
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(fired == 0);
    // The refused commit rolled the transaction back: name and members are as they were.
    CHECK(store.get_baseline(*a)->name == "A");
    CHECK(store.get_members(*a) == std::vector<std::string>{"r1"});
}

TEST_CASE("create_baseline_atomic: the row and its members are stored together",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    auto id = store.create_baseline_atomic(make_baseline("Atomic"), {"r1", "r2", "r1"});
    REQUIRE(id.has_value());
    CHECK(store.get_baseline(*id)->name == "Atomic");
    CHECK(store.get_members(*id) == std::vector<std::string>{"r1", "r2"});
    // No members: a plain create, and a caller-supplied id is honoured.
    auto named = make_baseline("NoMembers");
    named.baseline_id = "0123456789ab";
    auto id2 = store.create_baseline_atomic(named, {});
    REQUIRE(id2.has_value());
    CHECK(*id2 == "0123456789ab");
    CHECK(store.get_members(*id2).empty());
}

TEST_CASE("create_baseline_atomic: a member step that fails stores no Baseline",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult r{PQexec(conn.get(), "DROP TABLE baseline_store.baseline_rules")};
        REQUIRE(r.ok());
    }
    auto b = make_baseline("Half");
    b.lifecycle = kBaselineDeployed;
    b.deployed_snapshot = "[]";
    auto id = store.create_baseline_atomic(b, {"r1"});
    REQUIRE_FALSE(id.has_value());
    CHECK_FALSE(is_conflict_error(id.error()));
    CHECK_FALSE(id.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(fired == 0);
    CHECK_FALSE(store.get_baseline_by_name("Half").has_value());
}

TEST_CASE("create_baseline_atomic: a taken name is a conflict that stores nothing",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto first = store.create_baseline(make_baseline("Dupe"));
    REQUIRE(first.has_value());
    auto again = store.create_baseline_atomic(make_baseline("Dupe"), {"r1"});
    REQUIRE_FALSE(again.has_value());
    CHECK(is_conflict_error(again.error()));
    CHECK(store.get_members(*first).empty());
    CHECK(store.list_baselines().size() == 1);
}

TEST_CASE("create_baseline_atomic: two concurrent creates of one name store exactly one Baseline",
          "[pg][baseline_store][baseline_write][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    // The operation layer trims a name before it reaches the store, so ' dup ' and 'dup' arrive
    // here as the same string; the store's unique name is what decides the race. Each round uses
    // a fresh name and two threads released together. The threads only record their result: the
    // assertions run on this thread after both are joined.
    constexpr int kRounds = 20;
    for (int round = 0; round < kRounds; ++round) {
        const std::string name = "dup-" + std::to_string(round);
        std::atomic<bool> go{false};
        std::expected<std::string, std::string> r1 = std::unexpected(std::string{"unset"});
        std::expected<std::string, std::string> r2 = std::unexpected(std::string{"unset"});
        auto attempt = [&](std::expected<std::string, std::string>& out,
                           std::vector<std::string> members) {
            while (!go.load(std::memory_order_acquire))
                std::this_thread::yield();
            out = store.create_baseline_atomic(make_baseline(name), members);
        };
        std::thread t1{attempt, std::ref(r1), std::vector<std::string>{"r1", "r2"}};
        std::thread t2{attempt, std::ref(r2), std::vector<std::string>{"r3"}};
        go.store(true, std::memory_order_release);
        t1.join();
        t2.join();

        INFO("round " << round);
        REQUIRE(r1.has_value() != r2.has_value()); // exactly one winner
        const auto& loser = r1.has_value() ? r2 : r1;
        const auto& winner = r1.has_value() ? r1 : r2;
        CHECK(is_conflict_error(loser.error()));
        // One row for the name, carrying the winner's members and nothing from the loser.
        const auto stored = store.get_baseline_by_name(name);
        REQUIRE(stored.has_value());
        CHECK(stored->baseline_id == *winner);
        const std::vector<std::string> expected_members =
            r1.has_value() ? std::vector<std::string>{"r1", "r2"} : std::vector<std::string>{"r3"};
        CHECK(store.get_members(*winner) == expected_members);
    }
    // Twenty names, twenty rows: no member-less or duplicate row from a losing attempt.
    const auto all = store.list_baselines();
    CHECK(all.size() == static_cast<std::size_t>(kRounds));
    for (const auto& b : all)
        CHECK_FALSE(store.get_members(b.baseline_id).empty());
}

TEST_CASE("create_baseline_atomic: a refused COMMIT is an unconfirmed outcome and keeps nothing",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    yuzu::test::install_baseline_commit_fault(db.dsn(), "INSERT");
    auto b = make_baseline("Born");
    b.lifecycle = kBaselineDeployed;
    b.deployed_snapshot = "[]";
    auto id = store.create_baseline_atomic(b, {"r1"});
    REQUIRE_FALSE(id.has_value());
    CHECK(id.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(fired == 0); // no hook for a write that did not commit
    CHECK(store.list_baselines().empty());
}

TEST_CASE("create_baseline_atomic: the hook fires once after commit, only for a deployed create",
          "[pg][baseline_store][baseline_hook]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    REQUIRE(store.create_baseline_atomic(make_baseline("draft"), {"r1"}).has_value());
    CHECK(fired == 0);
    auto dep = make_baseline("deployed");
    dep.lifecycle = kBaselineDeployed;
    dep.deployed_snapshot = R"(["r1"])";
    dep.deployed_by = "bob";
    REQUIRE(store.create_baseline_atomic(dep, {"r1"}).has_value());
    CHECK(fired == 1);
}

TEST_CASE("update_baseline_atomic: a transaction that never began is a plain refusal",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    // The database goes away: no connection can be leased or BEGIN fails. Nothing ran.
    db.drop_now();
    auto r = store.update_baseline_atomic(*a, std::string{"A2"}, std::nullopt, "u", std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK_FALSE(r.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(r.error().starts_with("transaction did not start"));
    CHECK_FALSE(is_conflict_error(r.error()));
}

TEST_CASE("update_baseline_atomic: a lock timeout and a failed statement are plain refusals",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 300}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    {
        // Another session holds the row lock: the update's first statement waits and the lock
        // timeout (SQLSTATE 55P03) ends it.
        pg::PgConn holder{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
        pg::PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        pg::PgResult lock{PQexec(
            holder.get(),
            ("SELECT 1 FROM baseline_store.baselines WHERE baseline_id = '" + *a +
             "' FOR UPDATE")
                .c_str())};
        REQUIRE(lock.status() == PGRES_TUPLES_OK);
        auto r = store.update_baseline_atomic(*a, std::string{"A2"}, std::nullopt, "u",
                                              std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().starts_with("update failed:"));
        CHECK_FALSE(r.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
        CHECK_FALSE(r.error().starts_with(kBaselineRowGonePrefix));
    }
    CHECK(store.get_baseline(*a)->name == "A");

    // A member insert that fails (the table is gone) is a plain refusal too.
    exec_sql(db.dsn(), "ALTER TABLE baseline_store.baseline_rules RENAME TO yuzu_test_gone");
    auto broken = store.update_baseline_atomic(*a, std::nullopt, std::nullopt, "u",
                                               std::vector<std::string>{"r9"});
    REQUIRE_FALSE(broken.has_value());
    CHECK_FALSE(broken.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
}

TEST_CASE("update_baseline_atomic and set_members store an embedded NUL as U+FFFD",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    const std::string nul_id{"r\0x", 3};
    const std::string nul_name{"na\0me", 5};
    const std::string fffd = "\xEF\xBF\xBD";
    // update_baseline_atomic: the name and the member id each lose the NUL, not their tail.
    REQUIRE(store.update_baseline_atomic(*a, nul_name, std::nullopt, "u",
                                         std::vector<std::string>{nul_id})
                .has_value());
    CHECK(store.get_baseline(*a)->name == "na" + fffd + "me");
    CHECK(store.get_members(*a) == std::vector<std::string>{"r" + fffd + "x"});
    // set_members maps the same way.
    REQUIRE(store.set_members(*a, {std::string{"q\0z", 3}}).has_value());
    CHECK(store.get_members(*a) == std::vector<std::string>{"q" + fffd + "z"});
}

TEST_CASE("get_baseline_with_members reads the row and its sorted members in one call",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());

    // With members: the same row get_baseline returns, and the members in sorted order.
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    REQUIRE(store.set_members(*a, {"r3", "r1", "r2", "r1"}).has_value());
    auto both = store.get_baseline_with_members(*a);
    REQUIRE(both.has_value());
    REQUIRE(both->has_value());
    const auto row = store.get_baseline(*a);
    REQUIRE(row.has_value());
    CHECK((*both)->baseline.baseline_id == *a);
    CHECK((*both)->baseline.name == "A");
    CHECK((*both)->baseline.updated_at == row->updated_at);
    CHECK((*both)->baseline.lifecycle == row->lifecycle);
    CHECK((*both)->members == std::vector<std::string>{"r1", "r2", "r3"});

    // No members: one row with a NULL member, read as an empty list, never as a phantom member.
    const auto b = store.create_baseline(make_baseline("B"));
    REQUIRE(b.has_value());
    auto empty = store.get_baseline_with_members(*b);
    REQUIRE(empty.has_value());
    REQUIRE(empty->has_value());
    CHECK((*empty)->baseline.name == "B");
    CHECK((*empty)->members.empty());

    // Another Baseline's members never leak in.
    CHECK((*both)->members.size() == 3);

    // A genuine not-found is an empty optional, not an error.
    auto missing = store.get_baseline_with_members("ffffffffffff");
    REQUIRE(missing.has_value());
    CHECK_FALSE(missing->has_value());

    // A member rule id that needs escaping round-trips as stored.
    REQUIRE(store.set_members(*b, {"a.b_c-9"}).has_value());
    auto one = store.get_baseline_with_members(*b);
    REQUIRE(one.has_value());
    CHECK((*one)->members == std::vector<std::string>{"a.b_c-9"});
}

TEST_CASE("get_baseline_with_members is a degrade, not a not-found, when the read fails",
          "[pg][baseline_store][baseline_write]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto a = store.create_baseline(make_baseline("A"));
    REQUIRE(a.has_value());
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult rename{PQexec(conn.get(),
                                   "ALTER TABLE baseline_store.baseline_rules RENAME TO "
                                   "yuzu_test_gone")};
        REQUIRE(rename.ok());
    }
    auto broken = store.get_baseline_with_members(*a);
    REQUIRE_FALSE(broken.has_value());
    CHECK(broken.error().starts_with("query failed"));
}

// ── mark_deployed and delete_baseline: how a failed single statement is told apart ───────────
// A connection lost after the statement was sent leaves the outcome unknown: the server may have
// committed before the link dropped. Any failure on a live connection is a definite refusal.

TEST_CASE("mark_deployed: a connection lost after the statement is an unconfirmed outcome",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    yuzu::test::install_baseline_connection_drop(db.dsn(), "UPDATE");

    const auto r = store.mark_deployed(*id, R"(["r1"])", "bob");
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(fired == 0); // no hook for a write that did not confirm
    // The dropped session never committed it: the row is as it was.
    CHECK(store.get_baseline(*id)->lifecycle == kBaselineDraft);
}

TEST_CASE("delete_baseline: a connection lost after the statement is an unconfirmed outcome",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    yuzu::test::install_baseline_connection_drop(db.dsn(), "DELETE");

    const auto r = store.delete_baseline(*id);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    CHECK(fired == 0);
    CHECK(store.get_baseline(*id).has_value());
}

TEST_CASE("mark_deployed and delete_baseline: a statement a live connection refuses is a plain failure",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    exec_sql(db.dsn(),
             "CREATE FUNCTION baseline_store.yuzu_test_refuse() RETURNS trigger LANGUAGE plpgsql "
             "AS $$ BEGIN RAISE EXCEPTION 'yuzu_test_refused'; END $$");
    exec_sql(db.dsn(),
             "CREATE TRIGGER yuzu_test_refuse_upd BEFORE UPDATE OR DELETE ON "
             "baseline_store.baselines FOR EACH ROW EXECUTE FUNCTION "
             "baseline_store.yuzu_test_refuse()");

    const auto deployed = store.mark_deployed(*id, "[]", "bob");
    REQUIRE_FALSE(deployed.has_value());
    CHECK(deployed.error().starts_with("update failed:"));
    CHECK_FALSE(deployed.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
    const auto removed = store.delete_baseline(*id);
    REQUIRE_FALSE(removed.has_value());
    CHECK(removed.error().starts_with("delete failed:"));
    CHECK_FALSE(removed.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
}

// ── The version compare is inside the write's own statement ─────────────────────────────────────
// Another session holds the row, then commits a change that moves the token. The waiting write
// re-evaluates its WHERE after the lock is released, so a compare made before the wait cannot
// pass for it.

namespace {

// Hold the row lock of `id` on a second connection, move its token and release it after
// `hold_ms`, from a helper thread; returns after the lock is taken.
struct RowHolder {
    pg::PgConn conn;
    std::thread releaser;

    RowHolder(const std::string& dsn, const std::string& id, int hold_ms) {
        conn = pg::PgConn{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult begin{PQexec(conn.get(), "BEGIN")};
        REQUIRE(begin.ok());
        const std::string sql = "UPDATE baseline_store.baselines SET updated_at = updated_at + 100 "
                                "WHERE baseline_id = '" + id + "'";
        pg::PgResult upd{PQexec(conn.get(), sql.c_str())};
        REQUIRE(upd.ok());
        releaser = std::thread([this, hold_ms] {
            std::this_thread::sleep_for(std::chrono::milliseconds(hold_ms));
            pg::PgResult commit{PQexec(conn.get(), "COMMIT")};
        });
    }
    ~RowHolder() {
        if (releaser.joinable())
            releaser.join();
    }
};

} // namespace

TEST_CASE("mark_deployed: a token that another session moves while the write waits is stale",
          "[pg][baseline_store][baseline_write][race]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 5000}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    const auto token = store.get_baseline(*id)->updated_at;
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    std::expected<void, std::string> r;
    {
        RowHolder holder{db.dsn(), *id, 300};
        r = store.mark_deployed(*id, R"(["r1"])", "bob", token);
    }
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with(kBaselineStalePrefix));
    CHECK(fired == 0);
    const auto row = store.get_baseline(*id);
    REQUIRE(row.has_value());
    CHECK(row->lifecycle == kBaselineDraft);
    CHECK(row->updated_at == token + 100);
}

TEST_CASE("delete_baseline: a token that another session moves while the write waits is stale",
          "[pg][baseline_store][baseline_write][race]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4, .lock_timeout_ms = 5000}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    const auto token = store.get_baseline(*id)->updated_at;
    int fired = 0;
    store.set_on_baseline_mutation([&] { ++fired; });
    std::expected<void, std::string> r;
    {
        RowHolder holder{db.dsn(), *id, 300};
        r = store.delete_baseline(*id, token);
    }
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().starts_with(kBaselineStalePrefix));
    CHECK(fired == 0);
    CHECK(store.get_baseline(*id).has_value());
}

TEST_CASE("mark_deployed and delete_baseline: a failed existence probe is a plain store fault",
          "[pg][baseline_store][baseline_write][fault]") {
    YUZU_REQUIRE_PG_DB_TPL(db, baselinestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    BaselineStore store{pool};
    REQUIRE(store.is_open());
    const auto id = store.create_baseline(make_baseline("A"));
    REQUIRE(id.has_value());
    const auto token = store.get_baseline(*id)->updated_at;
    // A statement-level trigger runs even when the write matched no row. It drops the session to a
    // built-in role that holds no access to the table, so the write answers "no row" and the read
    // that tells a stale token from an absent row is then refused by the database.
    exec_sql(db.dsn(),
             "CREATE FUNCTION baseline_store.yuzu_test_drop_role() RETURNS trigger LANGUAGE "
             "plpgsql AS $$ BEGIN PERFORM set_config('role', 'pg_monitor', false); "
             "RETURN NULL; END $$");
    exec_sql(db.dsn(),
             "CREATE TRIGGER yuzu_test_drop_role_trg AFTER UPDATE OR DELETE ON "
             "baseline_store.baselines FOR EACH STATEMENT EXECUTE FUNCTION "
             "baseline_store.yuzu_test_drop_role()");

    // A token the row does not carry, so both writes match nothing.
    const auto deployed = store.mark_deployed(*id, "[]", "bob", token + 1);
    REQUIRE_FALSE(deployed.has_value());
    CHECK(deployed.error().starts_with("existence probe failed:"));
    CHECK_FALSE(deployed.error().starts_with(kBaselineStalePrefix));
    CHECK_FALSE(deployed.error().starts_with(kBaselineRowGonePrefix));
    CHECK_FALSE(deployed.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));

    // A fresh session for the delete: the first one stays on the role the trigger chose.
    PgPool second_pool{{.conninfo = db.dsn(), .size = 1}};
    BaselineStore second{second_pool};
    REQUIRE(second.is_open());
    const auto removed = second.delete_baseline(*id, token + 1);
    REQUIRE_FALSE(removed.has_value());
    CHECK(removed.error().starts_with("existence probe failed:"));
    CHECK_FALSE(removed.error().starts_with(kBaselineOutcomeUnconfirmedPrefix));
}
