// test_leader_elector.cpp — WS-3 slice 3.1 (ADR-2002 §3/§6/§10): the fenced
// LeaderElector primitive. These [pg] tests take real Postgres backends and
// prove the four properties the fencing model rests on:
//   1. schema migrates on a fresh DB;
//   2. a single acquirer becomes leader and mints an epoch;
//   3. a second elector is REFUSED while the first holds (mutual exclusion via
//      the session advisory lock);
//   4. the epoch is strictly monotonic across a handover, and the
//      `epoch_fence_sql()` predicate, embedded in a claim's WRITE statement,
//      fences a stale ex-leader's epoch atomically (fail-closed).
// The primitive is not wired into any loop yet (slice 3.2), so nothing here
// exercises runtime dispatch — this binds the coordination primitive alone.

#include "leader_elector.hpp"
#include "leader_gate.hpp"

#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp" // F56: the dedicated-connection failure line
#include "../test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <thread>

using yuzu::server::AcquireFailure;
using yuzu::server::LeadershipLoss;
using yuzu::server::background_job_class;
using yuzu::server::LeaderElector;
using yuzu::server::kServerBackgroundLeaderLock;
using yuzu::server::leader_gate_permits;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgResult;

namespace {

PgConn connect(const std::string& dsn) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    return conn;
}

LeaderElector::Config cfg(const std::string& dsn, std::string holder) {
    return LeaderElector::Config{.dsn = dsn, .holder_id = std::move(holder)};
}

// Store-behaviour cases clone this pre-migrated template rather than migrating a
// fresh database each time (docs/testing/unit-test-conventions.md — per-test
// migration DDL is tied to a documented 2026-07-12 Windows CI timeout). The
// setup runs the LeaderElector migration ONCE on the template; it does not
// acquire, so the cloned leader_state is empty. The "migrates schema" and
// fail-closed-construction cases deliberately stay off the template (they must
// exercise migration-from-empty, or never touch a database at all).
yuzu::test::PgTestTemplate leader_elector_tpl{
    "leaderelector", [](const std::string& dsn) {
        LeaderElector migrator{LeaderElector::Config{.dsn = dsn, .holder_id = "template"}};
        if (!migrator.is_open())
            throw std::runtime_error("leader_elector template: store failed to migrate");
    }};

// Evaluate an SQL boolean expression; true iff it evaluates to 't' (a NULL,
// e.g. a fence over a missing leader row, reads as false — fail-closed).
bool eval_bool(PGconn* conn, const std::string& expr) {
    PgResult r{PQexec(conn, ("SELECT " + expr).c_str())};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetisnull(r.get(), 0, 0) == 0 && PQgetvalue(r.get(), 0, 0)[0] == 't';
}

// Run a claim-shaped guarded INSERT (INSERT ... SELECT ... WHERE <fence>) into a
// per-session temp table; returns the number of rows the fence admitted. This
// is the atomic same-statement fence the predicate exists for.
int guarded_insert(PGconn* conn, const std::string& fence) {
    PgResult r{PQexec(conn, ("INSERT INTO claim_probe(n) SELECT 1 WHERE " + fence).c_str())};
    REQUIRE(r.status() == PGRES_COMMAND_OK);
    return std::atoi(PQcmdTuples(r.get()));
}

// WS-11 (#4014) Stats readers: index by the closed cause enums so a test names the
// cause it asserts instead of a bare array slot.
std::uint64_t failed(const LeaderElector::Stats& s, AcquireFailure c) {
    return s.acquire_failed[static_cast<std::size_t>(c)];
}
std::uint64_t lost(const LeaderElector::Stats& s, LeadershipLoss c) {
    return s.lost[static_cast<std::size_t>(c)];
}
bool no_failures(const LeaderElector::Stats& s) {
    return std::all_of(s.acquire_failed.begin(), s.acquire_failed.end(),
                       [](std::uint64_t v) { return v == 0; });
}
bool no_losses(const LeaderElector::Stats& s) {
    return std::all_of(s.lost.begin(), s.lost.end(), [](std::uint64_t v) { return v == 0; });
}

} // namespace

TEST_CASE("LeaderElector migrates schema and starts non-leader", "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB(db);
    LeaderElector e(cfg(db.dsn(), "holder-a"));
    CHECK(e.is_open());
    CHECK_FALSE(e.is_leader());
    CHECK_FALSE(e.epoch().has_value());
}

// The coordination connection used to skip its statement and lock timeouts whenever the DSN carried `options`
// (chaos run 8, #8842). It now carries them in its own `options`, ahead of the operator's text, exactly as the
// pool does, so the operator's own setting still wins. Proof the options reach the backend: its
// application_name shows in pg_stat_activity. Kills: skipping the merge, and losing the operator's text.
TEST_CASE("LeaderElector: a DSN with options still connects, keeps its options and acquires leadership",
          "[pg][store][leader-elector][options-merge]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector e(cfg(db.dsn() + " options='-c application_name=elector_options_probe'", "holder-opts"));
    REQUIRE(e.is_open());
    REQUIRE(e.try_acquire());
    CHECK(e.is_leader());
    yuzu::server::pg::PgConn probe{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(probe.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        probe.get(), "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'elector_options_probe'")};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    CHECK(std::string(PQgetvalue(r.get(), 0, 0)) == "1");
}

TEST_CASE("LeaderElector acquires leadership and mints an epoch", "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector e(cfg(db.dsn(), "holder-a"));
    REQUIRE(e.is_open());
    REQUIRE(e.try_acquire());
    CHECK(e.is_leader());
    REQUIRE(e.epoch().has_value());
    CHECK(*e.epoch() >= 1);
    // Re-acquire while already leader keeps the same epoch (liveness re-check).
    const auto first = *e.epoch();
    const auto st1 = e.stats();
    REQUIRE(e.try_acquire());
    CHECK(*e.epoch() == first);

    // WS-11 (#4014) stats: one acquisition, leading at that epoch, the connection
    // has answered, nothing failed or was lost.
    CHECK(st1.leader);
    CHECK(st1.epoch == first);
    CHECK(st1.acquired == 1);
    CHECK(st1.last_ok_steady_ns != 0);
    CHECK(no_failures(st1));
    CHECK(no_losses(st1));
    // The already-leader re-check is a liveness probe, NOT a new acquisition ...
    const auto st2 = e.stats();
    CHECK(st2.acquired == 1);
    // ... and it STAMPS last_ok (strictly later): dropping that stamp would let the
    // age gauge grow on a healthy leader and fire YuzuLeaderCoordinationStale.
    CHECK(st2.last_ok_steady_ns > st1.last_ok_steady_ns);
    // heartbeat() stamps it too (a separate site from try_acquire's liveness check).
    REQUIRE(e.heartbeat());
    CHECK(e.stats().last_ok_steady_ns > st2.last_ok_steady_ns);
}

TEST_CASE("LeaderElector refuses a second elector while the first holds",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    LeaderElector b(cfg(db.dsn(), "holder-b"));
    REQUIRE(a.is_open());
    REQUIRE(b.is_open());

    REQUIRE(a.try_acquire());
    CHECK(a.is_leader());

    // b cannot lead while a holds the session advisory lock.
    CHECK_FALSE(b.try_acquire());
    CHECK_FALSE(b.is_leader());
    CHECK_FALSE(b.epoch().has_value());

    // WS-11 (#4014): a refused lock is the NORMAL follower outcome, not a failure
    // (it happens every poll on every follower; counting it would make the
    // failures counter a heartbeat of noise). But the connection DID answer, so
    // last_ok is stamped -- a healthy follower is not "stale".
    const auto sb = b.stats();
    CHECK_FALSE(sb.leader);
    CHECK(sb.epoch == 0);
    CHECK(sb.acquired == 0);
    CHECK(no_failures(sb));
    CHECK(no_losses(sb));
    CHECK(sb.last_ok_steady_ns != 0);
    CHECK_FALSE(b.try_acquire());
    CHECK(b.stats().last_ok_steady_ns > sb.last_ok_steady_ns); // the 'f' answer stamps it
    CHECK(no_failures(b.stats()));
    // And the leader's own view is unaffected by a refused peer.
    CHECK(a.stats().acquired == 1);
}

TEST_CASE("LeaderElector epoch is strictly monotonic across handover",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    LeaderElector b(cfg(db.dsn(), "holder-b"));
    REQUIRE(a.try_acquire());
    const auto e1 = *a.epoch();

    a.resign();
    CHECK_FALSE(a.is_leader());
    CHECK_FALSE(a.epoch().has_value());

    REQUIRE(b.try_acquire());
    const auto e2 = *b.epoch();
    CHECK(e2 > e1); // a strictly higher epoch than the resigned leader

    // a re-acquiring after b resigns mints a still-higher epoch.
    b.resign();
    REQUIRE(a.try_acquire());
    CHECK(*a.epoch() > e2);
}

// ── #6535: the epoch carries the Postgres timeline ──────────────────────────────
//
// epoch = (timeline << 32) + nextval(leader_epoch_seq). A lossy asynchronous
// promotion can lose the latest mint (the sequence advance AND the leader_state
// row), so the promoted standby re-mints the SAME sequence value. The timeline
// is the coordinate every promotion advances regardless of what WAL was lost, so
// the re-minted epoch differs from the paused ex-leader's and the equality fence
// rejects it. These cases simulate the loss by rolling the sequence and the row
// back by hand and bumping the (test-only) timeline.

namespace {

LeaderElector::Config cfg_tl(const std::string& dsn, std::string holder, std::int64_t timeline) {
    return LeaderElector::Config{
        .dsn = dsn, .holder_id = std::move(holder), .timeline_override_for_test = timeline};
}

void exec_ok(PGconn* conn, const std::string& sql) {
    PgResult r{PQexec(conn, sql.c_str())};
    INFO(sql);
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}

std::string scalar(PGconn* conn, const std::string& sql) {
    PgResult r{PQexec(conn, sql.c_str())};
    INFO(sql);
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetisnull(r.get(), 0, 0) != 0 ? std::string{} : std::string{PQgetvalue(r.get(), 0, 0)};
}

// Put the coordination state back to "no mint ever happened": the exact state a
// promoted standby is in when it never received the leader's mint.
void simulate_lost_mint(PGconn* admin) {
    exec_ok(admin, "SELECT setval('leader_elector.leader_epoch_seq', 1, false)");
    exec_ok(admin, "DELETE FROM leader_elector.leader_state");
}

constexpr std::int64_t kSeqMask = 0xFFFFFFFFLL;

} // namespace

TEST_CASE("LeaderElector epoch survives a lossy promotion that re-mints the same sequence value (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());

    // The ex-leader mints on timeline 1 and is then "paused" holding that epoch.
    LeaderElector old_leader(cfg_tl(db.dsn(), "ex-leader", 1));
    REQUIRE(old_leader.try_acquire());
    const std::int64_t e_old = *old_leader.epoch();
    old_leader.resign(); // its backend died with the old primary

    // The promoted standby never received that mint: sequence and row are as they
    // were before it. A new leader mints on the NEXT timeline.
    simulate_lost_mint(admin.get());
    LeaderElector new_leader(cfg_tl(db.dsn(), "new-leader", 2));
    REQUIRE(new_leader.try_acquire());
    const std::int64_t e_new = *new_leader.epoch();

    // The simulation really did reproduce the hole: both mints drew the SAME
    // sequence value. Without the timeline the two epochs would be identical.
    REQUIRE((e_old & kSeqMask) == (e_new & kSeqMask));

    CHECK(e_new > e_old);
    auto claim = connect(db.dsn()); // an ordinary pooled-style claim connection
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_old)));
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_new)));
}

TEST_CASE("LeaderElector: with the timeline pinned the same lossy re-mint IS admitted (negative control, #6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());

    LeaderElector old_leader(cfg_tl(db.dsn(), "ex-leader", 1));
    REQUIRE(old_leader.try_acquire());
    const std::int64_t e_old = *old_leader.epoch();
    old_leader.resign();

    simulate_lost_mint(admin.get());
    LeaderElector new_leader(cfg_tl(db.dsn(), "new-leader", 1)); // NO promotion
    REQUIRE(new_leader.try_acquire());

    // This is the pre-fix behaviour, kept as a control: it proves the test above
    // discriminates (it is the timeline, not the harness, that separates them).
    CHECK(*new_leader.epoch() == e_old);
    auto claim = connect(db.dsn());
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_old)));
}

TEST_CASE("LeaderElector reads the real Postgres timeline into the epoch (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());
    // Independent of the code under test: the WAL file name's first 8 hex digits.
    const std::int64_t real_tl = std::stoll(
        scalar(admin.get(),
               "SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint"));
    REQUIRE(real_tl >= 1);

    LeaderElector a(cfg(db.dsn(), "holder-a")); // default config: no override
    REQUIRE(a.try_acquire());
    const std::int64_t e = *a.epoch();
    CHECK((e >> 32) == real_tl);
    CHECK((e & kSeqMask) >= 1);
    CHECK(e > kSeqMask); // strictly above every pre-#6535 (sequence-only) epoch
}

TEST_CASE("LeaderElector refuses to mint once the sequence reaches its 32-bit ceiling (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());

    SECTION("the last representable value still packs without touching the timeline bits") {
        exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 4294967294, true)");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.try_acquire());
        const std::int64_t e = *a.epoch();
        CHECK((e >> 32) == 1); // a `|` pack would have aliased the timeline here
        CHECK((e & kSeqMask) == 4294967295LL);
    }

    SECTION("one past the ceiling fails closed and does not leak the lock") {
        exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 4294967295, true)");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.is_open());
        CHECK_FALSE(a.try_acquire());
        CHECK_FALSE(a.is_leader());
        CHECK(failed(a.stats(), AcquireFailure::EpochRecord) == 1);

        // The lock was released: another elector acquires once the sequence is reset.
        exec_ok(admin.get(), "ALTER SEQUENCE leader_elector.leader_epoch_seq RESTART");
        LeaderElector b(cfg_tl(db.dsn(), "holder-b", 1));
        REQUIRE(b.is_open());
        CHECK(b.try_acquire());
    }
}

TEST_CASE("LeaderElector refuses a timeline outside 1..2^31-1 and does not consume the sequence (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());
    const std::string before = scalar(admin.get(),
        "SELECT last_value::text || ':' || is_called::text FROM leader_elector.leader_epoch_seq");

    for (const std::int64_t bad : {std::int64_t{0}, std::int64_t{-1}, std::int64_t{2147483648LL}}) {
        INFO("timeline " << bad);
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", bad));
        REQUIRE(a.is_open());
        CHECK_FALSE(a.try_acquire());
        CHECK_FALSE(a.is_leader());
        CHECK(failed(a.stats(), AcquireFailure::EpochRecord) == 1);
    }
    // The range check runs before nextval(): a refused mint burns no sequence value.
    CHECK(scalar(admin.get(),
        "SELECT last_value::text || ':' || is_called::text FROM leader_elector.leader_epoch_seq") ==
          before);

    // The largest legal timeline gives a POSITIVE epoch: live_epoch_ uses 0 as the
    // "not leader" sentinel and a negative value would read as not-leader.
    LeaderElector top(cfg_tl(db.dsn(), "holder-top", 2147483647LL));
    REQUIRE(top.try_acquire());
    CHECK(*top.epoch() > 0);
    CHECK(top.is_leader());
    CHECK(top.stats().leader);
}

// ── #6535 governance round: the surviving row is a FLOOR, and the real-timeline /
//    refuse-to-open paths are observed (not just the override seam) ───────────────
//
// Faults are injected at the SQL level in the per-test cloned database. The two
// "shadow" cases put a schema FIRST on the database's search_path so the mint's
// unqualified pg_walfile_name / pg_current_wal_lsn resolve to a stub: that is how a
// test on a timeline-1 cluster can tell the real-timeline read from a hard-coded 1,
// from pg_control_checkpoint(), and from a hex-parse bug, and how it reaches the
// "cannot read the timeline" refusal without a standby.

namespace {

// Insert (or overwrite) the leader_state row the way a restore / cutover leaves it.
void seed_leader_row(PGconn* admin, const std::string& lock_name, const std::string& epoch_sql) {
    exec_ok(admin, "DELETE FROM leader_elector.leader_state WHERE lock_key = '" + lock_name + "'");
    exec_ok(admin, "INSERT INTO leader_elector.leader_state "
                   "(lock_key, current_leader_epoch, holder_id) VALUES ('" +
                       lock_name + "', " + epoch_sql + ", 'restored')");
}

std::string current_database_name(PGconn* conn) {
    return scalar(conn, "SELECT current_database()");
}

} // namespace

TEST_CASE("LeaderElector mint is floored by a surviving row from a HIGHER timeline (restore, pg_upgrade, cutover; #6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // A dump taken from a cluster that had failed over to timeline 3, restored into a fresh
    // cluster that starts on timeline 1: the row and the sequence come across, the timeline
    // does not. issuer_epoch (plugin_config_store.enablement_meta) rides in the same dump and
    // is ordered against the new epoch (`issuer_epoch <= epoch`).
    const std::int64_t restored = (std::int64_t{3} << 32) + 41;
    seed_leader_row(admin.get(), lock_name, "(3::bigint << 32) + 41");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 41, true)");

    // The characterisation behind the whole case: a mint packed from the REAL timeline alone is
    // BELOW the restored value, so an ordered consumer would reject the new leader forever. (The
    // packed term now takes the row's timeline too, so this case pins that term; the +1 floor
    // itself is pinned by the older-sequence, RESTART and INT64_MAX cases below.)
    CHECK(scalar(admin.get(), "SELECT ((1::bigint << 32) + 42) < ((3::bigint << 32) + 41)") == "t");

    LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
    REQUIRE(a.try_acquire());
    const std::int64_t e = *a.epoch();
    CHECK(e == restored + 1);
    CHECK(restored <= e); // the enablement store's ordering predicate: issuer_epoch <= epoch
    auto claim = connect(db.dsn());
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e)));
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, restored)));

    // Still strictly increasing afterwards.
    a.resign();
    REQUIRE(a.try_acquire());
    CHECK(*a.epoch() == e + 1);
}

TEST_CASE("LeaderElector keeps the sequence live while a restored row pins a HIGHER timeline (lossy promotion inside the pinned window; #6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // A cluster restored from timeline 5 onto a real timeline 1. With the row floor alone every
    // mint would be exactly row+1, so a lossy promotion that loses the latest mint would
    // re-mint the value the paused ex-leader holds. The packed term therefore takes
    // GREATEST(real timeline, row timeline), and the SEQUENCE keeps separating epochs.
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 40");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 40, true)");
    LeaderElector a(cfg_tl(db.dsn(), "ex-leader", 1));
    REQUIRE(a.try_acquire());
    const std::int64_t e_a = *a.epoch();
    CHECK(e_a == (std::int64_t{5} << 32) + 41);
    a.resign(); // its backend died with the old primary

    // The promoted standby lacks A's mint: the row is as before, and its sequence resumes
    // past the pre-logged horizon (Postgres WAL-logs a sequence 32 values ahead).
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 40");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 72, true)");
    LeaderElector b(cfg_tl(db.dsn(), "new-leader", 1));
    REQUIRE(b.try_acquire());
    CHECK(*b.epoch() == (std::int64_t{5} << 32) + 73);
    CHECK(*b.epoch() != e_a);
    auto claim = connect(db.dsn());
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a)));
}

TEST_CASE("LeaderElector mint is floored when the sequence is OLDER than the row on the same timeline (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // Table-only restore, a logical-replication cutover that skipped setval(), or the cap
    // remedy (ALTER SEQUENCE ... RESTART): the sequence is behind the row.
    seed_leader_row(admin.get(), lock_name, "(1::bigint << 32) + 500");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 10, true)");

    LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
    REQUIRE(a.try_acquire());
    const std::int64_t row = (std::int64_t{1} << 32) + 500;
    CHECK(*a.epoch() == row + 1);
    a.resign();
    REQUIRE(a.try_acquire());
    CHECK(*a.epoch() == row + 2);
}

TEST_CASE("LeaderElector repairs a sequence that is BEHIND the stored row so the pinned window stays separated (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // A logical-replication cutover does not carry sequences: the row pins timeline 5 with
    // count 500 on a real timeline 1, and the fresh sequence is at 1. Without a repair every
    // mint there is exactly row+1, so a lossy promotion that loses the latest mint re-mints
    // the value the paused ex-leader holds. The floored mint therefore advances the sequence
    // to its own count part, and the NEXT mint is separated by the sequence again.
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 500");
    LeaderElector a(cfg_tl(db.dsn(), "first", 1));
    REQUIRE(a.try_acquire());
    CHECK(*a.epoch() == (std::int64_t{5} << 32) + 501); // the floor won: this first mint is deterministic
    CHECK(scalar(admin.get(), "SELECT last_value FROM leader_elector.leader_epoch_seq") == "501");
    a.resign();

    LeaderElector b(cfg_tl(db.dsn(), "second", 1));
    REQUIRE(b.try_acquire());
    const std::int64_t e_b = *b.epoch();
    CHECK(e_b == (std::int64_t{5} << 32) + 502);
    // The sequence now tracks the epochs (it would still be at ~3 without the repair).
    CHECK(scalar(admin.get(), "SELECT last_value FROM leader_elector.leader_epoch_seq") == "502");
    b.resign();

    // The promoted standby lacks B's mint, so the row is A's. What the SEQUENCE holds there depends on
    // how much WAL it replayed, and only two states are reachable (the in-memory 502 exists only on
    // the old primary). setval() resets Postgres' sequence pre-logging, so B's nextval is WAL-logged
    // 32 values ahead of 501, to a horizon of 534.
    //
    // (a) Replay stopped after the repair's setval record: the sequence is at 501, the election after
    //     the lost one REPEATS B's epoch. This is the documented residual (ADR-2002 section 3 item 3:
    //     "the election after it remains exposed"), pinned here so it cannot be mistaken for covered.
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 501");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 501, true)");
    {
        LeaderElector c(cfg_tl(db.dsn(), "after-promotion-setval-only", 1));
        REQUIRE(c.try_acquire());
        CHECK(*c.epoch() == e_b); // the exposure the repair does NOT close
        c.resign();
    }
    // (b) Replay included B's nextval record: the sequence resumes at the pre-logged horizon, so the
    //     next election is separated from B's. It would equal B's (row+1) without the repair.
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 501");
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 534, true)");
    LeaderElector d(cfg_tl(db.dsn(), "after-promotion-horizon", 1));
    REQUIRE(d.try_acquire());
    CHECK(*d.epoch() == (std::int64_t{5} << 32) + 535);
    CHECK(*d.epoch() != e_b);
}

TEST_CASE("LeaderElector: a lossy promotion where the OLDER row survives stays above the ex-leader's epoch (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // Unlike simulate_lost_mint (which deletes the row), here the promoted standby still has the
    // PREVIOUS election's row: the row floor must stay inert and the timeline alone must lift the
    // new epoch above the ex-leader's even though the sequence repeats.
    LeaderElector first(cfg_tl(db.dsn(), "first", 1));
    REQUIRE(first.try_acquire());
    const std::int64_t e0 = *first.epoch(); // timeline 1, count 1
    first.resign();
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 1, true)"); // next mint is WAL-logged
    LeaderElector ex(cfg_tl(db.dsn(), "ex-leader", 1));
    REQUIRE(ex.try_acquire());
    const std::int64_t e_old = *ex.epoch(); // timeline 1, count 2: the mint the standby loses
    ex.resign();

    // Promotion: the standby holds E0's row and the sequence as of the setval record.
    seed_leader_row(admin.get(), lock_name, std::to_string(e0));
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 1, true)");
    LeaderElector nl(cfg_tl(db.dsn(), "new-leader", 2));
    REQUIRE(nl.try_acquire());
    const std::int64_t e_new = *nl.epoch();
    REQUIRE((e_old & kSeqMask) == (e_new & kSeqMask)); // the sequence repeated: only the timeline differs
    CHECK(e_new > e_old);
    CHECK((e_new >> 32) == 2); // the packed term won; the row floor did not
    auto claim = connect(db.dsn());
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_old)));
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_new)));
}

TEST_CASE("LeaderElector's sequence repair never parks the sequence at its cap (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    // A pathological row whose count part is 2^32-2: the floored mint takes count 2^32-1 and the
    // repair must clamp to 2^32-2, otherwise the next nextval raises at MAXVALUE.
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 4294967294");
    LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
    REQUIRE(a.try_acquire());
    CHECK(*a.epoch() == (std::int64_t{5} << 32) + 4294967295LL);
    CHECK(scalar(admin.get(), "SELECT last_value FROM leader_elector.leader_epoch_seq") == "4294967294");
    a.resign();
    LeaderElector b(cfg_tl(db.dsn(), "holder-b", 1));
    REQUIRE(b.try_acquire()); // would raise 'reached maximum value' if the repair had parked it at the cap
}

TEST_CASE("LeaderElector still leads when the sequence repair cannot run (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());
    const std::string dbname = current_database_name(admin.get());
    // A stub setval that raises stands in for a role with USAGE but no UPDATE on the sequence.
    exec_ok(admin.get(), "CREATE SCHEMA shadow");
    exec_ok(admin.get(), "CREATE FUNCTION shadow.setval(regclass, bigint, boolean) RETURNS bigint "
                         "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'permission denied'; END $$");
    exec_ok(admin.get(), "ALTER DATABASE \"" + dbname + "\" SET search_path = shadow, pg_catalog");
    seed_leader_row(admin.get(), lock_name, "(5::bigint << 32) + 500");

    LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
    REQUIRE(a.try_acquire()); // best-effort: the failed repair must not drop leadership
    CHECK(a.is_leader());
    CHECK(*a.epoch() == (std::int64_t{5} << 32) + 501);
    CHECK(failed(a.stats(), AcquireFailure::EpochRecord) == 0);
    CHECK(scalar(admin.get(), "SELECT last_value FROM leader_elector.leader_epoch_seq") == "1");
}

TEST_CASE("LeaderElector mint over corrupt, foreign and legacy rows (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());

    SECTION("a row at INT64_MAX fails the mint loudly (bigint out of range), never wraps") {
        seed_leader_row(admin.get(), lock_name, "9223372036854775807");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.is_open());
        CHECK_FALSE(a.try_acquire());
        CHECK_FALSE(a.is_leader());
        CHECK(failed(a.stats(), AcquireFailure::EpochRecord) == 1);
        // The documented repair is deleting the row; the lock was released.
        exec_ok(admin.get(), "DELETE FROM leader_elector.leader_state WHERE lock_key = '" + lock_name + "'");
        LeaderElector b(cfg_tl(db.dsn(), "holder-b", 1));
        REQUIRE(b.is_open());
        CHECK(b.try_acquire());
    }
    SECTION("a negative row does not lower the mint") {
        seed_leader_row(admin.get(), lock_name, "-5");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.try_acquire());
        CHECK((*a.epoch() >> 32) == 1);
    }
    SECTION("a pre-#6535 sequence-only row (small epoch) is superseded by the packed mint") {
        seed_leader_row(admin.get(), lock_name, "57");
        exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 57, true)");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.try_acquire());
        CHECK(*a.epoch() == (std::int64_t{1} << 32) + 58);
    }
    SECTION("a row under ANOTHER lock_key never floors this lock's mint") {
        exec_ok(admin.get(), "INSERT INTO leader_elector.leader_state "
                             "(lock_key, current_leader_epoch, holder_id) "
                             "VALUES ('other_lock', (9::bigint << 32), 'x')");
        LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
        REQUIRE(a.try_acquire());
        CHECK((*a.epoch() >> 32) == 1);
    }
}

TEST_CASE("LeaderElector: ALTER SEQUENCE RESTART is a safe remedy once the cap is hit (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());
    exec_ok(admin.get(), "SELECT setval('leader_elector.leader_epoch_seq', 4294967294, true)");

    LeaderElector a(cfg_tl(db.dsn(), "holder-a", 1));
    REQUIRE(a.try_acquire()); // draws the last representable value
    const std::int64_t last = *a.epoch();
    CHECK((last & kSeqMask) == 4294967295LL);
    a.resign();

    LeaderElector b(cfg_tl(db.dsn(), "holder-b", 1));
    REQUIRE(b.is_open());
    CHECK_FALSE(b.try_acquire()); // nextval raises at MAXVALUE: fail closed
    CHECK(failed(b.stats(), AcquireFailure::EpochRecord) == 1);

    exec_ok(admin.get(), "ALTER SEQUENCE leader_elector.leader_epoch_seq RESTART");
    LeaderElector c(cfg_tl(db.dsn(), "holder-c", 1));
    REQUIRE(c.try_acquire());
    CHECK(*c.epoch() > last); // the floor: a restarted sequence cannot mint below the row
}

TEST_CASE("LeaderElector epoch stays increasing across two CONSECUTIVE lossy promotions (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());

    LeaderElector l1(cfg_tl(db.dsn(), "leader-1", 1));
    REQUIRE(l1.try_acquire());
    const std::int64_t e1 = *l1.epoch();
    l1.resign();

    simulate_lost_mint(admin.get()); // promotion 1: the standby lacks E1's mint
    LeaderElector l2(cfg_tl(db.dsn(), "leader-2", 2));
    REQUIRE(l2.try_acquire());
    const std::int64_t e2 = *l2.epoch();
    l2.resign();

    simulate_lost_mint(admin.get()); // promotion 2: the next standby lacks E2's mint
    LeaderElector l3(cfg_tl(db.dsn(), "leader-3", 3));
    REQUIRE(l3.try_acquire());
    const std::int64_t e3 = *l3.epoch();

    // All three drew the same sequence value; only the timeline separates them.
    CHECK((e1 & kSeqMask) == (e2 & kSeqMask));
    CHECK((e2 & kSeqMask) == (e3 & kSeqMask));
    CHECK(e1 < e2);
    CHECK(e2 < e3);
}

TEST_CASE("LeaderElector: an old (pre-#6535) minter in a mixed fleet and the next packed mint (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto admin = connect(db.dsn());

    LeaderElector fresh(cfg_tl(db.dsn(), "new-binary", 1));
    REQUIRE(fresh.try_acquire());
    const std::int64_t e_new = *fresh.epoch();
    fresh.resign();

    // A pre-#6535 binary wins the election and mints with the bare sequence.
    exec_ok(admin.get(),
            "WITH e AS (SELECT nextval('leader_elector.leader_epoch_seq') AS ep) "
            "INSERT INTO leader_elector.leader_state (lock_key, current_leader_epoch, holder_id) "
            "SELECT '" + lock_name + "', e.ep, 'old-binary' FROM e "
            "ON CONFLICT (lock_key) DO UPDATE SET current_leader_epoch = EXCLUDED.current_leader_epoch");
    const std::int64_t old_epoch = std::stoll(scalar(
        admin.get(), "SELECT current_leader_epoch FROM leader_elector.leader_state"));
    CHECK(old_epoch < (std::int64_t{1} << 32)); // small: the documented rolling-upgrade residual
    CHECK(old_epoch != e_new);                   // the equality fence still tells them apart

    // When the new binary leads again its epoch rises above anything it issued before.
    LeaderElector again(cfg_tl(db.dsn(), "new-binary-2", 1));
    REQUIRE(again.try_acquire());
    CHECK(*again.epoch() > e_new);
}

TEST_CASE("LeaderElector reads the REAL timeline from the WAL file name, not a constant or the control file (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());
    const std::string dbname = current_database_name(admin.get());
    // A stub FIRST on the search_path: the mint's unqualified pg_walfile_name resolves to it.
    // Timeline 0x0000000A = 10 also exercises the multi-digit hex parse. A mutant that read
    // pg_control_checkpoint() or hard-coded 1 would mint timeline 1 here.
    exec_ok(admin.get(), "CREATE SCHEMA shadow");
    exec_ok(admin.get(), "CREATE FUNCTION shadow.pg_walfile_name(pg_lsn) RETURNS text "
                         "LANGUAGE sql AS $$ SELECT '0000000A0000000000000001'::text $$");
    exec_ok(admin.get(), "ALTER DATABASE \"" + dbname + "\" SET search_path = shadow, pg_catalog");

    LeaderElector a(cfg(db.dsn(), "holder-a")); // NO override: the real probe + real mint
    REQUIRE(a.is_open());
    REQUIRE(a.try_acquire());
    CHECK((*a.epoch() >> 32) == 10);
}

TEST_CASE("LeaderElector refuses to open when the timeline cannot be read, and heals once it can (#6535)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    auto admin = connect(db.dsn());
    const std::string dbname = current_database_name(admin.get());
    // Simulates a standby / a platform without WAL functions: pg_current_wal_lsn() raises.
    // One stub per clone: a LANGUAGE sql pg_walfile_name stub is inlined and drops its unused
    // argument, so a stubbed pg_current_wal_lsn would never be evaluated alongside it.
    exec_ok(admin.get(), "CREATE SCHEMA shadow");
    exec_ok(admin.get(), "CREATE FUNCTION shadow.pg_current_wal_lsn() RETURNS pg_lsn "
                         "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recovery is in progress'; END $$");
    exec_ok(admin.get(), "ALTER DATABASE \"" + dbname + "\" SET search_path = shadow, pg_catalog");

    LeaderElector a(cfg(db.dsn(), "holder-a"));
    CHECK_FALSE(a.is_open());
    CHECK_FALSE(a.try_acquire());
    CHECK_FALSE(a.is_leader());
    CHECK_FALSE(a.epoch().has_value());
    CHECK(failed(a.stats(), AcquireFailure::Connect) >= 1);

    // Heal: the stub goes away; the next attempt reconnects on a fresh connection and leads,
    // which also proves the failed probe left no advisory lock behind.
    exec_ok(admin.get(), "DROP FUNCTION shadow.pg_current_wal_lsn()");
    REQUIRE(a.try_acquire());
    CHECK(a.is_leader());
    CHECK((*a.epoch() >> 32) >= 1);
}

TEST_CASE("epoch_fence_sql predicate fences a stale ex-leader epoch (fail-closed)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto claim = connect(db.dsn()); // an ordinary (non-owning) connection, like a claim conn

    LeaderElector a(cfg(db.dsn(), "holder-a"));
    LeaderElector b(cfg(db.dsn(), "holder-b"));
    REQUIRE(a.try_acquire());
    const auto e_a = *a.epoch();

    // The current leader's epoch passes; a lower (stale) epoch fails.
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a)));
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a - 1)));

    // Handover: a resigns, b takes over with a higher epoch. a's old epoch is
    // now stale and must be rejected — the paused-ex-leader guarantee.
    a.resign();
    REQUIRE(b.try_acquire());
    const auto e_b = *b.epoch();
    REQUIRE(e_b > e_a);
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a)));
    CHECK(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_b)));
}

TEST_CASE("epoch_fence_sql guards a claim WRITE atomically",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    const std::string lock_name = kServerBackgroundLeaderLock;
    auto claim = connect(db.dsn());
    PgResult tmp{PQexec(claim.get(), "CREATE TEMP TABLE claim_probe(n int)")};
    REQUIRE(tmp.status() == PGRES_COMMAND_OK);

    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.try_acquire());
    const auto e_a = *a.epoch();

    // A guarded INSERT commits only when the epoch matches — the fence is part
    // of the write, so a stale epoch admits zero rows.
    CHECK(guarded_insert(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a)) == 1);
    CHECK(guarded_insert(claim.get(), LeaderElector::epoch_fence_sql(lock_name, e_a - 1)) == 0);
}

TEST_CASE("epoch_fence_sql fails closed with no leader row and on an invalid name",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    // Construct an elector only to run the migration (creates leader_state), but
    // never acquire — so the table exists with no row.
    LeaderElector e(cfg(db.dsn(), "holder-a"));
    REQUIRE(e.is_open());
    auto claim = connect(db.dsn());
    // No row → inner SELECT is NULL → predicate is NULL → false.
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql(kServerBackgroundLeaderLock, 1)));
    // Invalid name → constant-false predicate, never admits a claim.
    CHECK(LeaderElector::epoch_fence_sql("Bad Name!", 1) == "(1=0)");
    CHECK_FALSE(eval_bool(claim.get(), LeaderElector::epoch_fence_sql("Bad Name!", 1)));
}

TEST_CASE("LeaderElector follower recovers after its backend is terminated (F1)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    LeaderElector b(cfg(db.dsn(), "holder-b"));
    REQUIRE(a.is_open());
    REQUIRE(b.is_open());
    // b leads; a is an OPEN FOLLOWER (epoch_ == nullopt) — the exact F1 case.
    // The already-leader liveness branch is SKIPPED for a, so a's recovery can
    // only come from the try-lock-query-failure reconnect the F1 fix added.
    // (The earlier version of this test made `a` the leader and thus exercised
    // the already-healing leader path — it would have passed without the fix.)
    REQUIRE(b.try_acquire());
    REQUIRE_FALSE(a.try_acquire()); // a is a live follower, refused by b's lock

    // Kill every backend on this per-case ephemeral database except the killer's
    // — drops a's and b's dedicated connections and frees b's advisory lock.
    auto killer = connect(db.dsn());
    PgResult k{PQexec(killer.get(),
                      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                      "WHERE datname = current_database() AND pid <> pg_backend_pid()")};
    REQUIRE(k.status() == PGRES_TUPLES_OK);

    // a, a follower on a now-dead connection, must heal: the F1 fix reconnects on
    // the failed try-lock query so a later call can lead once b's lock is freed.
    // Pre-fix this looped forever returning false on the dead PGconn.
    bool led = false;
    for (int i = 0; i < 20 && !led; ++i) {
        led = a.try_acquire();
        if (!led)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(led);
    CHECK(a.is_leader());
    CHECK(a.epoch().has_value());
    // WS-11 (#4014): the heal went through the failed try-lock QUERY -- the only
    // way a follower on a dead connection recovers -- so it is counted by cause.
    const auto sa = a.stats();
    CHECK(failed(sa, AcquireFailure::LockQuery) >= 1);
    CHECK(lost(sa, LeadershipLoss::LivenessFailed) == 0); // it never led before the kill
    CHECK(sa.acquired == 1);
}

TEST_CASE("LeaderElector heartbeat tracks leadership", "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    CHECK_FALSE(a.heartbeat()); // not leader yet
    REQUIRE(a.try_acquire());
    CHECK(a.heartbeat()); // leader, connection live
    a.resign();
    CHECK_FALSE(a.heartbeat()); // resigned
}

TEST_CASE("LeaderElector counts a resign only when leadership was held (WS-11)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.is_open());

    // resign() on a FOLLOWER counts nothing -- ServerImpl::stop() calls it
    // unconditionally, so a miscount here would put a phantom loss on every
    // follower's clean shutdown.
    a.resign();
    CHECK(no_losses(a.stats()));

    REQUIRE(a.try_acquire());
    a.resign();
    const auto st = a.stats();
    CHECK(lost(st, LeadershipLoss::Resigned) == 1);
    CHECK(lost(st, LeadershipLoss::LivenessFailed) == 0);
    CHECK_FALSE(st.leader);
    CHECK(st.epoch == 0);

    a.resign(); // already resigned: still exactly one
    CHECK(lost(a.stats(), LeadershipLoss::Resigned) == 1);

    // Re-leading is a second acquisition.
    REQUIRE(a.try_acquire());
    CHECK(a.stats().acquired == 2);
}

TEST_CASE("LeaderElector heartbeat drops leadership after its backend is terminated (#4013)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.try_acquire());
    REQUIRE(a.is_leader());

    // Kill a's dedicated backend out from under it (leaving the killer alone).
    auto killer = connect(db.dsn());
    PgResult k{PQexec(killer.get(),
                      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                      "WHERE datname = current_database() AND pid <> pg_backend_pid()")};
    REQUIRE(k.status() == PGRES_TUPLES_OK);

    // pg_terminate_backend signals ASYNCHRONOUSLY — the victim session may still
    // answer one more SELECT 1 before it tears down, so poll heartbeat() to false
    // with a deadline rather than asserting the very first call fails (adversarial
    // review K4). The first false drops leadership + reconnects; epoch_ is then
    // nullopt so every subsequent heartbeat() stays false.
    bool dropped = false;
    // A FAILED probe must not count as the connection having answered: capture
    // last_ok before each call and require it unchanged on the call that returns
    // false (a successful call, by contrast, strictly advances it).
    std::int64_t last_ok_before_failure = 0;
    for (int i = 0; i < 40 && !dropped; ++i) {
        last_ok_before_failure = a.stats().last_ok_steady_ns;
        if (!a.heartbeat())
            dropped = true;
        else
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(dropped);
    CHECK(last_ok_before_failure != 0);
    CHECK(a.stats().last_ok_steady_ns == last_ok_before_failure);
    CHECK_FALSE(a.is_leader());
    CHECK_FALSE(a.epoch().has_value());
    // WS-11 (#4014): the failed heartbeat is exactly one liveness loss (this IS the
    // heartbeat-failure counter: a failed heartbeat always drops leadership), and
    // the acquisition tally has not moved yet.
    {
        const auto st = a.stats();
        CHECK(lost(st, LeadershipLoss::LivenessFailed) == 1);
        CHECK(lost(st, LeadershipLoss::Resigned) == 0);
        CHECK(st.acquired == 1);
        CHECK_FALSE(st.leader);
    }

    // And it heals: a later acquire re-leads on the reconnected backend once the
    // dead session's advisory lock is gone.
    bool led = false;
    for (int i = 0; i < 40 && !led; ++i) {
        led = a.try_acquire();
        if (!led)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(led);
    CHECK(a.is_leader());
    CHECK(a.epoch().has_value());
    CHECK(a.stats().acquired == 2); // re-leading is a new acquisition
    CHECK(lost(a.stats(), LeadershipLoss::LivenessFailed) == 1); // and the loss is not re-counted
}

TEST_CASE("LeaderElector try_acquire's own liveness check counts a loss (WS-11)",
          "[pg][store][leader-elector]") {
    // The election loop calls heartbeat() while leading, but try_acquire() has its OWN
    // already-leader liveness branch (a separate count site). Drive that one: kill the
    // leader's backend, then keep calling try_acquire() instead of heartbeat().
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.try_acquire());
    REQUIRE(a.stats().acquired == 1);

    auto killer = connect(db.dsn());
    PgResult k{PQexec(killer.get(),
                      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                      "WHERE datname = current_database() AND pid <> pg_backend_pid()")};
    REQUIRE(k.status() == PGRES_TUPLES_OK);

    // pg_terminate_backend is asynchronous: the victim may answer one more SELECT 1.
    // Poll until the loss is observed, then until the elector has re-led.
    bool lost_seen = false;
    for (int i = 0; i < 80 && !lost_seen; ++i) {
        (void)a.try_acquire();
        lost_seen = lost(a.stats(), LeadershipLoss::LivenessFailed) >= 1;
        if (!lost_seen)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    REQUIRE(lost_seen);
    for (int i = 0; i < 80 && !(a.is_leader() && a.stats().acquired == 2); ++i) {
        (void)a.try_acquire();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    const auto st = a.stats();
    CHECK(lost(st, LeadershipLoss::LivenessFailed) == 1);
    CHECK(lost(st, LeadershipLoss::Resigned) == 0);
    CHECK(st.acquired == 2);
    CHECK(a.is_leader());
}

TEST_CASE("LeaderElector counts a connect failure when the post-liveness reconnect fails (WS-11)",
          "[pg][store][leader-elector]") {
    // The other connect-failure site: the leader's liveness check fails, leadership is
    // dropped, and the immediate reconnect ALSO fails. Make that real by forbidding new
    // connections to the (ephemeral) database, then terminating the elector's backend.
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.try_acquire());

    auto admin = connect(db.dsn()); // stays up: ALLOW_CONNECTIONS only gates NEW sessions
    PgResult name{PQexec(admin.get(), "SELECT current_database()")};
    REQUIRE(name.status() == PGRES_TUPLES_OK);
    const std::string dbname = PQgetvalue(name.get(), 0, 0);
    const std::string quoted = "\"" + dbname + "\"";
    // ALTER DATABASE ... ALLOW_CONNECTIONS cannot target the session's own database, so it
    // runs from the suite's maintenance database (the same DSN the fixture clones from).
    const char* base_dsn = yuzu::test::get_env("YUZU_TEST_POSTGRES_DSN");
    REQUIRE(base_dsn != nullptr);
    auto maint = connect(base_dsn);
    PgResult deny{PQexec(maint.get(),
                         ("ALTER DATABASE " + quoted + " WITH ALLOW_CONNECTIONS false").c_str())};
    REQUIRE(deny.status() == PGRES_COMMAND_OK);
    PgResult k{PQexec(admin.get(),
                      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                      "WHERE datname = current_database() AND pid <> pg_backend_pid()")};
    REQUIRE(k.status() == PGRES_TUPLES_OK);

    // pg_terminate_backend is asynchronous: poll try_acquire() (its own liveness branch)
    // until the call that OBSERVES the loss. That same call drops leadership and attempts
    // the reconnect, which must fail -- so the connect failure is counted by THAT call
    // (the post-liveness site), not merely by a later call's `!open_` check.
    bool lost_seen = false;
    for (int i = 0; i < 80 && !lost_seen; ++i) {
        (void)a.try_acquire();
        lost_seen = lost(a.stats(), LeadershipLoss::LivenessFailed) >= 1;
        if (!lost_seen)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    REQUIRE(lost_seen);
    CHECK(failed(a.stats(), AcquireFailure::Connect) == 1);
    CHECK_FALSE(a.is_leader());
    CHECK_FALSE(a.is_open());
    // The next attempt finds the elector not open and counts again (the top-of-function site).
    CHECK_FALSE(a.try_acquire());
    CHECK(failed(a.stats(), AcquireFailure::Connect) == 2);
    CHECK(lost(a.stats(), LeadershipLoss::LivenessFailed) == 1); // not re-counted

    // Heal: re-allow connections; the elector reconnects and leads again.
    PgResult allow{PQexec(maint.get(),
                          ("ALTER DATABASE " + quoted + " WITH ALLOW_CONNECTIONS true").c_str())};
    REQUIRE(allow.status() == PGRES_COMMAND_OK);
    bool led = false;
    for (int i = 0; i < 80 && !led; ++i) {
        led = a.try_acquire();
        if (!led)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(led);
    CHECK(a.stats().acquired == 2);
}

TEST_CASE("LeaderElector releases the advisory lock when epoch minting fails (#4013)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    // Break epoch minting: drop the sequence the acquire's nextval() needs. The
    // session try-lock still SUCCEEDS, then the epoch INSERT fails — exactly the
    // path that must RELEASE the lock rather than leak it (acquired-but-unrecorded).
    auto admin = connect(db.dsn());
    PgResult d{PQexec(admin.get(), "DROP SEQUENCE leader_elector.leader_epoch_seq")};
    REQUIRE(d.status() == PGRES_COMMAND_OK);

    LeaderElector a(cfg(db.dsn(), "holder-a"));
    REQUIRE(a.is_open());
    CHECK_FALSE(a.try_acquire()); // took the lock, failed to mint the epoch
    CHECK_FALSE(a.is_leader());
    CHECK_FALSE(a.epoch().has_value());
    // WS-11 (#4014): one epoch_record failure; leadership was never held, so NO
    // loss is counted (the abort path must not inflate lost_total), and no
    // acquisition happened.
    {
        const auto st = a.stats();
        CHECK(failed(st, AcquireFailure::EpochRecord) == 1);
        CHECK(failed(st, AcquireFailure::Connect) == 0);
        CHECK(failed(st, AcquireFailure::LockQuery) == 0);
        CHECK(no_losses(st));
        CHECK(st.acquired == 0);
        CHECK_FALSE(st.leader);
    }

    // Prove the lock did NOT leak: restore the sequence, and a SECOND elector can
    // now acquire — only possible if a released the session advisory lock.
    PgResult c{PQexec(admin.get(), "CREATE SEQUENCE leader_elector.leader_epoch_seq AS bigint")};
    REQUIRE(c.status() == PGRES_COMMAND_OK);
    LeaderElector b(cfg(db.dsn(), "holder-b"));
    REQUIRE(b.is_open());
    CHECK(b.try_acquire());
    CHECK(b.is_leader());
}

TEST_CASE("leader_gate_permits gates a FencedLeaderOnly pass on live leadership",
          "[pg][store][leader-elector][leader-gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector e(cfg(db.dsn(), "holder-a"));
    REQUIRE(e.is_open());
    // Before acquiring: a FencedLeaderOnly pass is DENIED; a ReplicaSafe pass (the
    // WS-2a event poll) runs regardless.
    CHECK_FALSE(leader_gate_permits<background_job_class("schedule_runner.tick")>(&e));
    CHECK(leader_gate_permits<background_job_class("execution_tracker.poll_event_outbox_once")>(&e));
    // After acquiring leadership: the FencedLeaderOnly pass is now PERMITTED.
    REQUIRE(e.try_acquire());
    CHECK(leader_gate_permits<background_job_class("schedule_runner.tick")>(&e));
    // Resign: denied again — the gate tracks live leadership.
    e.resign();
    CHECK_FALSE(leader_gate_permits<background_job_class("schedule_runner.tick")>(&e));
}

TEST_CASE("LeaderElector lock-free reads run concurrently with the election writer (TSan)",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector e(cfg(db.dsn(), "holder-a"));
    REQUIRE(e.is_open());
    // Exercise the lock-free is_leader()/epoch() reader path (the worker-tick path)
    // concurrently with the acquire/resign writer path (the election loop). The
    // real value is under TSan (nightly): the release/acquire publish of live_epoch_
    // must be race-free. Functionally we assert only liveness (no deadlock, the
    // reader ran) and a QUIESCENT final consistency — is_leader() iff epoch(), read
    // with NO writer running. We deliberately do NOT assert that consistency WHILE
    // the writer runs: is_leader() and epoch() are two separate atomic loads, so
    // they may legitimately straddle a concurrent acquire/resign, which is not a bug.
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> reads{0};
    std::thread reader([&] {
        while (!stop.load(std::memory_order_acquire)) {
            (void)e.is_leader();
            (void)e.epoch();
            (void)e.stats(); // WS-11: the /metrics scrape path, concurrent with the writer
            reads.fetch_add(1, std::memory_order_relaxed);
        }
    });
    // Joins on every exit path: a throw out of try_acquire()/resign() below must
    // not leave a joinable std::thread to terminate() the whole test binary.
    yuzu::test::ScopeExit join_reader{[&] {
        stop.store(true, std::memory_order_release);
        if (reader.joinable())
            reader.join();
    }};
    for (int i = 0; i < 50; ++i) {
        (void)e.try_acquire();
        e.resign();
    }
    stop.store(true, std::memory_order_release);
    reader.join();
    CHECK(reads.load() > 0);                        // the reader actually ran
    CHECK(e.is_leader() == e.epoch().has_value());  // quiescent: internally consistent
    CHECK_FALSE(e.is_leader());                     // the last write was resign()
    // Quiescent stats are consistent with the writer's history: 50 attempts each
    // acquired (or the first did and each later one re-acquired after resign) and
    // each resign counted a loss while leading.
    const auto st = e.stats();
    CHECK(st.acquired == lost(st, LeadershipLoss::Resigned));
    CHECK(st.acquired >= 1);
    CHECK_FALSE(st.leader);
}

TEST_CASE("LeaderElector distinct lock names hold independent locks",
          "[pg][store][leader-elector]") {
    YUZU_REQUIRE_PG_DB_TPL(db, leader_elector_tpl);
    LeaderElector alpha(LeaderElector::Config{.dsn = db.dsn(), .holder_id = "h", .lock_name = "alpha"});
    LeaderElector beta(LeaderElector::Config{.dsn = db.dsn(), .holder_id = "h", .lock_name = "beta"});
    REQUIRE(alpha.is_open());
    REQUIRE(beta.is_open());
    // Different names derive different advisory keys, so both lead at once —
    // proving make_lock_key does not collapse names to one lock.
    CHECK(alpha.try_acquire());
    CHECK(beta.try_acquire());
    CHECK(alpha.is_leader());
    CHECK(beta.is_leader());
}

// Fail-closed construction — invalid config never opens and never leads. These
// need no database: the constructor returns before any PQconnectdb, so they
// assert the early-return paths (invalid lock_name, empty dsn, empty holder_id)
// leave the elector permanently non-open. Tagged [pg][store] to sit with the
// sibling cases in the same shard; they never skip.
TEST_CASE("LeaderElector fails closed on an invalid lock_name",
          "[pg][store][leader-elector]") {
    LeaderElector e(LeaderElector::Config{
        .dsn = "postgresql://ignored", .holder_id = "holder-a", .lock_name = "Bad Name!"});
    CHECK_FALSE(e.is_open());
    CHECK_FALSE(e.try_acquire());
    CHECK_FALSE(e.is_leader());
}

TEST_CASE("LeaderElector logs a connect failure as a fixed cause, never libpq's text (F56)",
          "[leader-elector][log_injection]") {
    const std::string marker = "yuzu_test_leader_nosuchdir";
    yuzu::test::LogCapture cap{spdlog::level::warn};
    LeaderElector e(LeaderElector::Config{
        .dsn = "host=/" + marker + " user=u dbname=d connect_timeout=2", .holder_id = "holder-a"});
    (void)e.try_acquire();
    cap.stop();
    const std::string text = cap.text();
    INFO(text);
    CHECK(text.find("leader_elector: dedicated connection failed: ") != std::string::npos);
    CHECK(text.find(marker) == std::string::npos); // libpq would quote the socket path
    CHECK(text.find('\t') == std::string::npos);
}

TEST_CASE("LeaderElector fails closed on an empty dsn (no libpq-default fallback)",
          "[pg][store][leader-elector]") {
    LeaderElector e(LeaderElector::Config{.dsn = "", .holder_id = "holder-a"});
    CHECK_FALSE(e.is_open());
    CHECK_FALSE(e.try_acquire());
    // WS-11 (#4014): a never-open elector is visible as a CONNECT failure per
    // attempt, never as a leader, and last_ok stays "never" (absent-not-zero in
    // the exported gauge) -- this is the YuzuLeaderNoLeader scenario.
    const auto st = e.stats();
    CHECK(failed(st, AcquireFailure::Connect) == 1);
    CHECK(st.last_ok_steady_ns == 0);
    CHECK_FALSE(st.leader);
    CHECK(st.epoch == 0);
    CHECK(st.acquired == 0);
    CHECK(no_losses(st));
    CHECK_FALSE(e.try_acquire());
    CHECK(failed(e.stats(), AcquireFailure::Connect) == 2);
}

TEST_CASE("LeaderElector fails closed on an empty holder_id",
          "[pg][store][leader-elector]") {
    LeaderElector e(LeaderElector::Config{.dsn = "postgresql://ignored", .holder_id = ""});
    CHECK_FALSE(e.is_open());
    CHECK_FALSE(e.try_acquire());
}
