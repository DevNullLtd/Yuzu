/**
 * test_auth_lockout.cpp — AuthDB account-lockout method tests.
 *
 * Drives AuthDB::lockout_status / record_failed_login / clear_failed_logins
 * against a per-test temp auth.db with a fresh schema (migration v3). SOC 2
 * CC6.3 — `/auth-and-authz` skill gap matrix P0 #2. Verifies:
 *   - failures below the threshold do not lock; the counter climbs
 *   - the threshold-th failure locks, sets just_locked exactly once
 *   - a subsequent failure while locked does NOT re-fire just_locked
 *   - clear_failed_logins (success / admin unlock) resets the state
 *   - threshold <= 0 disables recording entirely
 *   - a non-existent username never creates a row (anti-enumeration)
 *   - a malformed username is rejected with InvalidUsername
 *   - an expired window auto-unlocks AND starts a fresh attempt budget
 */

#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>

#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_joining_thread.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::auth::AuthManager;
using yuzu::server::auth::Role;

namespace {

struct LockoutFixture {
    // AuthDbPg defaults to cleanup_interval_secs=0 — no background reaper
    // jthread (the rapid create/destruct of one fixture per
    // TEST_CASE_METHOD otherwise spawns+joins it once per case).
    yuzu::test::AuthDbPg db;
    std::string hash; ///< alice's stored password hash

    LockoutFixture() {
        auto salt = AuthManager::random_bytes(16);
        auto salt_hex = AuthManager::bytes_to_hex(salt);
        hash = AuthManager::pbkdf2_sha256("pw", salt, 1000);
        REQUIRE(db->upsert_user("alice", hash, salt_hex, Role::admin).has_value());
    }
};

constexpr AuthDB::PasswordLockoutPolicy kPolicy{/*source=*/3, /*account=*/6, /*window=*/900};

/// One value from the fixture database, over its own connection.
std::string scalar(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(c.get(), sql.c_str())};
    INFO(PQerrorMessage(c.get()));
    REQUIRE(r.ok());
    return PQntuples(r.get()) == 0 || PQnfields(r.get()) == 0 ? std::string{}
                                                              : std::string(PQgetvalue(r.get(), 0, 0));
}

/// Every source row, as one comparable string.
std::string source_rows(const std::string& dsn) {
    return scalar(dsn, "SELECT COALESCE(string_agg(s.source || ':' || s.failed_count || ':' || "
                       "COALESCE(s.locked_until::text, '-') || ':' || COALESCE(s.known_at::text, "
                       "'-') || ':' || s.xmin::text, ',' ORDER BY s.source), '') "
                       "FROM auth.login_source_attempts s");
}

} // namespace

// ── Per-(user, source) tier and account threshold (#10879) ──────────────────

TEST_CASE_METHOD(LockoutFixture,
                 "a locked source adds nothing to the account and leaves other sources alone",
                 "[pg][auth][lockout][source]") {
    for (int i = 0; i < 3; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy)->reserved);
    for (int i = 0; i < 5; ++i) {
        auto r = db->reserve_password_attempt("alice", "A", kPolicy);
        REQUIRE(r.has_value());
        CHECK_FALSE(r->reserved);
        CHECK(r->refused == AuthDB::LockScope::kSource);
    }
    CHECK(db->lockout_status("alice")->failed_count == 3);
    CHECK_FALSE(db->lockout_status("alice")->locked);
    CHECK(db->lockout_status("alice")->locked_sources == std::vector<std::string>{"A"});
    auto other = db->reserve_password_attempt("alice", "B", kPolicy);
    REQUIRE(other.has_value());
    CHECK(other->reserved);
    CHECK(other->failed_count == 1);
    CHECK(other->account_count == 4);
}

TEST_CASE_METHOD(LockoutFixture,
                 "the account threshold refuses unrecognised sources, admits a recognised one, and "
                 "a recognised source is still bound by the source threshold",
                 "[pg][auth][lockout][source]") {
    REQUIRE(db->mark_source_known("alice", "home", hash).has_value());
    REQUIRE(db->mark_source_known("alice", "unattributed", hash).has_value());
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts") == "1");
    int armed = 0;
    for (const char* source : {"A", "B"})
        for (int i = 0; i < 3; ++i) {
            auto r = db->reserve_password_attempt("alice", source, kPolicy);
            REQUIRE((r && r->reserved));
            armed += r->account_armed ? 1 : 0;
        }
    CHECK(armed == 1);
    for (const char* stranger : {"C", "unattributed"}) {
        auto r = db->reserve_password_attempt("alice", stranger, kPolicy);
        REQUIRE(r.has_value());
        CHECK_FALSE(r->reserved);
        CHECK(r->refused == AuthDB::LockScope::kAccount);
    }
    const auto lock = scalar(db.dsn(), "SELECT locked_until::text FROM auth.users "
                                       "WHERE username = 'alice'");
    for (int i = 0; i < 3; ++i) {
        auto r = db->reserve_password_attempt("alice", "home", kPolicy);
        REQUIRE(r.has_value());
        CHECK(r->reserved);
        CHECK_FALSE(r->account_armed);
    }
    CHECK_FALSE(db->reserve_password_attempt("alice", "home", kPolicy)->reserved);
    // A live account lock is never extended.
    CHECK(scalar(db.dsn(), "SELECT locked_until::text FROM auth.users "
                           "WHERE username = 'alice'") == lock);
    // Recognition lasts 30 days.
    REQUIRE(db->mark_source_known("alice", "old", hash).has_value());
    scalar(db.dsn(), "UPDATE auth.login_source_attempts SET known_at = now() - interval '31 days' "
                     "WHERE source = 'old'");
    CHECK_FALSE(db->reserve_password_attempt("alice", "old", kPolicy)->reserved);
}

TEST_CASE_METHOD(LockoutFixture,
                 "a source is not recognised once the password that was verified is replaced",
                 "[pg][auth][lockout][source]") {
    // What a reset landing between a sign-in's verify and its recognition leaves behind.
    scalar(db.dsn(), "UPDATE auth.users SET password_hash = 'replaced' WHERE username = 'alice'");
    CHECK(db->mark_source_known("alice", "stale-password", hash).has_value());
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts") == "0");
    CHECK(db->mark_source_known("alice", "current", "replaced").has_value());
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts") == "1");
}

TEST_CASE_METHOD(LockoutFixture, "eviction and the recognised cap keep the newest sources",
                 "[pg][auth][lockout][source]") {
    const auto sources = [&](const char* where) {
        return scalar(db.dsn(), std::string("SELECT string_agg(source, ',' ORDER BY source) FROM "
                                            "auth.login_source_attempts WHERE ") +
                                    where);
    };
    for (int i = 10; i < 27; ++i)
        REQUIRE(db->mark_source_known("alice", "k" + std::to_string(i), hash).has_value());
    CHECK(sources("known_at IS NOT NULL") ==
          "k11,k12,k13,k14,k15,k16,k17,k18,k19,k20,k21,k22,k23,k24,k25,k26");
    for (int i = 0; i < 8; ++i) {
        REQUIRE(db->clear_failed_logins("alice").has_value()); // keep the account open
        REQUIRE(db->reserve_password_attempt("alice", "u" + std::to_string(i), {5, 5, 900})
                    ->reserved);
    }
    CHECK(sources("known_at IS NULL") == "u3,u4,u5,u6,u7");
}

TEST_CASE_METHOD(LockoutFixture, "both counters restart once their window has passed",
                 "[pg][auth][lockout][source]") {
    for (int i = 0; i < 2; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy)->reserved);
    scalar(db.dsn(), "UPDATE auth.login_source_attempts SET last_attempt_at = now() - "
                     "interval '901 seconds'");
    scalar(db.dsn(), "UPDATE auth.users SET failed_login_window_started_at = now() - "
                     "interval '901 seconds' WHERE username = 'alice'");
    auto r = db->reserve_password_attempt("alice", "A", kPolicy);
    REQUIRE((r && r->reserved));
    CHECK(r->failed_count == 1);
    CHECK(r->account_count == 1);
}

TEST_CASE_METHOD(LockoutFixture,
                 "the account window runs from the first counted attempt, not the latest",
                 "[pg][auth][lockout][source]") {
    const auto age_window = [&](int secs) {
        scalar(db.dsn(), "UPDATE auth.users SET failed_login_window_started_at = "
                         "failed_login_window_started_at - interval '" +
                             std::to_string(secs) + " seconds' WHERE username = 'alice'");
    };
    REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy)->account_count == 1);
    age_window(450);
    const auto start = scalar(db.dsn(), "SELECT failed_login_window_started_at::text FROM "
                                        "auth.users WHERE username = 'alice'");
    CHECK(db->reserve_password_attempt("alice", "B", kPolicy)->account_count == 2);
    CHECK(scalar(db.dsn(), "SELECT failed_login_window_started_at::text FROM auth.users "
                           "WHERE username = 'alice'") == start);
    // No quiet gap, but the first attempt is now more than a window old.
    age_window(451);
    CHECK(db->reserve_password_attempt("alice", "C", kPolicy)->account_count == 1);
}

TEST_CASE_METHOD(LockoutFixture, "a count with no window start ages from its last attempt",
                 "[pg][auth][lockout][source]") {
    scalar(db.dsn(), "UPDATE auth.users SET failed_login_count = 3, last_failed_login_at = now(), "
                     "failed_login_window_started_at = NULL WHERE username = 'alice'");
    CHECK(db->reserve_password_attempt("alice", "A", kPolicy)->account_count == 4);
    scalar(db.dsn(), "UPDATE auth.users SET last_failed_login_at = now() - interval '901 seconds', "
                     "failed_login_window_started_at = NULL WHERE username = 'alice'");
    CHECK(db->reserve_password_attempt("alice", "B", kPolicy)->account_count == 1);
}

TEST_CASE_METHOD(LockoutFixture,
                 "an attempt deletes the account's rows older than 30 days, keeping locked ones",
                 "[pg][auth][lockout][source]") {
    for (const char* source : {"stale", "stale-locked", "fresh"})
        REQUIRE(db->reserve_password_attempt("alice", source, kPolicy)->reserved);
    REQUIRE(db->mark_source_known("alice", "stale-known", hash).has_value());
    REQUIRE(db->mark_source_known("alice", "me", hash).has_value());
    const auto age = [&] {
        scalar(db.dsn(), "UPDATE auth.login_source_attempts SET "
                         "last_attempt_at = now() - interval '31 days', "
                         "known_at = known_at - interval '31 days' WHERE source <> 'fresh'");
        scalar(db.dsn(), "UPDATE auth.login_source_attempts SET "
                         "locked_until = now() + interval '1 hour' WHERE source = 'stale-locked'");
    };
    const auto sources = [&] {
        return scalar(db.dsn(), "SELECT string_agg(source, ',' ORDER BY source) "
                                "FROM auth.login_source_attempts");
    };
    age();
    REQUIRE(db->reserve_password_attempt("alice", "me", kPolicy)->reserved);
    CHECK(sources() == "fresh,me,stale-locked");
    // The attempting source's own expired recognition is cleared with it.
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts "
                           "WHERE known_at IS NOT NULL") == "0");
    // A refused attempt deletes too.
    age();
    CHECK_FALSE(db->reserve_password_attempt("alice", "stale-locked", kPolicy)->reserved);
    CHECK(sources() == "fresh,stale-locked");
}

TEST_CASE_METHOD(LockoutFixture,
                 "a success gives back only its own source's attempts; a fault gives back one",
                 "[pg][auth][lockout][source]") {
    for (int i = 0; i < 2; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "attacker", kPolicy).has_value());
    REQUIRE(db->reserve_password_attempt("alice", "owner", kPolicy).has_value());
    auto mine = db->reserve_password_attempt("alice", "owner", kPolicy);
    REQUIRE(mine->failed_count == 2);
    REQUIRE(db->refund_password_attempt("alice", "owner", mine->failed_count, kPolicy));
    CHECK(db->lockout_status("alice")->failed_count == 2); // the attacker's
    CHECK(scalar(db.dsn(), "SELECT failed_count FROM auth.login_source_attempts "
                           "WHERE source = 'attacker'") == "2");
    // A refund larger than the source holds takes only what the source held from the account.
    REQUIRE(db->reserve_password_attempt("alice", "owner", kPolicy).has_value());
    REQUIRE(db->refund_password_attempt("alice", "owner", 3, kPolicy));
    CHECK(db->lockout_status("alice")->failed_count == 2);
    // Exactly one, from both.
    REQUIRE(db->refund_password_attempt("alice", "attacker", 1, kPolicy));
    CHECK(db->lockout_status("alice")->failed_count == 1);
    CHECK(scalar(db.dsn(), "SELECT failed_count FROM auth.login_source_attempts "
                           "WHERE source = 'attacker'") == "1");
}

TEST_CASE_METHOD(LockoutFixture, "a refund reports the locks still standing under a lowered "
                                 "threshold",
                 "[pg][auth][lockout][source]") {
    for (int i = 0; i < 2; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy).has_value());
    const AuthDB::PasswordLockoutPolicy lowered{1, 1, 900};
    auto armed = db->reserve_password_attempt("alice", "A", lowered);
    REQUIRE((armed && armed->source_armed && armed->account_armed));
    auto standing = db->refund_password_attempt("alice", "A", 1, lowered);
    REQUIRE(standing.has_value());
    CHECK(standing->source_locked);
    CHECK(standing->account_locked);
}

TEST_CASE_METHOD(LockoutFixture,
                 "rows stay bounded at the account threshold plus the recognised cap; an unknown "
                 "name writes nothing",
                 "[pg][auth][lockout][source]") {
    const AuthDB::PasswordLockoutPolicy wide{5, 10'000, 900};
    const AuthDB::PasswordLockoutPolicy small{5, 20, 900};
    for (int i = 0; i < 20; ++i)
        REQUIRE(db->mark_source_known("alice", "k" + std::to_string(i), hash).has_value());
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts "
                           "WHERE known_at IS NOT NULL") == "16");
    for (int i = 0; i < 100; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "u" + std::to_string(i), wide).has_value());
    // Under a smaller account threshold the excess goes, at most 64 rows per attempt.
    REQUIRE(db->clear_failed_logins("alice").has_value());
    scalar(db.dsn(), "UPDATE auth.users SET failed_login_count = 0 WHERE username = 'alice'");
    for (int i = 0; i < 1000; ++i) {
        if (i % 10 == 0)
            REQUIRE(db->clear_failed_logins("alice").has_value()); // keep the account open
        REQUIRE(db->reserve_password_attempt("alice", "v" + std::to_string(i), small)->reserved);
    }
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts "
                           "WHERE known_at IS NULL") == "20");
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts") == "36");
    CHECK(scalar(db.dsn(), "SELECT count(*) FROM auth.login_source_attempts "
                           "WHERE source = 'v999'") == "1");

    const auto before = source_rows(db.dsn());
    auto ghost = db->reserve_password_attempt("nobody", "A", kPolicy);
    REQUIRE(ghost.has_value());
    CHECK(ghost->reserved);
    CHECK(ghost->failed_count == 0);
    CHECK(db->mark_source_known("nobody", "A", hash).has_value());
    CHECK(source_rows(db.dsn()) == before);
}

TEST_CASE_METHOD(LockoutFixture,
                 "concurrent bursts never verify more than the source threshold per source or the "
                 "account threshold in all",
                 "[pg][auth][lockout][source][concurrency]") {
    constexpr AuthDB::PasswordLockoutPolicy policy{3, 8, 900};
    constexpr int kThreads = 40;
    std::atomic<int> total{0};
    std::atomic<int> per_source[5]{};
    // A second pool and AuthDB on the same database stand for a second replica.
    yuzu::server::pg::PgPool pool2{
        yuzu::server::pg::PgPool::Options{.conninfo = db.dsn(), .size = 4}};
    yuzu::test::TempDir keys2; // a codec registers a secret column once: the second needs its own
    yuzu::server::FileKeyProvider provider2{keys2.path};
    yuzu::server::pg::SecretCodec codec2{provider2};
    AuthDB replica{pool2, codec2, 0};
    REQUIRE(replica.is_open());
    {
        std::vector<yuzu::test::JoiningThread> ts;
        for (int i = 0; i < kThreads; ++i)
            ts.emplace_back([&, i] {
                const int source = i % 5;
                AuthDB& store = i % 2 == 0 ? *db : replica;
                for (int attempt = 0; attempt < 50; ++attempt) {
                    auto r = store.reserve_password_attempt("alice", std::to_string(source), policy);
                    if (!r)
                        continue; // pool or row-lock wait: nothing was counted
                    if (r->reserved) {
                        ++total;
                        ++per_source[source];
                    }
                    return;
                }
            });
    }
    CHECK(total.load() == policy.account_threshold);
    for (const auto& n : per_source)
        CHECK(n.load() <= policy.source_threshold);
}

TEST_CASE_METHOD(LockoutFixture, "every clearing path reaches the source rows",
                 "[pg][auth][lockout][source]") {
    auto seed = [&] {
        for (int i = 0; i < 3; ++i)
            REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy).has_value());
        REQUIRE(db->mark_source_known("alice", "home", hash).has_value());
    };
    const std::string kLocked = "SELECT count(*) FROM auth.login_source_attempts "
                                "WHERE failed_count > 0 OR locked_until IS NOT NULL";
    const std::string kRows = "SELECT count(*) FROM auth.login_source_attempts";
    const std::string kKnown = "SELECT count(*) FROM auth.login_source_attempts "
                               "WHERE known_at IS NOT NULL";
    seed();
    REQUIRE(db->clear_account_lockouts("alice").has_value()); // admin unlock
    CHECK(scalar(db.dsn(), kLocked) == "0");
    CHECK(scalar(db.dsn(), kKnown) == "1");
    seed();
    REQUIRE(db->clear_failed_logins("alice").has_value());
    CHECK(scalar(db.dsn(), kLocked) == "0");
    seed();
    REQUIRE(db->remove_user("alice").has_value()); // soft delete
    CHECK(scalar(db.dsn(), kRows) == "0");
    REQUIRE(db->reactivate_user("alice").has_value());
    seed();
    REQUIRE(db->reactivate_user("alice").has_value());
    CHECK(scalar(db.dsn(), kRows) == "0");
}

TEST_CASE_METHOD(LockoutFixture,
                 "every source-row write waits for the account's row lock and changes nothing "
                 "without it",
                 "[pg][auth][lockout][source][fail-closed]") {
    for (int i = 0; i < 2; ++i)
        REQUIRE(db->reserve_password_attempt("alice", "A", kPolicy).has_value());
    const auto before = source_rows(db.dsn());
    yuzu::server::pg::PgConn holder{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::PgResult{PQexec(holder.get(), "BEGIN")}.ok());
    REQUIRE(yuzu::server::pg::PgResult{
        PQexec(holder.get(), "SELECT 1 FROM auth.users WHERE username = 'alice' FOR UPDATE")}
                .ok());

    auto rsv = db->reserve_password_attempt("alice", "B", kPolicy);
    REQUIRE_FALSE(rsv.has_value());
    CHECK(rsv.error() == AuthDBError::RowLockTimeout);
    auto rfd = db->refund_password_attempt("alice", "A", 1, kPolicy);
    REQUIRE_FALSE(rfd.has_value());
    CHECK(rfd.error() == AuthDBError::RowLockTimeout);
    CHECK_FALSE(db->mark_source_known("alice", "A", hash).has_value());
    CHECK_FALSE(db->clear_account_lockouts("alice").has_value());
    CHECK_FALSE(db->clear_failed_logins("alice").has_value());
    CHECK_FALSE(db->reactivate_user("alice").has_value());
    CHECK(source_rows(db.dsn()) == before);
    REQUIRE(yuzu::server::pg::PgResult{PQexec(holder.get(), "ROLLBACK")}.ok());
}

TEST_CASE_METHOD(LockoutFixture, "a failing source table fails the reservation closed and counts "
                                 "nothing",
                 "[pg][auth][lockout][source][fail-closed]") {
    scalar(db.dsn(), "ALTER TABLE auth.login_source_attempts RENAME TO gone");
    auto r = db->reserve_password_attempt("alice", "A", kPolicy);
    REQUIRE_FALSE(r.has_value());
    CHECK(scalar(db.dsn(), "SELECT failed_login_count FROM auth.users "
                           "WHERE username = 'alice'") == "0");
}

TEST_CASE("the account threshold must not be below the source threshold",
          "[auth][lockout][source][config]") {
    CHECK_FALSE(account_lockout_config_error(5, 100).has_value());
    CHECK_FALSE(account_lockout_config_error(5, 5).has_value());
    CHECK_FALSE(account_lockout_config_error(0, 0).has_value()); // lockout off
    CHECK(account_lockout_config_error(5, 4).has_value());
    CHECK(account_lockout_config_error(5, 0).has_value());
}

TEST_CASE_METHOD(LockoutFixture, "the reservation refuses a policy it cannot enforce",
                 "[pg][auth][lockout][source]") {
    CHECK_FALSE(db->reserve_password_attempt("alice", "A", {5, 4, 900}).has_value());
    CHECK_FALSE(db->reserve_password_attempt("alice", "A", {0, 100, 900}).has_value());
    CHECK_FALSE(db->reserve_password_attempt("alice", "A", {5, 100, 0}).has_value());
    CHECK_FALSE(db->reserve_password_attempt("alice", "", {5, 100, 900}).has_value());
}

TEST_CASE_METHOD(LockoutFixture, "fresh user is not locked", "[pg][auth][lockout]") {
    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);
    CHECK(st->failed_count == 0);
}

TEST_CASE_METHOD(LockoutFixture, "failures below threshold do not lock", "[pg][auth][lockout]") {
    const int threshold = 5;
    for (int i = 1; i < threshold; ++i) {
        auto rec = db->record_failed_login("alice", threshold, 900);
        REQUIRE(rec.has_value());
        CHECK(rec->failed_count == i);
        CHECK_FALSE(rec->locked);
        CHECK_FALSE(rec->just_locked);
    }
    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);
    CHECK(st->failed_count == threshold - 1);
}

TEST_CASE_METHOD(LockoutFixture, "threshold-th failure locks exactly once", "[pg][auth][lockout]") {
    const int threshold = 3;
    db->record_failed_login("alice", threshold, 900);
    db->record_failed_login("alice", threshold, 900);
    auto crossing = db->record_failed_login("alice", threshold, 900);
    REQUIRE(crossing.has_value());
    CHECK(crossing->failed_count == threshold);
    CHECK(crossing->locked);
    CHECK(crossing->just_locked);          // the one audit-worthy edge
    CHECK_FALSE(crossing->locked_until.empty());

    // A further failure (e.g. via the pre-check fail-open path) keeps the
    // account locked but must NOT re-fire the just_locked edge — otherwise
    // every blocked attempt would spam the audit log.
    auto again = db->record_failed_login("alice", threshold, 900);
    REQUIRE(again.has_value());
    CHECK(again->locked);
    CHECK_FALSE(again->just_locked);

    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(st->locked);
}

TEST_CASE_METHOD(LockoutFixture, "clear resets lockout state", "[pg][auth][lockout]") {
    const int threshold = 2;
    db->record_failed_login("alice", threshold, 900);
    auto locked = db->record_failed_login("alice", threshold, 900);
    REQUIRE(locked.has_value());
    REQUIRE(locked->locked);

    REQUIRE(db->clear_failed_logins("alice").has_value());

    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);
    CHECK(st->failed_count == 0);
}

TEST_CASE_METHOD(LockoutFixture, "threshold <= 0 disables recording", "[pg][auth][lockout]") {
    auto rec = db->record_failed_login("alice", /*threshold=*/0, 900);
    REQUIRE(rec.has_value());
    CHECK(rec->failed_count == 0);
    CHECK_FALSE(rec->locked);
    // The column must be untouched — a disabled feature records nothing.
    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(st->failed_count == 0);
}

TEST_CASE_METHOD(LockoutFixture, "non-existent user never creates a row", "[pg][auth][lockout]") {
    // Anti-enumeration + no storage growth: spraying random usernames must
    // not lock (or create) an account that does not exist.
    auto rec = db->record_failed_login("ghost", 5, 900);
    REQUIRE(rec.has_value());
    CHECK(rec->failed_count == 0);
    CHECK_FALSE(rec->locked);

    auto st = db->lockout_status("ghost");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);
    CHECK(st->failed_count == 0);
}

TEST_CASE_METHOD(LockoutFixture, "malformed username is rejected", "[pg][auth][lockout]") {
    // A ':' is config-injection-reserved and rejected by is_valid_username,
    // so all three methods surface InvalidUsername rather than silently
    // touching a divergent row.
    const std::string bad = "alice:admin";
    CHECK_FALSE(db->lockout_status(bad).has_value());
    CHECK_FALSE(db->record_failed_login(bad, 5, 900).has_value());
    CHECK_FALSE(db->clear_failed_logins(bad).has_value());
}

TEST_CASE_METHOD(LockoutFixture, "expired window unlocks and grants a fresh budget",
                 "[pg][auth][lockout]") {
    const int threshold = 2;
    // Lock with a 1-second window.
    db->record_failed_login("alice", threshold, 1);
    auto locked = db->record_failed_login("alice", threshold, 1);
    REQUIRE(locked.has_value());
    REQUIRE(locked->locked);

    // Lapse the window by rewinding the stored deadline in SQL. locked_until is
    // authored and compared with Postgres now() (auth_db.cpp record_failed_login /
    // lockout_status), so the test cannot shift it from the C++ side; rewinding the
    // row leaves the PG clock as the only author of the comparison and avoids
    // sleeping out the window. No production change.
    {
        auto lease = db.pool().acquire();
        REQUIRE(lease);
        // The WHERE clause is the authored-width check the old 3.5 s sleep gave for free:
        // the 1 s window must still be open (> now()) and no wider than 3 s, so a window
        // authored in the wrong unit (minutes, hours) matches no row and fails here.
        auto res = yuzu::server::pg::exec_params(
            lease.get(),
            "UPDATE auth.users SET locked_until = now() - interval '1 second' "
            "WHERE username = 'alice' AND locked_until > now() "
            "AND locked_until <= now() + interval '3 seconds' RETURNING 1",
            std::vector<std::string>{});
        REQUIRE(res.ok());
        REQUIRE(PQntuples(res.get()) == 1);
    }

    // The lock auto-expires — no background job needed.
    auto st = db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);

    // The next failure starts a FRESH cycle: the counter resets to 1 and the
    // account is not immediately re-locked (the waited-out user got their
    // attempt budget back).
    auto fresh = db->record_failed_login("alice", threshold, 1);
    REQUIRE(fresh.has_value());
    CHECK(fresh->failed_count == 1);
    CHECK_FALSE(fresh->locked);
    CHECK_FALSE(fresh->just_locked);
}
