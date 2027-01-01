// AuthDB (Postgres) tests — born-on-PG `auth` schema (ADR-0006 server
// substrate migration). Covers user CRUD + role, account lockout, break-glass
// arming, JIT elevation eligibility, provisioning_source / identity_source
// (SSO), enrollment tokens, recovery codes, the MFA enroll -> verify round
// trip THROUGH the real `pg::SecretCodec`, fresh-start admin seeding, and —
// the ★ security-critical deliverable — the three MFA fail-closed cases: a
// decrypt failure on an ENROLLED secret must surface `SecretUnavailable`,
// NEVER read as "not enrolled" (mfa_status) or "code didn't match"
// (mfa_verify_login_code); a decrypt failure on a PROVISIONAL secret must
// refuse to mint a fresh one (mfa_init_enrollment) and must refuse to accept
// any code against it (mfa_verify_enrollment).
//
// PG-gated: skips when YUZU_TEST_POSTGRES_DSN is unset, fails when it is set
// but broken (test_helpers.hpp skip-vs-fail contract). Store-behaviour tests
// use the pre-migrated PgTestTemplate variant (docs/postgres-store-playbook.md
// step 7) — the template runs a throwaway SecretCodec::init() + AuthDB
// construction once, then resets `secrets.kek_meta` to empty so every clone
// starts fresh and mints its OWN KEK against its OWN keys dir (mirrors
// test_secret_codec.cpp's `secrets_tpl`).

#include "acquire_retry.hpp"
#include "key_provider.hpp"
#include "mfa_factor_state.hpp" // judge_local_mfa_binding: a stale proof must not re-match (#6079)
#include "mfa_binding_gauge.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"
#include "session_store.hpp"
#include "totp.hpp"

#include <yuzu/server/auth_types.hpp>
#include <yuzu/server/auth_db.hpp>

#include "../test_helpers.hpp"
#include "test_auth_db_pg_helper.hpp" // wait_for_pg_lock_waiter

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using yuzu::server::AuthDB;
using yuzu::server::AuthDBError;
using yuzu::server::FileKeyProvider;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using yuzu::server::pg::SecretCodec;

namespace {

PgConn connect(const std::string& dsn) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    return conn;
}

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp).
yuzu::test::PgTestTemplate auth_db_tpl{"authdb", [](const std::string& dsn) {
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgConn conn{PQconnectdb(dsn.c_str())};
    if (PQstatus(conn.get()) != CONNECTION_OK)
        throw std::runtime_error("authdb template: connect failed");
    if (!codec.init(conn.get()).has_value())
        throw std::runtime_error("authdb template: secret codec init failed");
    PgResult reset{PQexec(conn.get(), "DELETE FROM secrets.kek_meta")};
    if (!reset.ok())
        throw std::runtime_error("authdb template: kek_meta reset failed");

    PgPool pool{{.conninfo = dsn, .size = 1}};
    AuthDB db{pool, codec};
    if (!db.is_open())
        throw std::runtime_error("authdb template: store failed to migrate");
}};

// Corrupts a user's stored `mfa_totp_secret` envelope in place with garbage
// bytes that cannot possibly decrypt (wrong length + no valid GCM tag) —
// simulates tamper / a wrong-KEK-version blob without needing a second KEK.
void corrupt_secret(PGconn* conn, const std::string& username) {
    const char* values[] = {username.c_str()};
    PgResult res{PQexecParams(
        conn,
        "UPDATE auth.users SET mfa_totp_secret = decode('deadbeefcafebabe0011223344','hex') "
        "WHERE username = $1",
        1, nullptr, values, nullptr, nullptr, 0)};
    REQUIRE(res.ok());
}

// NULL the secret while LEAVING `mfa_enrolled_at` set — the row state the
// 2026-07-25 review reproduced against live PG (HIGH #1). Distinct from
// corrupt_secret above: there the blob is present but undecryptable; here the
// column is absent entirely, which took a different (and, until the fix, a
// silently-wrong) branch in mfa_verify_login_code.
void null_secret_keep_enrolled(PGconn* conn, const std::string& username) {
    const char* values[] = {username.c_str()};
    PgResult res{PQexecParams(conn,
                              "UPDATE auth.users SET mfa_totp_secret = NULL WHERE username = $1",
                              1, nullptr, values, nullptr, nullptr, 0)};
    REQUIRE(res.ok());
}

std::string read_secret_hex(PGconn* conn, const std::string& username) {
    const char* values[] = {username.c_str()};
    PgResult res{PQexecParams(conn, "SELECT encode(mfa_totp_secret,'hex') FROM auth.users WHERE username = $1",
                              1, nullptr, values, nullptr, nullptr, 0)};
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(res.get()) == 1);
    if (PQgetisnull(res.get(), 0, 0))
        return {};
    return PQgetvalue(res.get(), 0, 0);
}

struct Harness {
    yuzu::test::TempDir keys;
    FileKeyProvider provider;
    SecretCodec codec;
    PgConn conn;
    PgPool pool;
    AuthDB db;

    // The background provisional-MFA reaper is OFF (`cleanup_interval_secs` 0), as in the shared
    // yuzu::test::AuthDbPg fixture: no case here waits on its 60 s cadence, and with it on every
    // destructor waited out the reaper's 1 s sleep step to join it - about 1 s per case. The
    // production two-argument constructor (reaper on) is exercised by "AuthDB constructs,
    // migrates, and opens" below.
    explicit Harness(const std::string& dsn)
        : provider(keys.path), codec(provider), conn(connect(dsn)),
          pool(PgPool::Options{.conninfo = dsn, .size = 4}),
          db(pool, codec, /*cleanup_interval_secs=*/0) {
        REQUIRE(codec.init(conn.get()).has_value());
        REQUIRE(pool.valid());
        REQUIRE(db.is_open());
    }
};

} // namespace

// #2396: StoreBusy (the bounded acquire-retry exhausted → transient pool
// outage) MUST classify as store-unavailable, so every existing
// is_store_unavailable()-gated 503 site keeps failing CLOSED on a pool blip.
// This is the load-bearing mapping — a regression here would let a transient
// acquire outage fall through to a wrong-code 401 (burning a lockout attempt)
// or, on the MFA read, a password-only minted session. No PG needed — a pure
// header contract, so it runs on every leg.
TEST_CASE("is_store_unavailable classifies StoreBusy as unavailable (#2396)",
          "[auth_db][degrade]") {
    using yuzu::server::AuthDBError;
    using yuzu::server::is_store_unavailable;
    CHECK(is_store_unavailable(AuthDBError::StoreBusy));
    // Regression guard on the rest of the store-unavailable set...
    CHECK(is_store_unavailable(AuthDBError::QueryFailed));
    CHECK(is_store_unavailable(AuthDBError::WriteFailed));
    CHECK(is_store_unavailable(AuthDBError::SecretUnavailable));
    // #6995: a CSPRNG fault keeps its fail-closed 503 mapping. Dropping it from the
    // helper would turn an MFA enrolment/regeneration entropy fault into a 500 or a
    // "code rejected" response.
    CHECK(is_store_unavailable(AuthDBError::EntropyUnavailable));
    // #6995: the two named predicates split that set. Entropy is the one value that is
    // fail-closed (is_store_unavailable) but NOT a store fault, so a site that counts store
    // outages cannot misattribute it.
    CHECK(yuzu::server::is_entropy_failure(AuthDBError::EntropyUnavailable));
    CHECK_FALSE(yuzu::server::is_store_fault(AuthDBError::EntropyUnavailable));
    for (const auto e : {AuthDBError::StoreBusy, AuthDBError::QueryFailed, AuthDBError::WriteFailed,
                         AuthDBError::SecretUnavailable}) {
        CHECK(yuzu::server::is_store_fault(e));
        CHECK_FALSE(yuzu::server::is_entropy_failure(e));
    }
    // ...and that genuine business outcomes stay OUT of it (never a 503).
    CHECK_FALSE(is_store_unavailable(AuthDBError::UserNotFound));
    CHECK_FALSE(is_store_unavailable(AuthDBError::InvalidCredentials));
    CHECK_FALSE(is_store_unavailable(AuthDBError::InvalidUsername));
}

// #2396 (adv-review CDX-P1-02 / K7): a saturated-pool test can prove fail-closed
// EXHAUSTION but not that a transient empty acquire actually rides out to a
// SUCCESS within the same call — the feature's primary recovery behaviour. The
// retry loop is factored into detail::acquire_with_bounded_retry precisely so
// that property is deterministically testable (no live pool, no timing). A
// move-only truthy-on-success stand-in for pg::PgPool::Lease drives it.
namespace {
struct FakeLease {
    bool ok{false};
    FakeLease() = default;
    explicit FakeLease(bool o) : ok(o) {}
    FakeLease(FakeLease&&) = default;
    FakeLease& operator=(FakeLease&&) = default;
    FakeLease(const FakeLease&) = delete;
    FakeLease& operator=(const FakeLease&) = delete;
    explicit operator bool() const { return ok; }
};
} // namespace

TEST_CASE("acquire_with_bounded_retry rides a transient empty acquire out to success (#2396)",
          "[auth_db][degrade]") {
    using yuzu::server::detail::acquire_with_bounded_retry;

    // (a) THE property CDX-P1-02 wanted pinned: first two acquires come back
    // empty, the third succeeds -> the loop returns success within one call,
    // having retried exactly twice with a backoff before each retry.
    int calls = 0, sleeps = 0;
    auto v = acquire_with_bounded_retry(
        2, [&](bool) { ++calls; return FakeLease(calls >= 3); }, [&] { ++sleeps; });
    CHECK(bool(v));
    CHECK(calls == 3); // 1 first attempt + 2 retries
    CHECK(sleeps == 2);

    // (b) sustained outage: every acquire empty -> exhausted, returns empty,
    // BOUNDED at 1 + retries attempts (never a hang, never unbounded).
    calls = 0, sleeps = 0;
    auto v2 = acquire_with_bounded_retry(
        2, [&](bool) { ++calls; return FakeLease(false); }, [&] { ++sleeps; });
    CHECK_FALSE(bool(v2));
    CHECK(calls == 3);
    CHECK(sleeps == 2);

    // (c) healthy: first acquire succeeds -> no retry, no backoff (zero added
    // latency on the normal path).
    calls = 0, sleeps = 0;
    auto v3 = acquire_with_bounded_retry(
        2, [&](bool) { ++calls; return FakeLease(true); }, [&] { ++sleeps; });
    CHECK(bool(v3));
    CHECK(calls == 1);
    CHECK(sleeps == 0);

    // (d) retries == 0 (the lockout reserve/refund acquires' policy): a single un-retried
    // attempt, empty stays empty, no backoff.
    calls = 0, sleeps = 0;
    auto v4 = acquire_with_bounded_retry(
        0, [&](bool) { ++calls; return FakeLease(false); }, [&] { ++sleeps; });
    CHECK_FALSE(bool(v4));
    CHECK(calls == 1);
    CHECK(sleeps == 0);
}

#ifdef YUZU_TEST_ENABLE_PG

// ── construction ───────────────────────────────────────────────────────────

TEST_CASE("AuthDB constructs, migrates, and opens", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    // The PRODUCTION two-argument constructor, reaper thread on (60 s): the one case here that
    // builds it, so its construction, and the join of its reaper on destruction, stay covered.
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgConn conn = connect(db.dsn());
    PgPool pool{PgPool::Options{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AuthDB adb(pool, codec);
    REQUIRE(codec.init(conn.get()).has_value());
    CHECK(adb.is_ready());
    CHECK(adb.is_open());
}

TEST_CASE("AuthDB reports !is_open on a migration failure", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult s{PQexec(conn.get(), "CREATE SCHEMA auth")};
        REQUIRE(s.ok());
        PgResult t{PQexec(conn.get(), "CREATE TABLE auth.users (bogus int)")};
        REQUIRE(t.ok());
    }
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(codec.init(conn.get()).has_value());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    AuthDB authdb{pool, codec};
    CHECK_FALSE(authdb.is_open()); // fail-closed (ADR-0012 §1)
}

// ── user CRUD + role ──────────────────────────────────────────────────────

TEST_CASE("AuthDB user CRUD + role", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    SECTION("upsert + get + list + exists") {
        REQUIRE(h.db.upsert_user("alice", "hash1", "salt1", yuzu::server::auth::Role::user).has_value());
        CHECK(h.db.user_exists("alice").value());
        CHECK_FALSE(h.db.user_exists("nobody").value());

        auto entry = h.db.get_user("alice");
        REQUIRE(entry.has_value());
        CHECK(entry->username == "alice");
        CHECK(entry->role == yuzu::server::auth::Role::user);
        CHECK(entry->hash_hex == "hash1");
        CHECK(entry->salt_hex == "salt1");
        CHECK(entry->identity_source == "local");

        auto users = h.db.list_users();
        REQUIRE(users.has_value());
        REQUIRE(users->size() == 1);
        CHECK((*users)[0].username == "alice");
    }

    SECTION("duplicate upsert is rejected, never overwrites") {
        REQUIRE(h.db.upsert_user("bob", "hashA", "saltA", yuzu::server::auth::Role::user).has_value());
        auto dup = h.db.upsert_user("bob", "hashB", "saltB", yuzu::server::auth::Role::admin);
        REQUIRE_FALSE(dup.has_value());
        CHECK(dup.error() == AuthDBError::UserAlreadyExists);
        auto entry = h.db.get_user("bob");
        REQUIRE(entry.has_value());
        CHECK(entry->hash_hex == "hashA"); // unchanged
    }

    SECTION("update_role never touches credentials") {
        REQUIRE(h.db.upsert_user("carol", "hashC", "saltC", yuzu::server::auth::Role::user).has_value());
        REQUIRE(h.db.update_role("carol", yuzu::server::auth::Role::admin).has_value());
        auto entry = h.db.get_user("carol");
        REQUIRE(entry.has_value());
        CHECK(entry->role == yuzu::server::auth::Role::admin);
        CHECK(entry->hash_hex == "hashC");
        auto missing = h.db.update_role("nope", yuzu::server::auth::Role::admin);
        REQUIRE_FALSE(missing.has_value());
        CHECK(missing.error() == AuthDBError::UserNotFound);
    }

    SECTION("remove_user soft-deletes; reactivate_user clears lockout state") {
        REQUIRE(h.db.upsert_user("dave", "hashD", "saltD", yuzu::server::auth::Role::user).has_value());
        auto removed = h.db.remove_user("dave");
        REQUIRE(removed.has_value());
        CHECK(*removed == true);
        CHECK_FALSE(h.db.user_exists("dave").value()); // is_active filter
        auto again = h.db.remove_user("dave");
        REQUIRE(again.has_value());
        CHECK(*again == false); // already inactive — not a re-removal

        REQUIRE(h.db.reactivate_user("dave").has_value());
        CHECK(h.db.user_exists("dave").value());

        auto missing = h.db.reactivate_user("ghost");
        REQUIRE_FALSE(missing.has_value());
        CHECK(missing.error() == AuthDBError::UserNotFound);
    }

    SECTION("list_users_including_inactive surfaces the is_active flag") {
        REQUIRE(h.db.upsert_user("erin", "h", "s", yuzu::server::auth::Role::user).has_value());
        REQUIRE(h.db.remove_user("erin").has_value());
        auto all = h.db.list_users_including_inactive();
        REQUIRE(all.has_value());
        REQUIRE(all->size() == 1);
        CHECK((*all)[0].username == "erin");
        CHECK_FALSE((*all)[0].is_active);
    }
}

// AuthDB has NO credential-write method (#5342 Gate 8): an existing row's
// password_hash is written only by CredentialChangeOwner, in one transaction
// with the account's sessions, provisional MFA, lockout and audit row(s) —
// covered in test_auth_password.cpp / test_rest_password_routes.cpp.

TEST_CASE("AuthDB::recheck_role_locked hands the current password_hash to the callback (#5274)",
          "[pg][auth_db][password]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("rr", "h0", "s0", yuzu::server::auth::Role::admin).has_value());
    std::string seen_hash;
    yuzu::server::auth::Role seen_role = yuzu::server::auth::Role::user;
    REQUIRE(h.db.recheck_role_locked(
                    "rr",
                    [&](yuzu::server::auth::Role r, const std::string& hh, std::int64_t) {
                        seen_role = r;
                        seen_hash = hh;
                    })
                .has_value());
    CHECK(seen_role == yuzu::server::auth::Role::admin);
    CHECK(seen_hash == "h0");
    // A committed credential change (a plain UPDATE stands in for the owner's).
    PgResult upd{PQexec(h.conn.get(),
                        "UPDATE auth.users SET password_hash = 'h1', salt_hex = 's1' "
                        "WHERE username = 'rr'")};
    REQUIRE(upd.ok());
    REQUIRE(h.db.recheck_role_locked("rr", [&](yuzu::server::auth::Role, const std::string& hh,
                                               std::int64_t) { seen_hash = hh; })
                .has_value());
    CHECK(seen_hash == "h1");
}

// #5342 Gate 8 (F2): an enrolment bound to the credential the caller proved.
TEST_CASE("AuthDB::mfa_verify_enrollment binds to the proven credential (CredentialChanged)",
          "[pg][auth_db][password][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("bind", "h0", "s0", yuzu::server::auth::Role::user).has_value());
    auto init = h.db.mfa_init_enrollment("bind", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw.has_value());
    const auto code = yuzu::server::mfa::generate(
        std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()),
        yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));

    // The stored hash is no longer the one the caller proved → refused, not
    // enrolled, and graded as a business outcome (never a store fault).
    auto stale = h.db.mfa_verify_enrollment("bind", code, std::string("not-h0"));
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error() == AuthDBError::CredentialChanged);
    CHECK_FALSE(yuzu::server::is_store_unavailable(AuthDBError::CredentialChanged));
    CHECK_FALSE(h.db.mfa_status("bind")->enrolled);

    // The proven credential still stored → enrols.
    auto ok = h.db.mfa_verify_enrollment("bind", code, std::string("h0"));
    REQUIRE(ok.has_value());
    CHECK(ok->recovery_codes.size() == 10);
    CHECK(h.db.mfa_status("bind")->enrolled);
}

namespace {

std::string totp_for(const std::string& secret_b32) {
    auto raw = yuzu::server::mfa::base32_decode(secret_b32);
    REQUIRE(raw.has_value());
    return yuzu::server::mfa::generate(
        std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()),
        yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));
}

} // namespace

// #5342 Gate 8 (F4): the mint is anchored to the credential the caller proved.
TEST_CASE("AuthDB::mfa_init_enrollment binds to the proven credential (CredentialChanged)",
          "[pg][auth_db][password][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("ibind", "h0", "s0", yuzu::server::auth::Role::user).has_value());

    // A proven hash that is no longer the stored one → refused BEFORE any mint.
    auto stale = h.db.mfa_init_enrollment("ibind", "Yuzu", std::string("not-h0"));
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error() == AuthDBError::CredentialChanged);
    CHECK(read_secret_hex(h.conn.get(), "ibind").empty()); // mfa_totp_secret IS NULL

    // The proven credential still stored → mints.
    auto ok = h.db.mfa_init_enrollment("ibind", "Yuzu", std::string("h0"));
    REQUIRE(ok.has_value());
    CHECK_FALSE(read_secret_hex(h.conn.get(), "ibind").empty());

    // ...and a stale anchor also refuses the REUSE reveal of that secret.
    auto stale_reveal = h.db.mfa_init_enrollment("ibind", "Yuzu", std::string("not-h0"));
    REQUIRE_FALSE(stale_reveal.has_value());
    CHECK(stale_reveal.error() == AuthDBError::CredentialChanged);
}

// #5342 Gate 8 (F4): the guarded mint's `mfa_totp_secret IS NULL AND
// mfa_enrolled_at IS NULL` pair. A mint that read "no secret" and then queued on
// the row lock behind a writer that stored one must never overwrite it.
TEST_CASE("AuthDB::mfa_init_enrollment never overwrites a secret written while its mint waited",
          "[pg][auth_db][password][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("irace", "h0", "s0", yuzu::server::auth::Role::user).has_value());
    // A genuine encrypted blob for this row (SecretId AAD = this row's id),
    // then back to "no secret" so the racing init reads NULL.
    auto first = h.db.mfa_init_enrollment("irace", "Yuzu", std::nullopt);
    REQUIRE(first.has_value());
    const std::string blob = read_secret_hex(h.conn.get(), "irace");
    REQUIRE_FALSE(blob.empty());
    {
        PgResult n{PQexec(h.conn.get(),
                          "UPDATE auth.users SET mfa_totp_secret = NULL WHERE username = 'irace'")};
        REQUIRE(n.ok());
    }

    std::string writer_sql;
    SECTION("a concurrent init's provisional secret is re-revealed, not rotated") {
        writer_sql = "UPDATE auth.users SET mfa_totp_secret = decode('" + blob +
                     "','hex') WHERE username = 'irace'";
    }
    SECTION("a just-enrolled secret is MfaAlreadyEnrolled, not overwritten") {
        writer_sql = "UPDATE auth.users SET mfa_totp_secret = decode('" + blob +
                     "','hex'), mfa_enrolled_at = now() WHERE username = 'irace'";
    }
    const bool enrolled_case = writer_sql.find("mfa_enrolled_at") != std::string::npos;

    PgConn locker = connect(db.dsn());
    { PgResult b{PQexec(locker.get(), "BEGIN")}; REQUIRE(b.ok()); }
    { PgResult u{PQexec(locker.get(), writer_sql.c_str())}; REQUIRE(u.ok()); }
    std::optional<std::expected<AuthDB::MfaEnrollmentInit, AuthDBError>> racing;
    {
        std::jthread initer(
            [&] { racing = h.db.mfa_init_enrollment("irace", "Yuzu", std::nullopt); });
        const bool waited = yuzu::test::wait_for_pg_lock_waiter(
            db.dsn(), "%UPDATE auth.users SET mfa_totp_secret%");
        PgResult c{PQexec(locker.get(), "COMMIT")};
        CHECK(c.ok());
        CHECK(waited);
    } // jthread joins here
    REQUIRE(racing.has_value());
    CHECK(read_secret_hex(h.conn.get(), "irace") == blob); // never overwritten
    if (enrolled_case) {
        REQUIRE_FALSE(racing->has_value());
        CHECK(racing->error() == AuthDBError::MfaAlreadyEnrolled);
    } else {
        REQUIRE(racing->has_value());
        CHECK((*racing)->secret_base32 == first->secret_base32); // the stored secret, revealed
    }
}

TEST_CASE("AuthDB::mfa_verify_enrollment with no expected hash anchors to the hash read in the "
          "same call (Settings)",
          "[pg][auth_db][password][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    SECTION("a change BEFORE the call is honoured") {
        REQUIRE(h.db.upsert_user("sett", "h0", "s0", yuzu::server::auth::Role::user).has_value());
        auto init = h.db.mfa_init_enrollment("sett", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        // A committed credential change between init and verify (a plain UPDATE
        // stands in for the owner's) — the verify reads h1 and anchors to it.
        PgResult upd{PQexec(h.conn.get(),
                            "UPDATE auth.users SET password_hash = 'h1' WHERE username = 'sett'")};
        REQUIRE(upd.ok());
        auto ok = h.db.mfa_verify_enrollment("sett", totp_for(init->secret_base32), std::nullopt);
        REQUIRE(ok.has_value());
        CHECK(h.db.mfa_status("sett")->enrolled);
    }

    SECTION("a change DURING the call is CredentialChanged") {
        REQUIRE(h.db.upsert_user("sett2", "h0", "s0", yuzu::server::auth::Role::user).has_value());
        auto init = h.db.mfa_init_enrollment("sett2", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        const auto code = totp_for(init->secret_base32);

        // A second connection holds the row lock with an UNCOMMITTED credential
        // change; the verify reads the committed h0, then its guarded UPDATE
        // waits on the lock and re-evaluates against the committed h1.
        PgConn locker = connect(db.dsn());
        { PgResult b{PQexec(locker.get(), "BEGIN")}; REQUIRE(b.ok()); }
        {
            PgResult u{PQexec(locker.get(),
                              "UPDATE auth.users SET password_hash = 'h1' WHERE username = 'sett2'")};
            REQUIRE(u.ok());
        }
        std::optional<std::expected<AuthDB::MfaEnrolment, AuthDBError>> during;
        {
            std::jthread verifier(
                [&] { during = h.db.mfa_verify_enrollment("sett2", code, std::nullopt); });
            const bool waited = yuzu::test::wait_for_pg_lock_waiter(
                db.dsn(), "%UPDATE auth.users SET mfa_enrolled_at%");
            PgResult c{PQexec(locker.get(), "COMMIT")};
            CHECK(c.ok());
            CHECK(waited);
        } // jthread joins here
        REQUIRE(during.has_value());
        REQUIRE_FALSE(during->has_value());
        CHECK(during->error() == AuthDBError::CredentialChanged);
        CHECK_FALSE(h.db.mfa_status("sett2")->enrolled);
    }
}

// ── fresh-start admin seeding ─────────────────────────────────────────────

TEST_CASE("AuthDB::seed_admin_if_empty seeds once and no-ops thereafter", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    auto seeded = h.db.seed_admin_if_empty("admin", "roothash", "rootsalt");
    REQUIRE(seeded.has_value());
    CHECK(*seeded == true);
    auto entry = h.db.get_user("admin");
    REQUIRE(entry.has_value());
    CHECK(entry->role == yuzu::server::auth::Role::admin);

    // A second attempt (even with different creds) is a clean no-op — table
    // is no longer empty.
    auto again = h.db.seed_admin_if_empty("someoneelse", "x", "y");
    REQUIRE(again.has_value());
    CHECK(*again == false);
    CHECK_FALSE(h.db.user_exists("someoneelse").value());

    auto bad = h.db.seed_admin_if_empty("not a valid username!", "x", "y");
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == AuthDBError::InvalidUsername);
}

// ── account lockout ────────────────────────────────────────────────────────

TEST_CASE("AuthDB account lockout apply / clear / expiry", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("locky", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto status0 = h.db.lockout_status("locky");
    REQUIRE(status0.has_value());
    CHECK_FALSE(status0->locked);
    CHECK(status0->failed_count == 0);

    // Threshold 3: first two failures increment but don't lock.
    for (int i = 1; i <= 2; ++i) {
        auto rec = h.db.record_failed_login("locky", /*threshold=*/3, /*window_secs=*/3600);
        REQUIRE(rec.has_value());
        CHECK(rec->failed_count == i);
        CHECK_FALSE(rec->locked);
    }
    // Third failure crosses the threshold.
    auto rec3 = h.db.record_failed_login("locky", 3, 3600);
    REQUIRE(rec3.has_value());
    CHECK(rec3->failed_count == 3);
    CHECK(rec3->locked);
    CHECK(rec3->just_locked);
    CHECK_FALSE(rec3->locked_until.empty());

    auto status1 = h.db.lockout_status("locky");
    REQUIRE(status1.has_value());
    CHECK(status1->locked);

    REQUIRE(h.db.clear_failed_logins("locky").has_value());
    auto status2 = h.db.lockout_status("locky");
    REQUIRE(status2.has_value());
    CHECK_FALSE(status2->locked);
    CHECK(status2->failed_count == 0);

    // A lock that has already expired (negative window) resets the cycle
    // rather than staying stuck — same "expiry" contract as the SQLite era.
    auto expired_rec = h.db.record_failed_login("locky", 1, /*window_secs=*/-100);
    REQUIRE(expired_rec.has_value());
    // `now()` is transaction-stable in Postgres (one evaluation per
    // statement), so `locked_until = now() + (-100s)` and the RETURNING
    // check `locked_until > now()` use the SAME instant — a negative window
    // is therefore, correctly, NEVER "currently locked": the 1-strike
    // threshold crossing wrote a locked_until, but it is already in the
    // past the moment it lands.
    CHECK_FALSE(expired_rec->locked);
    CHECK_FALSE(expired_rec->locked_until.empty()); // locked_until WAS written (past-dated)
    auto rearm = h.db.record_failed_login("locky", 1, 3600);
    REQUIRE(rearm.has_value());
    CHECK(rearm->failed_count == 1); // cycle restarted, not accumulated

    // Anti-enumeration: a non-existent user reads as "not locked", not an error.
    auto nouser = h.db.lockout_status("ghost");
    REQUIRE(nouser.has_value());
    CHECK_FALSE(nouser->locked);
}

// ── break-glass arming ────────────────────────────────────────────────────

TEST_CASE("AuthDB break-glass arm / status / disarm", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("glass", "h", "s", yuzu::server::auth::Role::admin).has_value());

    auto status0 = h.db.break_glass_status("glass");
    REQUIRE(status0.has_value());
    CHECK_FALSE(status0->armed);

    auto armed = h.db.arm_break_glass("glass", 3600);
    REQUIRE(armed.has_value());
    CHECK(armed->armed);
    CHECK_FALSE(armed->armed_until.empty());

    auto status1 = h.db.break_glass_status("glass");
    REQUIRE(status1.has_value());
    CHECK(status1->armed);

    REQUIRE(h.db.disarm_break_glass("glass").has_value());
    auto status2 = h.db.break_glass_status("glass");
    REQUIRE(status2.has_value());
    CHECK_FALSE(status2->armed);

    auto missing = h.db.arm_break_glass("ghost", 3600);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == AuthDBError::UserNotFound);
}

// ── JIT elevation eligibility ─────────────────────────────────────────────

TEST_CASE("AuthDB elevation eligibility", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("jit", "h", "s", yuzu::server::auth::Role::user).has_value());

    CHECK_FALSE(h.db.is_elevation_eligible("jit").value());
    REQUIRE(h.db.set_elevation_eligible("jit", true).has_value());
    CHECK(h.db.is_elevation_eligible("jit").value());
    REQUIRE(h.db.set_elevation_eligible("jit", false).has_value());
    CHECK_FALSE(h.db.is_elevation_eligible("jit").value());

    // Fail-closed for an absent user, not an error.
    CHECK_FALSE(h.db.is_elevation_eligible("ghost").value());
}

// ── provisioning_source / identity_source / SSO ───────────────────────────

TEST_CASE("AuthDB provisioning_source and identity_source", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("prov", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto src0 = h.db.get_provisioning_source("prov");
    REQUIRE(src0.has_value());
    CHECK(*src0 == "local");

    REQUIRE(h.db.set_provisioning_source("prov", std::string{yuzu::server::kProvisioningSourceScim})
                .has_value());
    auto src1 = h.db.get_provisioning_source("prov");
    REQUIRE(src1.has_value());
    CHECK(*src1 == "scim");

    REQUIRE(h.db.set_identity_source("prov", "oidc").has_value());
    auto entry = h.db.get_user("prov");
    REQUIRE(entry.has_value());
    CHECK(entry->identity_source == "oidc");

    auto missing = h.db.set_provisioning_source("ghost", "scim");
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error() == AuthDBError::UserNotFound);
}

TEST_CASE("AuthDB upsert_sso_identity provisions and refreshes without clobbering role",
          "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    const std::string principal = "oidc:https://idp.example#sub-123";
    REQUIRE(h.db.upsert_sso_identity(principal, "https://idp.example", "sub-123", "Alice", "oidc")
                .has_value());
    auto entry = h.db.get_user(principal);
    REQUIRE(entry.has_value());
    CHECK(entry->role == yuzu::server::auth::Role::user);
    CHECK(entry->identity_source == "oidc");

    // Promote to admin, then log in again — role must survive re-login.
    // update_role() deliberately stays on the STRICT is_valid_username gate
    // (#1852 item 5) — it cannot target an SSO principal (':'/'#' rejected),
    // so there is no standing-role-grant path through the public API here.
    // Simulate an out-of-band role grant via a raw UPDATE (a real deployment
    // would need its own future admin tool for this) purely to prove
    // upsert_sso_identity's ON CONFLICT arm never clobbers an existing role.
    {
        auto conn = connect(db.dsn());
        const char* values[] = {principal.c_str()};
        PgResult upd{PQexecParams(conn.get(), "UPDATE auth.users SET role = 'admin' WHERE username = $1",
                                  1, nullptr, values, nullptr, nullptr, 0)};
        REQUIRE(upd.ok());
    }
    REQUIRE(h.db.upsert_sso_identity(principal, "https://idp.example", "sub-123", "Alice R.", "oidc")
                .has_value());
    auto entry2 = h.db.get_user(principal);
    REQUIRE(entry2.has_value());
    CHECK(entry2->role == yuzu::server::auth::Role::admin);

    // The reserved `engine:` namespace is never constructible via this path.
    auto rejected = h.db.upsert_sso_identity("engine:vuln-sync", "iss", "sub", "x", "oidc");
    REQUIRE_FALSE(rejected.has_value());
    CHECK(rejected.error() == AuthDBError::InvalidUsername);
}

// ── get_user() input validation (Gate 4 governance BLOCKING finding) ───────
//
// Unlike ~20 sibling AuthDB methods, get_user() never validated its input
// before this fix — harmless while every caller was admin-invoked, but #4020
// made it reachable, unauthenticated, from POST /login's raw username field.
// PQexecParams (paramLengths=nullptr) reads a text parameter as a
// NUL-terminated C string, so "admin\0<garbage>" matches the real "admin" row
// at the DB layer while the FULL raw string (including everything after the
// NUL) is what AuthManager::find_user_or_hydrate uses as its in-memory
// users_ cache key - every distinct garbage suffix an unauthenticated caller
// sends creates a new, permanent, never-evicted cache entry, and if the
// caller also knows the real password, mints a session whose username field
// never matches the canonical name compared during remove_user()/
// update_role()'s session-invalidation sweep.

TEST_CASE("get_user rejects a username containing an embedded NUL byte",
          "[pg][auth_db][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("admin", "hash", "salt", yuzu::server::auth::Role::admin)
                .has_value());

    // The exact attack shape: a real, active username's bytes followed by a
    // NUL and arbitrary garbage - what url_decode("admin%00garbage-1")
    // produces. Must be rejected outright, never match the real "admin" row.
    const std::string mangled = std::string("admin", 5) + '\0' + "garbage-1";
    REQUIRE(mangled.size() == 15); // std::string preserves the embedded NUL + suffix
    auto result = h.db.get_user(mangled);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == AuthDBError::InvalidUsername);

    // The real username is completely unaffected.
    auto real = h.db.get_user("admin");
    REQUIRE(real.has_value());
    CHECK(real->role == yuzu::server::auth::Role::admin);
}

TEST_CASE("get_user still resolves a legitimate SSO principal after the NUL-byte fix",
          "[pg][auth_db][security]") {
    // Regression guard for the fix above: get_user() must stay usable with a
    // colon-containing SSO principal (auth_routes.cpp's legacy API-token
    // session synthesis calls get_user_role(api_token.principal_id), and a
    // human SSO user's token principal_id IS such a string) - a naive fix
    // gating on the STRICT is_valid_username (which rejects ':') would have
    // silently demoted every SSO-authenticated API-token request to
    // Role::user instead of closing a security hole.
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string principal = "oidc:https://idp.example#nul-fix-check";
    REQUIRE(h.db.upsert_sso_identity(principal, "https://idp.example", "nul-fix-check", "Bob",
                                     "oidc")
                .has_value());
    auto entry = h.db.get_user(principal);
    REQUIRE(entry.has_value());
    CHECK(entry->identity_source == "oidc");
}

TEST_CASE("AuthDB find_reserved_prefix_users scans active and soft-deleted rows", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_sso_identity("oidc:https://idp#a", "https://idp", "a", "A", "oidc").has_value());
    REQUIRE(h.db.upsert_sso_identity("oidc:https://idp#b", "https://idp", "b", "B", "oidc").has_value());
    REQUIRE(h.db.remove_user("oidc:https://idp#b").has_value()); // soft-delete

    auto found = h.db.find_reserved_prefix_users("oidc:");
    REQUIRE(found.has_value());
    CHECK(found->size() == 2); // includes the soft-deleted row

    // LIKE-metacharacter guard fails closed (nullopt), never "no collision".
    auto guarded = h.db.find_reserved_prefix_users("oid%c:");
    CHECK_FALSE(guarded.has_value());
}

// ── enrollment tokens + pending agents (WS-6 slice 6.2) ─────────────────────

namespace {

using yuzu::server::StoreError;
using CEK = yuzu::server::AuthDB::ConsumeEnrollResult::Kind;
using yuzu::server::auth::EnrollmentTokenError;
using yuzu::server::auth::PendingAgent;
using yuzu::server::auth::PendingStatus;
using yuzu::server::auth::RemovePendingOutcome;
using yuzu::server::auth::PendingTransitionOutcome;

PendingAgent mk_agent(const std::string& id, const std::string& host = "host") {
    PendingAgent a;
    a.agent_id = id;
    a.hostname = host;
    a.os = "linux";
    a.arch = "x86_64";
    a.agent_version = "1.0.0";
    a.status = PendingStatus::pending;
    return a;
}

/// Runs one param-less/param'd statement on the harness' side connection and
/// returns the first cell ("" for NULL / no rows).
std::string scalar(PGconn* conn, const char* sql, const std::vector<std::string>& params = {}) {
    std::vector<const char*> v;
    for (const auto& p : params)
        v.push_back(p.c_str());
    PgResult res{PQexecParams(conn, sql, static_cast<int>(v.size()), nullptr,
                              v.empty() ? nullptr : v.data(), nullptr, nullptr, 0)};
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    if (PQntuples(res.get()) == 0 || PQgetisnull(res.get(), 0, 0))
        return {};
    return PQgetvalue(res.get(), 0, 0);
}

std::string make_token(AuthDB& db, int max_uses, std::chrono::seconds ttl = std::chrono::seconds(3600),
                       const std::string& label = "t") {
    auto t = db.create_token(label, max_uses, ttl, "admin");
    REQUIRE(t.has_value());
    return t->raw_token;
}

} // namespace

TEST_CASE("AuthDB enrollment token lifecycle: create, consume, exhaust, list", "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    auto created = h.db.create_token("NYC rollout", 1, std::chrono::seconds(3600), "admin");
    REQUIRE(created.has_value());
    CHECK(created->raw_token.size() == 64);
    CHECK(created->token_id.size() == 8);

    // Only the hash is stored — never the raw token.
    CHECK(scalar(h.conn.get(), "SELECT count(*) FROM auth.enrollment_tokens WHERE token_hash = $1",
                 {created->raw_token}) == "0");

    auto first = h.db.consume_and_enroll(created->raw_token, "agent-1", "host1", "linux", "x86_64", "1.0");
    REQUIRE(first.has_value());
    REQUIRE(first->kind == CEK::enrolled);
    CHECK(first->claim.token_id == created->token_id);
    CHECK(first->claim.max_uses == 1);
    CHECK(first->claim.use_count_after == 1);
    CHECK(first->claim.single_use);

    auto st = h.db.pending_status("agent-1");
    REQUIRE(st.has_value());
    REQUIRE(st->has_value());
    CHECK(**st == PendingStatus::approved);
    CHECK(scalar(h.conn.get(), "SELECT status_changed_by FROM auth.pending_agents WHERE agent_id='agent-1'") ==
          "token:" + created->token_id);

    // Exhausted: classified already_consumed and names the winner.
    auto second = h.db.consume_and_enroll(created->raw_token, "agent-2", "host2", "linux", "x86_64", "1.0");
    REQUIRE(second.has_value());
    CHECK(second->kind == CEK::token_rejected);
    CHECK(second->token_error == EnrollmentTokenError::already_consumed);
    CHECK(second->already_consumed_by == "agent-1");
    // The loser was NOT enrolled.
    auto st2 = h.db.pending_status("agent-2");
    REQUIRE(st2.has_value());
    CHECK_FALSE(st2->has_value());

    auto tokens = h.db.list_tokens();
    REQUIRE(tokens.has_value());
    REQUIRE(tokens->size() == 1);
    CHECK((*tokens)[0].label == "NYC rollout");
    CHECK((*tokens)[0].use_count == 1);
    CHECK((*tokens)[0].last_consumed_by_agent_id == "agent-1");
    CHECK_FALSE((*tokens)[0].revoked);
    CHECK((*tokens)[0].expires_at > std::chrono::system_clock::now());
}

TEST_CASE("AuthDB enrollment token: unlimited uses and never-expires", "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    auto created = h.db.create_token("forever", 0, std::chrono::seconds(0), "admin");
    REQUIRE(created.has_value());
    for (int i = 0; i < 5; ++i) {
        auto r = h.db.consume_and_enroll(created->raw_token, "a" + std::to_string(i), "h", "", "", "");
        REQUIRE(r.has_value());
        CHECK(r->kind == CEK::enrolled);
        CHECK_FALSE(r->claim.single_use);
    }
    auto tokens = h.db.list_tokens();
    REQUIRE(tokens.has_value());
    CHECK((*tokens)[0].use_count == 5);
    CHECK((*tokens)[0].expires_at == (std::chrono::system_clock::time_point::max)());
    CHECK(scalar(h.conn.get(), "SELECT expires_at IS NULL FROM auth.enrollment_tokens") == "t");
}

TEST_CASE("AuthDB consume_and_enroll classifies each miss reason", "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    // not_found
    auto nf = h.db.consume_and_enroll(std::string(64, 'a'), "agent-x", "h", "", "", "");
    REQUIRE(nf.has_value());
    CHECK(nf->kind == CEK::token_rejected);
    CHECK(nf->token_error == EnrollmentTokenError::not_found);

    // revoked
    auto rev = h.db.create_token("r", 1, std::chrono::seconds(3600), "admin");
    REQUIRE(rev.has_value());
    CHECK(h.db.revoke_token(rev->token_id).value());
    CHECK(h.db.revoke_token(rev->token_id).value()); // idempotent
    CHECK_FALSE(h.db.revoke_token("deadbeef").value());
    auto r1 = h.db.consume_and_enroll(rev->raw_token, "agent-r", "h", "", "", "");
    REQUIRE(r1.has_value());
    CHECK(r1->token_error == EnrollmentTokenError::revoked);

    // expired — evaluated by the DB clock in SQL: push expires_at into the PG past.
    auto exp = h.db.create_token("e", 1, std::chrono::seconds(3600), "admin");
    REQUIRE(exp.has_value());
    scalar(h.conn.get(),
           "WITH u AS (UPDATE auth.enrollment_tokens SET expires_at = now() - interval '1 second' "
           "WHERE token_id = $1 RETURNING 1) SELECT count(*) FROM u",
           {exp->token_id});
    auto e1 = h.db.consume_and_enroll(exp->raw_token, "agent-e", "h", "", "", "");
    REQUIRE(e1.has_value());
    CHECK(e1->kind == CEK::token_rejected);
    CHECK(e1->token_error == EnrollmentTokenError::expired);

    // No miss enrolled anyone.
    auto all = h.db.list_pending();
    REQUIRE(all.has_value());
    CHECK(all->empty());
}

TEST_CASE("AuthDB consume_and_enroll: admin-denied agent rolls the token use back",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    auto tok = h.db.create_token("t", 1, std::chrono::seconds(3600), "admin");
    REQUIRE(tok.has_value());
    REQUIRE(h.db.add_pending(mk_agent("evil")).value());
    REQUIRE(h.db.deny_pending("evil", "alice").value() == PendingTransitionOutcome::changed);

    // An attempted removal of the denied row is REFUSED (Fix 1) — the denial
    // holds, so the token below still cannot re-enroll the agent.
    CHECK(h.db.remove_pending("evil").value() == RemovePendingOutcome::wrong_status);
    CHECK(**h.db.pending_status("evil") == PendingStatus::denied);

    auto r = h.db.consume_and_enroll(tok->raw_token, "evil", "h", "", "", "");
    REQUIRE(r.has_value());
    CHECK(r->kind == CEK::admin_denied);

    // ROLLBACK, not a refund: use_count and last_consumer are exactly as created.
    auto tokens = h.db.list_tokens();
    REQUIRE(tokens.has_value());
    CHECK((*tokens)[0].use_count == 0);
    CHECK((*tokens)[0].last_consumed_by_agent_id.empty());
    CHECK(scalar(h.conn.get(), "SELECT last_used_at IS NULL FROM auth.enrollment_tokens") == "t");
    // The denied row stays denied.
    CHECK(**h.db.pending_status("evil") == PendingStatus::denied);

    // The single use is still available to a legitimate agent.
    auto ok = h.db.consume_and_enroll(tok->raw_token, "good", "h", "", "", "");
    REQUIRE(ok.has_value());
    CHECK(ok->kind == CEK::enrolled);
}

namespace {
/// Fires `threads` concurrent consume_and_enroll calls (each its own agent_id and
/// its own pooled connection) at ONE token and returns {enrolled, rejected, other}.
struct RaceTally {
    int enrolled{0};
    int rejected{0};
    int other{0};
};
RaceTally race(AuthDB& db, const std::string& raw, int threads) {
    std::atomic<bool> go{false};
    std::vector<int> outcome(static_cast<std::size_t>(threads), -1);
    std::vector<std::thread> pool;
    for (int i = 0; i < threads; ++i) {
        pool.emplace_back([&, i] {
            while (!go.load()) {
                std::this_thread::yield();
            }
            auto r = db.consume_and_enroll(raw, "race-" + std::to_string(i), "h", "", "", "");
            outcome[static_cast<std::size_t>(i)] =
                !r.has_value() ? 2 : (r->kind == CEK::enrolled ? 0 : 1);
        });
    }
    go.store(true);
    for (auto& t : pool)
        t.join();
    RaceTally t;
    for (int o : outcome)
        (o == 0 ? t.enrolled : o == 1 ? t.rejected : t.other)++;
    return t;
}
} // namespace

TEST_CASE("AuthDB consume_and_enroll: exactly one winner for max_uses=1 across connections",
          "[pg][auth_db][enrollment][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgConn conn = connect(db.dsn());
    REQUIRE(codec.init(conn.get()).has_value());
    PgPool pool{PgPool::Options{.conninfo = db.dsn(), .size = 16}};
    AuthDB adb(pool, codec, /*cleanup_interval_secs=*/0);
    REQUIRE(adb.is_open());

    const std::string raw = make_token(adb, 1);
    const auto t = race(adb, raw, 16);
    CHECK(t.other == 0);
    CHECK(t.enrolled == 1);
    CHECK(t.rejected == 15);
    CHECK(adb.list_tokens().value()[0].use_count == 1);
    CHECK(adb.list_pending(PendingStatus::approved).value().size() == 1);
}

TEST_CASE("AuthDB consume_and_enroll: exactly N winners for max_uses=N across connections",
          "[pg][auth_db][enrollment][concurrency]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgConn conn = connect(db.dsn());
    REQUIRE(codec.init(conn.get()).has_value());
    PgPool pool{PgPool::Options{.conninfo = db.dsn(), .size = 16}};
    AuthDB adb(pool, codec, /*cleanup_interval_secs=*/0);
    REQUIRE(adb.is_open());

    const std::string raw = make_token(adb, 5);
    const auto t = race(adb, raw, 16);
    CHECK(t.other == 0);
    CHECK(t.enrolled == 5);
    CHECK(t.rejected == 11);
    CHECK(adb.list_tokens().value()[0].use_count == 5);
    CHECK(adb.list_pending(PendingStatus::approved).value().size() == 5);
}

TEST_CASE("AuthDB create_token regenerates on a token_id collision, never overwriting",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    const std::vector<std::uint8_t> fixed(32, 0x11);
    const std::vector<std::uint8_t> other(32, 0x22);
    auto a = h.db.create_token_with_entropy("first", 3, std::chrono::seconds(60), "admin",
                                            [&] { return fixed; });
    REQUIRE(a.has_value());

    // Second call is handed the SAME entropy first (=> identical hash/token_id,
    // a 23505), then fresh entropy: it must regenerate, not fail and not clobber.
    int calls = 0;
    auto b = h.db.create_token_with_entropy("second", 7, std::chrono::seconds(60), "admin", [&] {
        return (calls++ == 0) ? fixed : other;
    });
    REQUIRE(b.has_value());
    CHECK(calls == 2);
    CHECK(b->raw_token != a->raw_token);
    CHECK(b->token_id != a->token_id);

    auto tokens = h.db.list_tokens();
    REQUIRE(tokens.has_value());
    REQUIRE(tokens->size() == 2);
    for (const auto& t : *tokens) {
        if (t.token_id == a->token_id) {
            CHECK(t.label == "first");
            CHECK(t.max_uses == 3);
        } else {
            CHECK(t.label == "second");
            CHECK(t.max_uses == 7);
        }
    }

    // Persistent collision (entropy never changes) fails closed after bounded attempts.
    auto c = h.db.create_token_with_entropy("third", 1, std::chrono::seconds(60), "admin",
                                            [&] { return fixed; });
    REQUIRE_FALSE(c.has_value());
    CHECK(c.error() == StoreError::QueryFailed);
    CHECK(h.db.list_tokens().value().size() == 2);
}

TEST_CASE("AuthDB enrollment store rejects out-of-bounds input", "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const auto secs = std::chrono::seconds(60);
    const std::string nul{"a\0b", 3};
    const std::string big(yuzu::server::AuthDB::kMaxEnrollmentTextLength + 1, 'x');

    auto bad = [](const auto& r) { return !r.has_value() && r.error() == StoreError::InvalidInput; };
    CHECK(bad(h.db.create_token(nul, 1, secs, "admin")));
    CHECK(bad(h.db.create_token(big, 1, secs, "admin")));
    CHECK(bad(h.db.create_token("l", -1, secs, "admin")));
    CHECK(bad(h.db.create_token("l", 1, std::chrono::seconds(-1), "admin")));
    CHECK(bad(h.db.create_token("l", 1, std::chrono::seconds(yuzu::server::AuthDB::kMaxEnrollmentTtlSeconds + 1), "admin")));
    CHECK(bad(h.db.create_token("l", 1, secs, "")));

    const std::string tok(64, 'a');
    CHECK(bad(h.db.consume_and_enroll("", "a", "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(std::string(300, 'a'), "a", "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(std::string{"ab\0cd", 5}, "a", "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, "", "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, std::string(yuzu::server::auth::kMaxAgentIdLength + 1, 'a'), "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, nul, "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, "a", nul, "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, "a", "h", big, "", "")));
    CHECK(bad(h.db.add_pending(mk_agent("a", nul))));
    CHECK(bad(h.db.add_pending(mk_agent(""))));
    CHECK(bad(h.db.pending_status(nul)));
    CHECK(bad(h.db.approve_pending("a", "")));
    CHECK(bad(h.db.deny_pending("a", nul)));
    CHECK(bad(h.db.approve_all_pending("")));
    CHECK(bad(h.db.remove_pending("")));
    CHECK(bad(h.db.revoke_token("")));

    // agent_id charset (Fix 3, #compliance-officer Finding 2 / UP-3): a comma
    // would corrupt the comma-joined bulk_audit_detail list; \n/\r could forge
    // additional lines in a plain-string audit detail. Rejected everywhere
    // agent_id reaches the store, not just at one call site.
    CHECK(bad(h.db.add_pending(mk_agent("agent,evil"))));
    CHECK(bad(h.db.add_pending(mk_agent("agent\nevil"))));
    CHECK(bad(h.db.add_pending(mk_agent("agent\revil"))));
    CHECK(bad(h.db.pending_status("agent,evil")));
    CHECK(bad(h.db.approve_pending("agent,evil", "alice")));
    CHECK(bad(h.db.deny_pending("agent\nevil", "alice")));
    CHECK(bad(h.db.remove_pending("agent,evil")));
    CHECK(bad(h.db.consume_and_enroll(tok, "agent,evil", "h", "", "", "")));
    CHECK(bad(h.db.consume_and_enroll(tok, "agent\nevil", "h", "", "", "")));

    // Legitimate agent_id shapes (UUID, hostname-derived with dots/hyphens)
    // still pass — the guard is not over-restrictive.
    REQUIRE(h.db.add_pending(mk_agent("550e8400-e29b-41d4-a716-446655440000")).value());
    REQUIRE(h.db.add_pending(mk_agent("host-01.example.com")).value());

    // None of the rejected calls reached the tables (beyond the two valid
    // adds just made above).
    CHECK(h.db.list_tokens().value().empty());
    CHECK(h.db.list_pending().value().size() == 2);
}

TEST_CASE("AuthDB pending agents: add, five-state lookup, approve/deny/remove, ensure_enrolled",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    // absent
    auto none = h.db.pending_status("agent-xyz");
    REQUIRE(none.has_value());
    CHECK_FALSE(none->has_value());

    // add_pending: newly-added bool
    CHECK(h.db.add_pending(mk_agent("agent-xyz", "host1")).value() == true);
    CHECK(h.db.add_pending(mk_agent("agent-xyz", "OTHER")).value() == false); // unchanged
    CHECK(scalar(h.conn.get(), "SELECT hostname FROM auth.pending_agents WHERE agent_id='agent-xyz'") == "host1");
    CHECK(**h.db.pending_status("agent-xyz") == PendingStatus::pending);

    // approve records the principal
    CHECK(h.db.approve_pending("agent-xyz", "alice").value() == PendingTransitionOutcome::changed);
    CHECK(**h.db.pending_status("agent-xyz") == PendingStatus::approved);
    CHECK(scalar(h.conn.get(), "SELECT status_changed_by FROM auth.pending_agents WHERE agent_id='agent-xyz'") == "alice");
    CHECK(h.db.approve_pending("ghost", "alice").value() == PendingTransitionOutcome::not_found);

    // deny
    REQUIRE(h.db.add_pending(mk_agent("agent-abc", "host2")).value());
    CHECK(h.db.deny_pending("agent-abc", "bob").value() == PendingTransitionOutcome::changed);
    CHECK(**h.db.pending_status("agent-abc") == PendingStatus::denied);
    CHECK(h.db.deny_pending("ghost", "bob").value() == PendingTransitionOutcome::not_found);

    // list + filter (newest first, status carried)
    auto all = h.db.list_pending();
    REQUIRE(all.has_value());
    CHECK(all->size() == 2);
    auto only_denied = h.db.list_pending(PendingStatus::denied);
    REQUIRE(only_denied.has_value());
    REQUIRE(only_denied->size() == 1);
    CHECK((*only_denied)[0].agent_id == "agent-abc");
    CHECK((*only_denied)[0].hostname == "host2");
    CHECK((*only_denied)[0].status == PendingStatus::denied);
    CHECK(h.db.list_pending(PendingStatus::pending).value().empty());

    // ensure_enrolled: never overrides a denial; upserts otherwise; keeps the existing row's metadata.
    CHECK_FALSE(h.db.ensure_enrolled(mk_agent("agent-abc"), "system").value());
    CHECK(**h.db.pending_status("agent-abc") == PendingStatus::denied);
    CHECK(h.db.ensure_enrolled(mk_agent("brand-new", "hN"), "system").value());
    CHECK(**h.db.pending_status("brand-new") == PendingStatus::approved);
    REQUIRE(h.db.add_pending(mk_agent("was-pending", "hP")).value());
    CHECK(h.db.ensure_enrolled(mk_agent("was-pending", "IGNORED"), "system").value());
    CHECK(**h.db.pending_status("was-pending") == PendingStatus::approved);
    CHECK(scalar(h.conn.get(), "SELECT hostname FROM auth.pending_agents WHERE agent_id='was-pending'") == "hP");

    // remove: hard delete, but ONLY a still-`pending` row.
    REQUIRE(h.db.add_pending(mk_agent("to-remove", "hR")).value());
    CHECK(h.db.remove_pending("to-remove").value() == RemovePendingOutcome::removed);
    CHECK(h.db.remove_pending("to-remove").value() == RemovePendingOutcome::not_found);
    CHECK_FALSE(h.db.pending_status("to-remove").value().has_value());

    // remove REFUSES a denied row — the denial holds, no silent reversal
    // (governance Finding 1: removing it would delete the very guard
    // kEnrollUpsertSql's `WHERE status <> 'denied'` depends on).
    CHECK(h.db.remove_pending("agent-abc").value() == RemovePendingOutcome::wrong_status);
    CHECK(**h.db.pending_status("agent-abc") == PendingStatus::denied);

    // remove REFUSES an approved row too — no silent deregistration.
    CHECK(h.db.remove_pending("agent-xyz").value() == RemovePendingOutcome::wrong_status);
    CHECK(**h.db.pending_status("agent-xyz") == PendingStatus::approved);
}

// A stale Approve on a denied row used to flip it back to approved (reversing the denial) and
// a stale Deny on an approved row used to flip an enrolled agent to denied: the UPDATE had no
// status guard. Only a `pending` row moves; the principal and status of a decided row stay.
TEST_CASE("AuthDB approve and deny are guarded transitions; a decided row is never reversed",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    for (const char* id : {"was-denied", "was-approved", "fresh"})
        REQUIRE(h.db.add_pending(mk_agent(id)).value());
    REQUIRE(h.db.deny_pending("was-denied", "admin").value() == PendingTransitionOutcome::changed);
    REQUIRE(h.db.approve_pending("was-approved", "admin").value() ==
            PendingTransitionOutcome::changed);

    // Approve on a denied row: refused, the denial and its author stay.
    CHECK(h.db.approve_pending("was-denied", "mallory").value() ==
          PendingTransitionOutcome::wrong_status);
    CHECK(**h.db.pending_status("was-denied") == PendingStatus::denied);
    CHECK(scalar(h.conn.get(), "SELECT status_changed_by FROM auth.pending_agents WHERE agent_id='was-denied'") == "admin");

    // Deny on an approved row: refused, the enrolled agent stays enrolled.
    CHECK(h.db.deny_pending("was-approved", "mallory").value() ==
          PendingTransitionOutcome::wrong_status);
    CHECK(**h.db.pending_status("was-approved") == PendingStatus::approved);
    CHECK(scalar(h.conn.get(), "SELECT status_changed_by FROM auth.pending_agents WHERE agent_id='was-approved'") == "admin");

    // Repeating a decision is not a transition either, and an unknown id stays not_found.
    CHECK(h.db.approve_pending("was-approved", "mallory").value() ==
          PendingTransitionOutcome::wrong_status);
    CHECK(h.db.deny_pending("was-denied", "mallory").value() ==
          PendingTransitionOutcome::wrong_status);
    CHECK(h.db.approve_pending("nobody", "mallory").value() == PendingTransitionOutcome::not_found);

    // The still-pending row moves, exactly once.
    CHECK(h.db.deny_pending("fresh", "carol").value() == PendingTransitionOutcome::changed);
    CHECK(h.db.approve_pending("fresh", "mallory").value() ==
          PendingTransitionOutcome::wrong_status);
    CHECK(**h.db.pending_status("fresh") == PendingStatus::denied);
}

TEST_CASE("AuthDB bulk approve/deny transitions only currently-pending rows",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    for (const char* id : {"p1", "p2", "p3", "d1", "a1"})
        REQUIRE(h.db.add_pending(mk_agent(id)).value());
    REQUIRE(h.db.deny_pending("d1", "admin").value() == PendingTransitionOutcome::changed);
    REQUIRE(h.db.approve_pending("a1", "admin").value() == PendingTransitionOutcome::changed);

    auto approved = h.db.approve_all_pending("carol");
    REQUIRE(approved.has_value());
    std::sort(approved->begin(), approved->end());
    CHECK(*approved == std::vector<std::string>{"p1", "p2", "p3"});
    CHECK(**h.db.pending_status("d1") == PendingStatus::denied); // untouched
    CHECK(scalar(h.conn.get(), "SELECT status_changed_by FROM auth.pending_agents WHERE agent_id='p2'") == "carol");
    CHECK(h.db.approve_all_pending("carol").value().empty()); // nothing left

    REQUIRE(h.db.add_pending(mk_agent("q1")).value());
    REQUIRE(h.db.add_pending(mk_agent("q2")).value());
    auto denied = h.db.deny_all_pending("dave");
    REQUIRE(denied.has_value());
    CHECK(denied->size() == 2);
    CHECK(**h.db.pending_status("q1") == PendingStatus::denied);
    CHECK(**h.db.pending_status("p1") == PendingStatus::approved); // earlier approvals untouched
}

// ── new-id charset re-check at row creation ─────────────────────────────────
//
// The Register handlers decide the charset gate from one status read; the writes
// below re-apply it at the moment they would INSERT (opt-in `enforce_new_id_charset`,
// default off so legacy callers are unchanged). An UPDATE of an existing row is never
// refused: a legacy id keeps working.

namespace {
std::string token_use_count(PGconn* conn, const std::string& token_id) {
    return scalar(conn, "SELECT use_count FROM auth.enrollment_tokens WHERE token_id = $1",
                  {token_id});
}
std::string pending_rows_for(PGconn* conn, const std::string& id) {
    return scalar(conn, "SELECT count(*) FROM auth.pending_agents WHERE agent_id = $1", {id});
}
} // namespace

TEST_CASE("AuthDB consume_and_enroll(enforce_new_id_charset) refuses to CREATE a bad-charset row",
          "[pg][auth_db][enrollment][5513]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    for (const char* bad : {"bad id", "a@b", "..."}) {
        INFO("id=" << bad);
        auto tok = h.db.create_token("t", 0, std::chrono::seconds(3600), "admin");
        REQUIRE(tok.has_value());

        // enforce on, no row: refused, rolled back (no row, use NOT consumed).
        auto refused = h.db.consume_and_enroll(tok->raw_token, bad, "h", "linux", "x86_64", "1",
                                               /*enforce_new_id_charset=*/true);
        REQUIRE(refused.has_value());
        CHECK(refused->kind == CEK::charset_refused);
        CHECK(pending_rows_for(h.conn.get(), bad) == "0");
        CHECK(token_use_count(h.conn.get(), tok->token_id) == "0");

        // enforce off (the default): the legacy behaviour is preserved.
        auto legacy = h.db.consume_and_enroll(tok->raw_token, bad, "h", "linux", "x86_64", "1");
        REQUIRE(legacy.has_value());
        CHECK(legacy->kind == CEK::enrolled);
        CHECK(pending_rows_for(h.conn.get(), bad) == "1");
        CHECK(token_use_count(h.conn.get(), tok->token_id) == "1");
    }
}

TEST_CASE("AuthDB consume_and_enroll(enforce_new_id_charset) still updates an EXISTING legacy row",
          "[pg][auth_db][enrollment][5513]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    // Pending legacy row.
    REQUIRE(h.db.add_pending(mk_agent("bad id")).value());
    auto tok = h.db.create_token("t", 0, std::chrono::seconds(3600), "admin");
    REQUIRE(tok.has_value());
    auto r = h.db.consume_and_enroll(tok->raw_token, "bad id", "h", "linux", "x86_64", "1", true);
    REQUIRE(r.has_value());
    CHECK(r->kind == CEK::enrolled);
    CHECK(token_use_count(h.conn.get(), tok->token_id) == "1");
    CHECK(**h.db.pending_status("bad id") == PendingStatus::approved);

    // Already-approved legacy row: a second claim is again an update, consumed once more.
    auto again = h.db.consume_and_enroll(tok->raw_token, "bad id", "h", "linux", "x86_64", "1", true);
    REQUIRE(again.has_value());
    CHECK(again->kind == CEK::enrolled);
    CHECK(token_use_count(h.conn.get(), tok->token_id) == "2");

    // A denied legacy row is still the admin_denied outcome, not charset_refused.
    REQUIRE(h.db.add_pending(mk_agent("a@b")).value());
    REQUIRE(h.db.deny_pending("a@b", "admin").value() == PendingTransitionOutcome::changed);
    auto denied = h.db.consume_and_enroll(tok->raw_token, "a@b", "h", "linux", "x86_64", "1", true);
    REQUIRE(denied.has_value());
    CHECK(denied->kind == CEK::admin_denied);
    CHECK(token_use_count(h.conn.get(), tok->token_id) == "2");
}

TEST_CASE("AuthDB consume_and_enroll(enforce_new_id_charset) is unchanged for a valid-charset id",
          "[pg][auth_db][enrollment][5513]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    auto tok = h.db.create_token("t", 0, std::chrono::seconds(3600), "admin");
    REQUIRE(tok.has_value());
    auto r = h.db.consume_and_enroll(tok->raw_token, "good-id_1.2:3", "h", "linux", "x86_64", "1",
                                     true);
    REQUIRE(r.has_value());
    CHECK(r->kind == CEK::enrolled);
    CHECK(token_use_count(h.conn.get(), tok->token_id) == "1");
    CHECK(**h.db.pending_status("good-id_1.2:3") == PendingStatus::approved);
}

TEST_CASE("AuthDB ensure_enrolled(enforce_new_id_charset) refuses to CREATE a bad-charset row",
          "[pg][auth_db][enrollment][5513]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    for (const char* bad : {"bad id", "a@b", "..."}) {
        INFO("id=" << bad);
        auto refused = h.db.ensure_enrolled(mk_agent(bad), "system", /*enforce=*/true);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == StoreError::CharsetRefused);
        CHECK(pending_rows_for(h.conn.get(), bad) == "0");

        // enforce off (the default): legacy behaviour preserved, the row is created.
        auto legacy = h.db.ensure_enrolled(mk_agent(bad), "system");
        REQUIRE(legacy.has_value());
        CHECK(*legacy);
        CHECK(pending_rows_for(h.conn.get(), bad) == "1");
    }

    // An existing legacy row (pending, approved) is updated/kept with enforce on.
    REQUIRE(h.db.add_pending(mk_agent("legacy id")).value());
    auto up = h.db.ensure_enrolled(mk_agent("legacy id"), "system", true);
    REQUIRE(up.has_value());
    CHECK(*up);
    CHECK(**h.db.pending_status("legacy id") == PendingStatus::approved);
    auto up2 = h.db.ensure_enrolled(mk_agent("legacy id"), "system", true);
    REQUIRE(up2.has_value());
    CHECK(*up2);

    // A denied legacy row keeps answering false (denial), not CharsetRefused.
    REQUIRE(h.db.add_pending(mk_agent("denied id")).value());
    REQUIRE(h.db.deny_pending("denied id", "admin").value() == PendingTransitionOutcome::changed);
    auto den = h.db.ensure_enrolled(mk_agent("denied id"), "system", true);
    REQUIRE(den.has_value());
    CHECK_FALSE(*den);

    // Valid-charset id with enforce on: unchanged.
    auto ok = h.db.ensure_enrolled(mk_agent("good-id"), "system", true);
    REQUIRE(ok.has_value());
    CHECK(*ok);
    CHECK(**h.db.pending_status("good-id") == PendingStatus::approved);
}

TEST_CASE("AuthDB add_pending(enforce_new_id_charset) refuses to CREATE a bad-charset row",
          "[pg][auth_db][enrollment][5513]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    for (const char* bad : {"bad id", "a@b", "..."}) {
        INFO("id=" << bad);
        auto refused = h.db.add_pending(mk_agent(bad), /*enforce_new_id_charset=*/true);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == StoreError::CharsetRefused);
        CHECK(pending_rows_for(h.conn.get(), bad) == "0");

        // enforce off (the default): legacy behaviour preserved.
        auto legacy = h.db.add_pending(mk_agent(bad));
        REQUIRE(legacy.has_value());
        CHECK(*legacy);
        CHECK(pending_rows_for(h.conn.get(), bad) == "1");

        // With the legacy row present, enforce on keeps the existing no-op `false`.
        auto existing = h.db.add_pending(mk_agent(bad), true);
        REQUIRE(existing.has_value());
        CHECK_FALSE(*existing);
        CHECK(pending_rows_for(h.conn.get(), bad) == "1");
    }

    // Valid-charset id with enforce on: added, then a second add is the plain `false`.
    auto added = h.db.add_pending(mk_agent("good-id"), true);
    REQUIRE(added.has_value());
    CHECK(*added);
    auto dup = h.db.add_pending(mk_agent("good-id"), true);
    REQUIRE(dup.has_value());
    CHECK_FALSE(*dup);
}

TEST_CASE("AuthDB kEnrollUpsertSql reports an insert only for a created row (xmax idiom)",
          "[pg][auth_db][enrollment][5513]") {
    // Pins, through the observable behaviour, that the INSERT-vs-UPDATE discriminator
    // survives: a created row is refused under enforce, the same id once it exists is not.
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    auto first = h.db.ensure_enrolled(mk_agent("x y"), "system", true);
    REQUIRE_FALSE(first.has_value());
    CHECK(first.error() == StoreError::CharsetRefused);
    REQUIRE(h.db.ensure_enrolled(mk_agent("x y"), "system", false).value());
    // Row now exists: every further enforced call is an UPDATE and is never refused.
    for (int i = 0; i < 3; ++i) {
        auto r = h.db.ensure_enrolled(mk_agent("x y"), "system", true);
        REQUIRE(r.has_value());
        CHECK(*r);
    }
}

TEST_CASE("AuthDB enrollment store degrade surfaces a typed error, never absent/empty",
          "[pg][auth_db][enrollment]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.add_pending(mk_agent("agent-1")).value());

    // Break the store underneath the live AuthDB (a query that RUNS and errors).
    PgResult drop{PQexec(h.conn.get(), "DROP TABLE auth.pending_agents")};
    REQUIRE(drop.ok());

    auto st = h.db.pending_status("agent-1");
    REQUIRE_FALSE(st.has_value()); // ERROR — not nullopt/"absent"
    CHECK(st.error() == StoreError::QueryFailed);
    CHECK(yuzu::server::is_store_unavailable(st.error()));
    CHECK_FALSE(h.db.list_pending().has_value());
    CHECK_FALSE(h.db.add_pending(mk_agent("agent-2")).has_value());
    CHECK_FALSE(h.db.approve_all_pending("admin").has_value());

    // A consume whose step 2 fails must not leave the use counted (txn rolled back).
    auto tok = h.db.create_token("t", 1, std::chrono::seconds(60), "admin");
    REQUIRE(tok.has_value());
    auto c = h.db.consume_and_enroll(tok->raw_token, "agent-3", "h", "", "", "");
    REQUIRE_FALSE(c.has_value());
    CHECK(c.error() == StoreError::QueryFailed);
    CHECK(h.db.list_tokens().value()[0].use_count == 0);
}

// ── v1 -> v2 migration (WS-6 6.2) ───────────────────────────────────────────

// Hand-seeds the v1 `auth` schema (users + the dead v1 enrollment_tokens /
// pending_agents shapes + mfa_recovery_codes) exactly as migrations()[0] created
// it, stamps schema_meta at 1 with a populated v1 row in each dead table, then
// hands the database to a real AuthDB construction. Proves the v2 step drops the
// v1 shapes and creates the clean ones + import_meta, keeps unrelated v1 data,
// and that the resulting store works end-to-end.
TEST_CASE("AuthDB migrates v1 -> v2: clean enrollment/pending shape + import_meta",
          "[pg][auth_db][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgConn conn = connect(db.dsn());
        PgResult meta{PQexec(conn.get(), "CREATE TABLE public.schema_meta ("
                                         "  store TEXT PRIMARY KEY, version INTEGER NOT NULL,"
                                         "  upgraded_at BIGINT NOT NULL)")};
        REQUIRE(meta.ok());
        PgResult schema{PQexec(conn.get(), "CREATE SCHEMA auth")};
        REQUIRE(schema.ok());
        PgResult v1{PQexec(
            conn.get(),
            "CREATE TABLE auth.users ("
            "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, username TEXT NOT NULL UNIQUE,"
            "  password_hash TEXT NOT NULL DEFAULT '', salt_hex TEXT NOT NULL DEFAULT '',"
            "  role TEXT NOT NULL DEFAULT 'user', created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_login_at TIMESTAMPTZ,"
            "  is_active BOOLEAN NOT NULL DEFAULT TRUE, mfa_totp_secret BYTEA,"
            "  mfa_enrolled_at TIMESTAMPTZ, mfa_disabled_at TIMESTAMPTZ,"
            "  mfa_last_counter BIGINT NOT NULL DEFAULT 0, failed_login_count INTEGER NOT NULL DEFAULT 0,"
            "  last_failed_login_at TIMESTAMPTZ, locked_until TIMESTAMPTZ,"
            "  break_glass_armed_until TIMESTAMPTZ, elevation_eligible BOOLEAN NOT NULL DEFAULT FALSE,"
            "  identity_source TEXT NOT NULL DEFAULT 'local', external_iss TEXT, external_sub TEXT,"
            "  display_name TEXT, last_seen_at TIMESTAMPTZ,"
            "  provisioning_source TEXT NOT NULL DEFAULT 'local');"
            "CREATE INDEX users_active_idx ON auth.users (is_active) WHERE is_active;"
            "CREATE TABLE auth.enrollment_tokens ("
            "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,"
            "  created_by TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
            "  expires_at TIMESTAMPTZ NOT NULL, is_used BOOLEAN NOT NULL DEFAULT FALSE,"
            "  used_at TIMESTAMPTZ, used_by_agent_id TEXT);"
            "CREATE INDEX enrollment_tokens_expires_idx ON auth.enrollment_tokens (expires_at);"
            "CREATE TABLE auth.pending_agents ("
            "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, agent_id TEXT NOT NULL UNIQUE,"
            "  hostname TEXT NOT NULL, os TEXT, arch TEXT, agent_version TEXT,"
            "  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(), approved_at TIMESTAMPTZ,"
            "  approved_by TEXT, status TEXT NOT NULL DEFAULT 'pending');"
            "CREATE INDEX pending_agents_status_idx ON auth.pending_agents (status);"
            "CREATE TABLE auth.mfa_recovery_codes ("
            "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, username TEXT NOT NULL,"
            "  code_hash TEXT NOT NULL, code_salt TEXT NOT NULL, consumed_at TIMESTAMPTZ,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now());"
            "CREATE INDEX mfa_recovery_username_idx ON auth.mfa_recovery_codes (username);"
            "CREATE INDEX mfa_recovery_unconsumed_idx ON auth.mfa_recovery_codes (username) "
            "  WHERE consumed_at IS NULL;"
            "INSERT INTO public.schema_meta (store, version, upgraded_at) "
            "  VALUES ('auth', 1, extract(epoch FROM now())::bigint);"
            "INSERT INTO auth.users (username, password_hash, salt_hex, role) "
            "  VALUES ('legacy-admin', 'h', 's', 'admin');"
            "INSERT INTO auth.enrollment_tokens (token_hash, created_by, expires_at) "
            "  VALUES ('v1-dead-row', 'x', now() + interval '1 day');"
            "INSERT INTO auth.pending_agents (agent_id, hostname) VALUES ('v1-dead-agent', 'h');")};
        REQUIRE(v1.ok());
    }

    yuzu::test::TempDir keys;
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    {
        PgConn conn = connect(db.dsn());
        REQUIRE(codec.init(conn.get()).has_value());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    AuthDB adb{pool, codec, /*cleanup_interval_secs=*/0};
    REQUIRE(adb.is_open()); // the v2 and v3 steps applied

    PgConn conn = connect(db.dsn());
    CHECK(scalar(conn.get(), "SELECT version FROM public.schema_meta WHERE store='auth'") == "7");

    // v1 dead shapes gone, clean shape present (no `is_used`, has `max_uses`/`token_id`).
    CHECK(scalar(conn.get(), "SELECT count(*) FROM auth.enrollment_tokens") == "0");
    CHECK(scalar(conn.get(), "SELECT count(*) FROM auth.pending_agents") == "0");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM information_schema.columns WHERE table_schema='auth' "
                 "AND table_name='enrollment_tokens' AND column_name IN "
                 "('token_id','label','max_uses','use_count','revoked','last_used_at',"
                 " 'last_consumed_by_agent_id')") == "7");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM information_schema.columns WHERE table_schema='auth' "
                 "AND table_name='enrollment_tokens' AND column_name IN ('is_used','used_at')") == "0");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM information_schema.columns WHERE table_schema='auth' "
                 "AND table_name='pending_agents' AND column_name IN "
                 "('status_changed_at','status_changed_by')") == "2");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM information_schema.columns WHERE table_schema='auth' "
                 "AND table_name='import_meta' AND column_name IN "
                 "('key','fingerprint','imported_at','imported_by')") == "4");
    // Unrelated v1 data survives.
    CHECK(scalar(conn.get(), "SELECT role FROM auth.users WHERE username='legacy-admin'") == "admin");

    // DB-level guards on the clean shape.
    PgResult neg{PQexec(conn.get(), "INSERT INTO auth.enrollment_tokens (token_id, token_hash, max_uses) "
                                    "VALUES ('x','y',-1)")};
    CHECK_FALSE(neg.ok());
    PgResult bad_status{PQexec(conn.get(), "INSERT INTO auth.pending_agents (agent_id, status) "
                                           "VALUES ('z','rejected')")};
    CHECK_FALSE(bad_status.ok());

    // And the migrated store works end to end.
    auto tok = adb.create_token("post-upgrade", 1, std::chrono::seconds(60), "admin");
    REQUIRE(tok.has_value());
    auto r = adb.consume_and_enroll(tok->raw_token, "agent-up", "h", "", "", "");
    REQUIRE(r.has_value());
    CHECK(r->kind == CEK::enrolled);
}

// ── recovery codes ─────────────────────────────────────────────────────────

TEST_CASE("AuthDB recovery codes regenerate + single-use consume", "[pg][auth_db]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("rec", "h", "s", yuzu::server::auth::Role::user).has_value());
    // #6079: a recovery code is redeemable only by an ENROLLED account (the consume locks the
    // users row with `mfa_enrolled_at IS NOT NULL`), so these fixtures enrol the account.
    {
        auto init = h.db.mfa_init_enrollment("rec", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        REQUIRE(h.db.mfa_verify_enrollment("rec", totp_for(init->secret_base32), std::nullopt)
                    .has_value());
    }

    auto codes = h.db.mfa_regenerate_recovery_codes("rec", std::nullopt);
    REQUIRE(codes.has_value());
    REQUIRE(codes->size() == 10);

    const auto& one = (*codes)[0];
    CHECK(h.db.mfa_consume_recovery_code("rec", one).value().ok);
    // Single-use: consuming again fails.
    CHECK_FALSE(h.db.mfa_consume_recovery_code("rec", one).value().ok);
    // A never-issued code fails cleanly (not an error).
    CHECK_FALSE(h.db.mfa_consume_recovery_code("rec", "ZZZZZ-ZZZZZ").value().ok);
}

// ── #3779: concurrent recovery-code regenerate must serialize ───────────────
//
// mfa_regenerate_recovery_codes runs DELETE-all + INSERT-10. Without the
// SELECT … FOR UPDATE guard on auth.users, two concurrent regenerates each
// DELETE the committed rows (neither sees the other's uncommitted INSERTs under
// READ COMMITTED) and each INSERT 10 → 20 rows persist, and each caller is
// handed a 10-code set that no longer matches storage. The row lock serializes
// them: BOTH still succeed (regenerate has no "already"-loser — it is
// idempotently repeatable), but exactly one set of 10 persists (clean
// sequential last-writer-wins) and it is the set that consumes. Assert on COUNTS
// (recovery_codes_remaining == 10, not 20) so the test is deterministic; each
// thread writes only its own codes slot via a distinct pointer.
TEST_CASE("AuthDB MFA: concurrent recovery-code regenerate persists exactly one set of 10",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()}; // pool size 4 — enough for two concurrent regenerates
    REQUIRE(h.db.upsert_user("regenrace", "h", "s", yuzu::server::auth::Role::user).has_value());
    // #6079: a recovery code is redeemable only by an ENROLLED account (the consume locks the
    // users row with `mfa_enrolled_at IS NOT NULL`), so these fixtures enrol the account.
    {
        auto init = h.db.mfa_init_enrollment("regenrace", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        REQUIRE(h.db.mfa_verify_enrollment("regenrace", totp_for(init->secret_base32), std::nullopt)
                    .has_value());
    }

    std::atomic<int> ok{0};
    std::atomic<int> err{0};
    std::atomic<bool> go{false};
    std::vector<std::string> v1, v2;
    auto submit = [&](std::vector<std::string>* slot) {
        while (!go.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        auto r = h.db.mfa_regenerate_recovery_codes("regenrace", std::nullopt);
        if (r.has_value()) {
            *slot = *r;
            ok.fetch_add(1, std::memory_order_relaxed);
        } else {
            err.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::thread t1(submit, &v1);
    std::thread t2(submit, &v2);
    go.store(true, std::memory_order_release);
    t1.join();
    t2.join();

    // Both regenerates succeed; serialization only orders them.
    CHECK(ok.load() == 2);
    CHECK(err.load() == 0);
    REQUIRE(v1.size() == 10);
    REQUIRE(v2.size() == 10);

    // Core assertion: exactly one set of 10 persists — NOT 20 (the pre-fix
    // torn-interleave count).
    auto status = h.db.mfa_status("regenrace");
    REQUIRE(status.has_value());
    CHECK(status->recovery_codes_remaining == 10);

    // Returned == persisted: exactly one of the two returned sets is the live one
    // (its first code consumes), the other is cleanly dead (its first code does
    // not) — deterministic regardless of which thread committed last. Pre-fix,
    // ALL 20 rows are present so both would consume (this CHECK would fail).
    const bool v1_live = h.db.mfa_consume_recovery_code("regenrace", v1[0]).value().ok;
    const bool v2_live = h.db.mfa_consume_recovery_code("regenrace", v2[0]).value().ok;
    CHECK(v1_live != v2_live);

    // The consume above spent one code from the live set → 9 remain.
    auto after = h.db.mfa_status("regenrace");
    REQUIRE(after.has_value());
    CHECK(after->recovery_codes_remaining == 9);
}

// #3779: the new `SELECT … FOR UPDATE` 0-row branch — regenerate for a
// nonexistent user returns UserNotFound (never a false store-outage grade).
TEST_CASE("AuthDB MFA: regenerate for a nonexistent user returns UserNotFound",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    auto r = h.db.mfa_regenerate_recovery_codes("nobody", std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == AuthDBError::UserNotFound);
}

// #3779: the sequential form of the regenerate-vs-remove_user race — the
// `is_active = TRUE` predicate refuses a regenerate once the account is
// deactivated, so no fresh recovery codes land on a dead login. (remove_user
// soft-deletes: is_active=FALSE + DELETE codes; the subsequent regenerate's
// FOR UPDATE matches 0 active rows and returns UserNotFound before any INSERT.)
TEST_CASE("AuthDB MFA: regenerate refuses a deactivated account (no live codes)",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("gone", "h", "s", yuzu::server::auth::Role::user).has_value());
    REQUIRE(
        h.db.mfa_regenerate_recovery_codes("gone", std::nullopt).has_value()); // seed a live set
    REQUIRE(h.db.remove_user("gone").has_value());                   // deactivate

    auto r = h.db.mfa_regenerate_recovery_codes("gone", std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == AuthDBError::UserNotFound);
    // mfa_status on a deactivated account also returns UserNotFound — there is no
    // active row to carry recovery codes, so none were (or could be) reissued.
    CHECK_FALSE(h.db.mfa_status("gone").has_value());
}

// #4058 residual: a deactivated account's recovery code must not be consumable.
// remove_user() DELETEs the codes, which would hide the gap, so this deactivates
// by raw UPDATE and leaves the code rows in place — the out-of-band state the
// `is_active` guard exists for. Both the candidate SELECT and the consuming statement carry the
// guard; this case pins the SELECT side (an inactive account yields no candidate, so the consuming
// statement never runs). The in-lock side is pinned by the "deactivated between the scan and the
// lock" section of "AuthDB recovery consume takes the users row lock first ...".
TEST_CASE("AuthDB MFA: recovery code is not consumable on an inactive account (#4058)",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("deadrec", "h", "s", yuzu::server::auth::Role::user).has_value());
    auto codes = h.db.mfa_regenerate_recovery_codes("deadrec", std::nullopt);
    REQUIRE(codes.has_value());
    REQUIRE(codes->size() == 10);

    const char* v[] = {"deadrec"};
    auto exec = [&](const char* sql) {
        PgResult r{PQexecParams(h.conn.get(), sql, 1, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.ok());
        return r;
    };
    // #6079: consuming a code needs an enrolled factor (the consuming statement reads the factor
    // generation under the row lock), so enrol by raw UPDATE; otherwise the later acceptance
    // would fail for the wrong reason and the case would no longer isolate the `is_active` guard.
    exec("UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = $1");
    exec("UPDATE auth.users SET is_active = FALSE WHERE username = $1");

    // Inactive: a valid, unconsumed code is refused as "no match" (not an error).
    auto refused = h.db.mfa_consume_recovery_code("deadrec", codes->front());
    REQUIRE(refused.has_value());
    CHECK_FALSE(refused->ok);

    // ...and the row was not burned.
    auto unconsumed = exec("SELECT COUNT(*) FROM auth.mfa_recovery_codes "
                           "WHERE username = $1 AND consumed_at IS NULL");
    CHECK(std::string(PQgetvalue(unconsumed.get(), 0, 0)) == "10");

    // Reactivated: the same code works again (the guard keys on is_active, nothing else).
    exec("UPDATE auth.users SET is_active = TRUE WHERE username = $1");
    auto accepted = h.db.mfa_consume_recovery_code("deadrec", codes->front());
    REQUIRE(accepted.has_value());
    CHECK(accepted->ok);
}

// ── MFA enroll -> verify round trip THROUGH SecretCodec ──────────────────

TEST_CASE("AuthDB MFA enroll -> verify round trip is envelope-encrypted end to end",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("mfauser", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto pre = h.db.mfa_status("mfauser");
    REQUIRE(pre.has_value());
    CHECK_FALSE(pre->enrolled);

    auto init = h.db.mfa_init_enrollment("mfauser", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    CHECK_FALSE(init->secret_base32.empty());
    CHECK(init->otpauth_uri.find("otpauth://") == 0);

    // The secret is genuinely encrypted at rest — the raw column bytes must
    // NOT equal the plaintext secret we were handed.
    auto raw_secret = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw_secret.has_value());
    auto stored_hex = read_secret_hex(h.conn.get(), "mfauser");
    CHECK_FALSE(stored_hex.empty());

    // Re-init while still provisional REUSES the same secret (idempotent).
    auto init2 = h.db.mfa_init_enrollment("mfauser", "Yuzu", std::nullopt);
    REQUIRE(init2.has_value());
    CHECK(init2->secret_base32 == init->secret_base32);

    auto secret_view =
        std::string_view(reinterpret_cast<const char*>(raw_secret->data()), raw_secret->size());
    auto now = std::chrono::system_clock::now();
    auto counter = yuzu::server::mfa::current_counter(now);
    auto code = yuzu::server::mfa::generate(secret_view, counter);

    auto verify = h.db.mfa_verify_enrollment("mfauser", code, std::nullopt);
    REQUIRE(verify.has_value());
    CHECK(verify->recovery_codes.size() == 10);

    // Enrolling twice is rejected.
    auto redo = h.db.mfa_init_enrollment("mfauser", "Yuzu", std::nullopt);
    REQUIRE_FALSE(redo.has_value());
    CHECK(redo.error() == AuthDBError::MfaAlreadyEnrolled);

    auto status = h.db.mfa_status("mfauser");
    REQUIRE(status.has_value());
    CHECK(status->enrolled);
    CHECK(status->recovery_codes_remaining == 10);

    // A fresh code at the NEXT step (replay protection rejects re-using the
    // enrollment counter) verifies for login.
    auto code2 = yuzu::server::mfa::generate(secret_view, counter + 1);
    auto login = h.db.mfa_verify_login_code("mfauser", code2);
    REQUIRE(login.has_value());
    CHECK(login->ok);

    // A wrong code is a clean `false`, not an error.
    auto wrong = h.db.mfa_verify_login_code("mfauser", "000000");
    REQUIRE(wrong.has_value());
    CHECK_FALSE(wrong->ok);

    REQUIRE(h.db.mfa_disable("mfauser").has_value());
    auto after_disable = h.db.mfa_status("mfauser");
    REQUIRE(after_disable.has_value());
    CHECK_FALSE(after_disable->enrolled);
}

// ── mfa_status result contract (unchanged by the single-lease restructure) ──────
//
// mfa_status is now on the hot path of the pre-routing MFA step-up chokepoint
// (every gated request), so its result shape is pinned across every row state.

namespace {
// Enrol `username` end to end through the real codec.
void enrol_user(AuthDB& db, const std::string& username) {
    REQUIRE(db.upsert_user(username, "h", "s", yuzu::server::auth::Role::user).has_value());
    auto init = db.mfa_init_enrollment(username, "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw.has_value());
    auto view = std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size());
    auto code = yuzu::server::mfa::generate(
        view, yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));
    REQUIRE(db.mfa_verify_enrollment(username, code, std::nullopt).has_value());
}
} // namespace

TEST_CASE("AuthDB mfa_status: result contract per row state (enrolled / not enrolled / "
          "mid-enrollment / unknown / invalid)",
          "[pg][auth_db][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    // Enrolled: enrolled flag, an enrollment timestamp, and the full recovery set.
    enrol_user(h.db, "stat_enrolled");
    auto enrolled = h.db.mfa_status("stat_enrolled");
    REQUIRE(enrolled.has_value());
    CHECK(enrolled->enrolled);
    CHECK_FALSE(enrolled->enrolled_at.empty());
    CHECK(enrolled->disabled_at.empty());
    CHECK(enrolled->recovery_codes_remaining == 10);

    // Not enrolled: a plain account with no MFA state at all.
    REQUIRE(h.db.upsert_user("stat_plain", "h", "s", yuzu::server::auth::Role::user).has_value());
    auto plain = h.db.mfa_status("stat_plain");
    REQUIRE(plain.has_value());
    CHECK_FALSE(plain->enrolled);
    CHECK(plain->enrolled_at.empty());
    CHECK(plain->recovery_codes_remaining == 0);

    // Mid-enrollment: a provisional secret is set but mfa_enrolled_at is NULL.
    // That is NOT enrolled (and must not need the secret to decrypt).
    REQUIRE(h.db.upsert_user("stat_mid", "h", "s", yuzu::server::auth::Role::user).has_value());
    REQUIRE(h.db.mfa_init_enrollment("stat_mid", "Yuzu", std::nullopt).has_value());
    REQUIRE_FALSE(read_secret_hex(h.conn.get(), "stat_mid").empty());
    auto mid = h.db.mfa_status("stat_mid");
    REQUIRE(mid.has_value());
    CHECK_FALSE(mid->enrolled);
    CHECK(mid->enrolled_at.empty());
    CHECK(mid->recovery_codes_remaining == 0);

    // Unknown user / invalid username keep their distinct errors.
    auto unknown = h.db.mfa_status("stat_nobody");
    REQUIRE_FALSE(unknown.has_value());
    CHECK(unknown.error() == AuthDBError::UserNotFound);
    auto invalid = h.db.mfa_status("bad name!");
    REQUIRE_FALSE(invalid.has_value());
    CHECK(invalid.error() == AuthDBError::InvalidUsername);

    // Fail-closed is preserved: an enrolled row whose secret cannot decrypt is
    // SecretUnavailable, never enrolled=false.
    corrupt_secret(h.conn.get(), "stat_enrolled");
    auto corrupt = h.db.mfa_status("stat_enrolled");
    REQUIRE_FALSE(corrupt.has_value());
    CHECK(corrupt.error() == AuthDBError::SecretUnavailable);
}

// Regression: mfa_status used to hold its first pool lease while acquiring a
// SECOND for the recovery-code count. On a saturated pool (every worker inside
// mfa_status, as under the step-up chokepoint) that starves itself. With a
// pool of exactly one connection the nested acquire can NEVER succeed, so the
// count was silently dropped to 0 (the best-effort branch swallowing the
// failed acquire). One lease must be enough: the count is present.
TEST_CASE("AuthDB mfa_status: completes on a single-connection pool (no nested lease)",
          "[pg][auth_db][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    enrol_user(h.db, "nest_user");

    PgPool tiny{PgPool::Options{.conninfo = db.dsn(), .size = 1}};
    REQUIRE(tiny.valid());
    // A codec registers a secret column once, so the second AuthDB needs its own
    // (same provider, so it resolves the KEK the Harness codec minted).
    SecretCodec tiny_codec(h.provider);
    AuthDB tiny_db{tiny, tiny_codec, /*cleanup_interval_secs=*/0};
    REQUIRE(tiny_db.is_open());
    REQUIRE(tiny_codec.init(h.conn.get()).has_value());

    auto status = tiny_db.mfa_status("nest_user");

    REQUIRE(status.has_value());
    CHECK(status->enrolled);
    // The discriminator: the count is best-effort and falls back to 0 if a second lease is
    // attempted on the one-connection pool and fails. Elapsed time is NOT asserted:
    // try_acquire_for fast-fails on saturation, so a nested acquire does not reliably stall, and
    // a wall-clock bound would only add a flake risk on a loaded runner.
    CHECK(status->recovery_codes_remaining == 10);
    // The lease was returned.
    CHECK(tiny.in_use() == 0);
}

// ── #3762: enrollment double-verify is atomic — one winner, no orphaned codes ──
//
// `mfa_verify_enrollment`'s pre-txn `mfa_status().enrolled` check and its enrollment
// UPDATE are not atomic; the guard predicate `AND mfa_enrolled_at IS NULL` closes the
// window where two concurrent verifies of one enrollment code both stamp `enrolled_at`
// and both run `regenerate_recovery_codes_locked` (DELETE-all + INSERT) — the loser
// deleting the winner's just-issued set. Exactly one caller must get 10 codes; the loser
// must be graded `MfaAlreadyEnrolled` (NOT a false `WriteFailed`/503 from the classify
// branch); and the PERSISTED set must be the winner's (a winner code must still consume).
// Assert on COUNTS, not which thread wins, so the test is deterministic; each thread
// writes only its own codes slot (via a distinct pointer), so there is no shared mutation.
TEST_CASE("AuthDB MFA: concurrent enrollment verify enrolls exactly once, no orphaned "
          "recovery codes",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()}; // pool size 4 — enough for two concurrent verifies
    REQUIRE(h.db.upsert_user("enrollrace", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("enrollrace", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw_secret = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw_secret.has_value());
    auto secret_view =
        std::string_view(reinterpret_cast<const char*>(raw_secret->data()), raw_secret->size());
    auto counter = yuzu::server::mfa::current_counter(std::chrono::system_clock::now());
    auto code = yuzu::server::mfa::generate(secret_view, counter);

    std::atomic<int> ok{0};
    std::atomic<int> already{0};   // MfaAlreadyEnrolled — the intended loser outcome
    std::atomic<int> other_err{0}; // any other error (e.g. a false WriteFailed/503)
    std::atomic<bool> go{false};
    std::vector<std::string> v1, v2;
    auto submit = [&](std::vector<std::string>* slot) {
        while (!go.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        auto r = h.db.mfa_verify_enrollment("enrollrace", code, std::nullopt);
        if (r.has_value()) {
            *slot = r->recovery_codes;
            ok.fetch_add(1, std::memory_order_relaxed);
        } else if (r.error() == AuthDBError::MfaAlreadyEnrolled) {
            already.fetch_add(1, std::memory_order_relaxed);
        } else {
            other_err.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::thread t1(submit, &v1);
    std::thread t2(submit, &v2);
    go.store(true, std::memory_order_release);
    t1.join();
    t2.join();

    // Exactly one enrollment; the loser is graded MfaAlreadyEnrolled — never a false
    // WriteFailed/503, and never a second success.
    CHECK(ok.load() == 1);
    CHECK(already.load() == 1);
    CHECK(other_err.load() == 0);

    const std::vector<std::string>& winner = v1.empty() ? v2 : v1;
    REQUIRE(winner.size() == 10);

    // Anti-orphan: the persisted set is the winner's — 10 remain, and a winner code
    // consumes (it would fail if the loser had regenerated over it).
    auto status = h.db.mfa_status("enrollrace");
    REQUIRE(status.has_value());
    CHECK(status->enrolled);
    CHECK(status->recovery_codes_remaining == 10);
    CHECK(h.db.mfa_consume_recovery_code("enrollrace", winner[0]).value().ok);
}

// ── #3762: white-box coverage of the enrollment guard's WHERE predicate ─────
//
// The concurrency test above proves exactly-once end-to-end, but the loser can be
// caught by the pre-txn `mfa_status().enrolled` check before ever reaching the guarded
// UPDATE, so it does not deterministically exercise the guard's own 0-row branch. This
// pins every predicate clause directly against a seeded row. The guard binds the commit to
// the EXACT secret blob the verify authenticated against (`mfa_totp_secret = decode($3,
// 'hex')`), so a row is claimed ONLY when it is active, still provisional (`mfa_enrolled_at
// IS NULL`), and its stored secret is byte-identical to the loaded one. It rejects,
// deterministically: deactivated, already-enrolled, disabled (secret NULLed), and ROTATED
// (a concurrent disable+init put a DIFFERENT secret B in the column — a bare `IS NOT NULL`
// would wrongly match B and enrol over an unverified secret; #3781 review). It mirrors the
// exact predicate from `mfa_verify_enrollment`; a drift between the two is the thing to
// notice. Each `run_guard()` match stamps `mfa_enrolled_at`, so state is reset per case.
TEST_CASE("AuthDB MFA: enrollment guard claims only the row whose stored secret still "
          "matches the verified one; rejects rotated / disabled / enrolled / deactivated",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("enrollguard", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto set_col = [&](const char* sql) {
        const char* v[] = {"enrollguard"};
        PgResult r{PQexecParams(h.conn.get(), sql, 1, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.ok());
    };
    // A provisional pending-enrollment candidate: active, enrolled_at NULL, secret present.
    auto make_provisional = [&] {
        set_col("UPDATE auth.users SET is_active = TRUE, mfa_enrolled_at = NULL, "
                "mfa_totp_secret = decode('0011223344','hex') WHERE username = $1");
    };
    // The exact guard from mfa_verify_enrollment, bound to the verified secret's hex ($3).
    auto run_guard = [&](const char* bound_secret_hex) -> int {
        const char* v[] = {"7", "enrollguard", bound_secret_hex};
        PgResult r{PQexecParams(
            h.conn.get(),
            "UPDATE auth.users SET mfa_enrolled_at = now(), mfa_last_counter = $1, updated_at = now() "
            "WHERE username = $2 AND is_active = TRUE AND mfa_enrolled_at IS NULL "
            "AND mfa_totp_secret = decode($3, 'hex') RETURNING id",
            3, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return PQntuples(r.get());
    };

    const char* kSecretA = "0011223344";        // what make_provisional() seeds (verified)
    const char* kSecretB = "aabbccddee";         // a different, rotated secret

    make_provisional();
    CHECK(run_guard(kSecretA) == 1); // still holding A -> claimed (stamps enrolled_at)
    CHECK(run_guard(kSecretA) == 0); // now enrolled -> rejected

    // Rotated: a concurrent disable+init replaced the secret with B while still provisional.
    // The verify authenticated against A, so the guard bound to A must reject B -- a bare
    // `IS NOT NULL` would wrongly match B and enrol over an unverified secret (#3781).
    make_provisional();
    set_col("UPDATE auth.users SET mfa_totp_secret = decode('aabbccddee','hex') WHERE username = $1");
    CHECK(run_guard(kSecretA) == 0); // B != A -> rejected
    CHECK(run_guard(kSecretB) == 1); // a verify of B would, of course, claim it

    // Disabled: mfa_disable NULLs the secret. NULL != A -> rejected.
    make_provisional();
    set_col("UPDATE auth.users SET mfa_enrolled_at = NULL, mfa_totp_secret = NULL WHERE username = $1");
    CHECK(run_guard(kSecretA) == 0);

    // Deactivated: is_active = FALSE rejects.
    make_provisional();
    set_col("UPDATE auth.users SET is_active = FALSE WHERE username = $1");
    CHECK(run_guard(kSecretA) == 0);
}

// ── #3808: the 0-row classifier grades a lost enroll-verify race by its real cause ──
//
// When the guarded UPDATE above matches nothing, `mfa_verify_enrollment` runs ONE classify
// SELECT and maps its four facts through the pure `detail::classify_enroll_verify_miss`.
// The REAL race is driven by the test further below. These two pin the halves separately:
// the precedence ladder over every boolean combination, and the classify SELECT's facts
// against seeded rows. NOTE the facts test runs a hand-copied MIRROR of the production
// SELECT: it documents the SQL's semantics and CANNOT detect the production statement
// drifting (mutating the production SQL leaves it green). The real-race test below is the
// guard for that; do not cite this one as closure evidence.
// The point of the whole ladder: a benign concurrent cancel must NOT land on WriteFailed,
// which `is_store_unavailable()` routes to a false 503 + degrade metric.
TEST_CASE("AuthDB MFA: classify_enroll_verify_miss precedence covers every combination (#3808)",
          "[auth_db][mfa]") {
    using yuzu::server::AuthDBError;
    using yuzu::server::detail::classify_enroll_verify_miss;
    for (int bits = 0; bits < 16; ++bits) {
        const bool active = (bits & 8) != 0;
        const bool enrolled = (bits & 4) != 0;
        const bool cred = (bits & 2) != 0;
        const bool secret_differs = (bits & 1) != 0;
        AuthDBError want = AuthDBError::WriteFailed; // inactive, or nothing explains the miss
        if (active) {
            if (enrolled)
                want = AuthDBError::MfaAlreadyEnrolled;
            else if (cred)
                want = AuthDBError::CredentialChanged; // outranks a cancel: a reset wipes the secret
            else if (secret_differs)
                want = AuthDBError::MfaEnrollmentCancelled;
        }
        CAPTURE(bits);
        CHECK(classify_enroll_verify_miss(active, enrolled, cred, secret_differs) == want);
    }
    // The new outcome is a business result, never a store outage.
    CHECK_FALSE(yuzu::server::is_store_unavailable(AuthDBError::MfaEnrollmentCancelled));
}

TEST_CASE("AuthDB MFA: enroll-verify classify SELECT reports a disabled or rotated secret (#3808)",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("enrollclass", "anchorhash", "s", yuzu::server::auth::Role::user)
                .has_value());

    auto set_col = [&](const char* sql) {
        const char* v[] = {"enrollclass"};
        PgResult r{PQexecParams(h.conn.get(), sql, 1, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.ok());
    };
    auto provisional = [&] {
        set_col("UPDATE auth.users SET is_active = TRUE, mfa_enrolled_at = NULL, "
                "mfa_totp_secret = decode('0011223344','hex') WHERE username = $1");
    };
    // The exact classify statement from mfa_verify_enrollment: $2 = credential anchor,
    // $3 = hex of the secret that was loaded and verified.
    struct Facts {
        bool active, enrolled, cred_changed, secret_differs;
    };
    auto classify = [&](const char* anchor, const char* loaded_hex) -> Facts {
        const char* v[] = {"enrollclass", anchor, loaded_hex};
        PgResult r{PQexecParams(h.conn.get(),
                                "SELECT is_active, (mfa_enrolled_at IS NOT NULL), "
                                "(password_hash IS DISTINCT FROM $2), "
                                "(mfa_totp_secret IS DISTINCT FROM decode($3, 'hex')) "
                                "FROM auth.users WHERE username = $1",
                                3, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(r.get()) == 1);
        auto b = [&](int c) { return std::string(PQgetvalue(r.get(), 0, c)) == "t"; };
        return {b(0), b(1), b(2), b(3)};
    };
    const char* kLoadedA = "0011223344";

    // Untouched provisional row: no fact set, so a miss would be unexplained (WriteFailed).
    provisional();
    auto f = classify("anchorhash", kLoadedA);
    CHECK((f.active && !f.enrolled && !f.cred_changed && !f.secret_differs));

    // Plain disable: mfa_disable NULLed the secret -> secret_differs (NULL IS DISTINCT FROM A).
    provisional();
    set_col("UPDATE auth.users SET mfa_totp_secret = NULL WHERE username = $1");
    f = classify("anchorhash", kLoadedA);
    CHECK((f.active && !f.enrolled && !f.cred_changed && f.secret_differs));

    // Disable + re-init: a different provisional secret B -> secret_differs.
    provisional();
    set_col("UPDATE auth.users SET mfa_totp_secret = decode('aabbccddee','hex') WHERE username = $1");
    f = classify("anchorhash", kLoadedA);
    CHECK((f.active && !f.enrolled && !f.cred_changed && f.secret_differs));

    // Password reset also wipes the secret: BOTH facts are set, and the ladder lets
    // CredentialChanged win (covered by the precedence test above).
    provisional();
    set_col("UPDATE auth.users SET mfa_totp_secret = NULL, password_hash = 'newhash' WHERE username = $1");
    f = classify("anchorhash", kLoadedA);
    CHECK((f.active && !f.enrolled && f.cred_changed && f.secret_differs));

    // Enrolled by a concurrent winner.
    provisional();
    set_col("UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = $1");
    f = classify("anchorhash", kLoadedA);
    CHECK((f.active && f.enrolled));

    // Deactivated: the ladder's first rung (WriteFailed) keys off this.
    provisional();
    set_col("UPDATE auth.users SET is_active = FALSE WHERE username = $1");
    f = classify("anchorhash", kLoadedA);
    CHECK_FALSE(f.active);
}

// ── #3808: the REAL race, through the real mfa_verify_enrollment ─────────────
//
// The two tests above pin the ladder and the classify SELECT's facts separately. This one
// drives the actual production path: a committed `mfa_disable` (or disable + re-init) landing
// BETWEEN the verify's secret load and its guarded UPDATE. `run_enroll_verify_race` holds a row
// lock so the UPDATE queues, rendezvouses on pg_stat_activity (no sleeps), commits the
// interference, and the released UPDATE re-evaluates its WHERE to 0 rows. The grade it gets
// decides whether the operator sees a benign "cancelled" or a false store-outage 503.
TEST_CASE("AuthDB MFA: a disable that lands inside enroll-verify is MfaEnrollmentCancelled, "
          "not a store outage (#3808)",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};

    struct Outcome {
        std::optional<AuthDBError> error;
        bool enrolled_after = true;
    };
    // Enrol `user` up to (but not through) the verify, race `interfering_sql` into the window,
    // and report what the verify returned plus whether the row ended up enrolled.
    auto race = [&](const std::string& user, std::initializer_list<const char*> interfering_sql) {
        REQUIRE(h.db.upsert_user(user, "pwhash", "s", yuzu::server::auth::Role::user).has_value());
        auto init = h.db.mfa_init_enrollment(user, "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        auto raw = yuzu::server::mfa::base32_decode(init->secret_base32);
        REQUIRE(raw.has_value());
        const auto code = yuzu::server::mfa::generate(
            std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()),
            yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));

        Outcome out;
        const bool queued = yuzu::test::run_enroll_verify_race(db.dsn(), user, interfering_sql, [&] {
            auto r = h.db.mfa_verify_enrollment(user, code, std::nullopt);
            if (!r.has_value())
                out.error = r.error();
            else
                out.error.reset();
        });
        // The victim's UPDATE was really queued behind the lock, so the 0-row branch ran.
        REQUIRE(queued);

        const char* v[] = {user.c_str()};
        PgResult e{PQexecParams(h.conn.get(),
                                "SELECT (mfa_enrolled_at IS NOT NULL) FROM auth.users WHERE "
                                "username = $1",
                                1, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(e.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(e.get()) == 1);
        out.enrolled_after = std::string(PQgetvalue(e.get(), 0, 0)) == "t";
        return out;
    };

    // What mfa_disable does to the row: secret and enrolled_at both NULL.
    const char* const kDisable =
        "UPDATE auth.users SET mfa_totp_secret = NULL, mfa_enrolled_at = NULL WHERE username = $1";

    SECTION("plain disable -> cancelled, nothing enrolled, not a store outage") {
        auto o = race("raceplain", {kDisable});
        REQUIRE(o.error.has_value());
        CHECK(*o.error == AuthDBError::MfaEnrollmentCancelled);
        CHECK_FALSE(yuzu::server::is_store_unavailable(*o.error));
        CHECK_FALSE(o.enrolled_after);
    }

    SECTION("disable + re-init to a DIFFERENT secret -> cancelled, never enrolled over it") {
        auto o = race("racerotated",
                      {"UPDATE auth.users SET mfa_totp_secret = decode('aabbccddee','hex'), "
                       "mfa_enrolled_at = NULL WHERE username = $1"});
        REQUIRE(o.error.has_value());
        CHECK(*o.error == AuthDBError::MfaEnrollmentCancelled);
        CHECK_FALSE(yuzu::server::is_store_unavailable(*o.error));
        // The #3781 guarantee: the account is NOT enrolled against a secret whose code was
        // never verified.
        CHECK_FALSE(o.enrolled_after);
    }

    SECTION("a password change in the same window outranks the cancel") {
        // A reset also wipes the provisional secret, so BOTH facts are true; the uniform-401
        // CredentialChanged refusal must win.
        auto o = race("racecred",
                      {kDisable, "UPDATE auth.users SET password_hash = 'changedhash' WHERE "
                                 "username = $1"});
        REQUIRE(o.error.has_value());
        CHECK(*o.error == AuthDBError::CredentialChanged);
        CHECK_FALSE(o.enrolled_after);
    }

    SECTION("an interference that changes nothing keeps the victim's success (control)") {
        // Same lock-and-release dance with a no-op "interference": the guard must still let a
        // legitimate verify through, proving the cancel above comes from the row change and not
        // from the lock choreography itself.
        auto o = race("racecontrol", {"UPDATE auth.users SET updated_at = now() WHERE username = $1"});
        CHECK_FALSE(o.error.has_value());
        CHECK(o.enrolled_after);
    }
}

// ── #3762: the enrollment guard must NOT wedge a legitimate re-enroll ───────
//
// The `mfa_enrolled_at IS NULL` guard is safe against blocking a post-disable
// re-enroll ONLY because the un-enroll paths NULL `mfa_enrolled_at`. This pins the
// `mfa_disable` path specifically (the primary un-enroll path): enroll → disable →
// re-enroll must yield a fresh 10-code set. A future `mfa_disable` variant that forgot
// to clear the column would wedge re-enrollment into a permanent MfaAlreadyEnrolled, and
// this test is what catches it. (Soft-delete also NULLs the column, but is not exercised
// here — a re-enroll through that path additionally requires reactivation.)
TEST_CASE("AuthDB MFA: disable then re-enroll succeeds — the guard does not wedge re-enroll",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("reenroll", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto enroll_once = [&]() {
        auto init = h.db.mfa_init_enrollment("reenroll", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        auto raw = yuzu::server::mfa::base32_decode(init->secret_base32);
        REQUIRE(raw.has_value());
        auto sv = std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size());
        auto code = yuzu::server::mfa::generate(
            sv, yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));
        auto verify = h.db.mfa_verify_enrollment("reenroll", code, std::nullopt);
        REQUIRE(verify.has_value());
        CHECK(verify->recovery_codes.size() == 10);
    };

    enroll_once();
    REQUIRE(h.db.mfa_disable("reenroll").has_value());
    auto disabled = h.db.mfa_status("reenroll");
    REQUIRE(disabled.has_value());
    CHECK_FALSE(disabled->enrolled); // mfa_disable NULLed mfa_enrolled_at

    // Re-enroll from scratch: a fresh secret + code must be accepted, proving the guard
    // did not permanently latch on the prior enrollment.
    enroll_once();
    auto reenrolled = h.db.mfa_status("reenroll");
    REQUIRE(reenrolled.has_value());
    CHECK(reenrolled->enrolled);
    CHECK(reenrolled->recovery_codes_remaining == 10);
}

// ── #2399: a single valid TOTP code is consumed AT MOST ONCE, even under two
//    concurrent submissions ─────────────────────────────────────────────────
//
// `mfa_verify_login_code` is a `SELECT ... FOR UPDATE` transaction whose
// counter advance is additionally guarded by `WHERE mfa_last_counter < $matched
// RETURNING`. Two mechanisms, one invariant: the same code cannot pass twice.
// This exercises it end-to-end against live PG with the pool handing each
// thread its own connection — the row lock serializes them, and the monotonic
// WHERE is the belt to that lock's suspenders. Assert on the COUNT (exactly one
// success), not on which thread wins, so the test is deterministic.
TEST_CASE("AuthDB MFA: concurrent submission of one valid code succeeds exactly once",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()}; // pool size 4 — enough for two concurrent verifies
    REQUIRE(h.db.upsert_user("racer", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("racer", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw_secret = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw_secret.has_value());
    auto secret_view =
        std::string_view(reinterpret_cast<const char*>(raw_secret->data()), raw_secret->size());
    auto counter = yuzu::server::mfa::current_counter(std::chrono::system_clock::now());
    // Complete enrollment at `counter`; the login code is the NEXT step so the
    // enrollment counter's own replay protection does not reject it.
    REQUIRE(h.db.mfa_verify_enrollment("racer", yuzu::server::mfa::generate(secret_view, counter), std::nullopt)
                .has_value());
    auto login_code = yuzu::server::mfa::generate(secret_view, counter + 1);

    std::atomic<int> ok{0};
    std::atomic<int> rejected{0};
    std::atomic<int> errored{0};
    std::atomic<bool> go{false};
    auto submit = [&] {
        while (!go.load(std::memory_order_acquire)) {
            std::this_thread::yield(); // start barrier — yield (not busy-spin) so two
                                       // spinners don't burn a core on the shared 4-runner CI box
        }
        auto r = h.db.mfa_verify_login_code("racer", login_code);
        if (!r.has_value())
            errored.fetch_add(1, std::memory_order_relaxed);
        else if (r->ok)
            ok.fetch_add(1, std::memory_order_relaxed);
        else
            rejected.fetch_add(1, std::memory_order_relaxed);
    };
    std::thread t1(submit);
    std::thread t2(submit);
    go.store(true, std::memory_order_release);
    t1.join();
    t2.join();

    // Exactly one submission burns the code; the other is a clean `false`
    // (already-consumed), never a second success and never a store error.
    CHECK(ok.load() == 1);
    CHECK(rejected.load() == 1);
    CHECK(errored.load() == 0);

    // And the code stays burned for any later attempt.
    auto replay = h.db.mfa_verify_login_code("racer", login_code);
    REQUIRE(replay.has_value());
    CHECK_FALSE(replay->ok);
}

// ── #2399: white-box coverage of the monotonic guard's WHERE predicate ──────
//
// The concurrency test above proves single-consumption end-to-end, but under
// the production `FOR UPDATE` lock the guard's own zero-rows branch is
// unreachable (verify_window rejects a replay before the UPDATE runs). This
// test exercises the guard clause DIRECTLY against a seeded row so BOTH
// outcomes — a forward advance (1 row) and a non-forward reject (0 rows) — are
// deterministically pinned. It mirrors the exact `mfa_last_counter < $matched`
// predicate from `mfa_verify_login_code`; a drift between the two is the thing
// to notice.
TEST_CASE("AuthDB MFA: monotonic counter guard accepts a forward advance, rejects "
          "a non-forward one",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("guardrow", "h", "s", yuzu::server::auth::Role::user).has_value());

    // Seed the stored counter at 100.
    {
        const char* v[] = {"guardrow"};
        PgResult seed{PQexecParams(h.conn.get(),
                                   "UPDATE auth.users SET mfa_last_counter = 100 WHERE username = $1",
                                   1, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(seed.ok());
    }

    // The exact monotonic predicate from mfa_verify_login_code, keyed by username
    // for the test's convenience (production keys by id — the `mfa_last_counter <
    // $1 RETURNING` clause is identical). Returns the row count the guard yields.
    auto run_guard = [&](const char* matched) -> int {
        const char* v[] = {matched, "guardrow"};
        PgResult r{PQexecParams(
            h.conn.get(),
            "UPDATE auth.users SET mfa_last_counter = $1, last_login_at = now() "
            "WHERE username = $2 AND mfa_last_counter < $1 RETURNING id",
            2, nullptr, v, nullptr, nullptr, 0)};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return PQntuples(r.get());
    };

    CHECK(run_guard("101") == 1); // forward advance (101 > 100): matches the one row
    CHECK(run_guard("101") == 0); // equal (101 == stored-now-101): non-forward → rejected
    CHECK(run_guard("50") == 0);  // backward (50 < 101): rejected
    CHECK(run_guard("102") == 1); // a further forward advance (102 > 101) is accepted
}

// ── ★ fail-closed: corrupted/undecryptable secret NEVER reads as "not
//    enrolled" or "code didn't match" ─────────────────────────────────────

TEST_CASE("AuthDB MFA fail-closed: corrupted ENROLLED secret -> SecretUnavailable, never "
          "'not enrolled'",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("corrupt1", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("corrupt1", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw_secret = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw_secret.has_value());
    auto secret_view =
        std::string_view(reinterpret_cast<const char*>(raw_secret->data()), raw_secret->size());
    auto counter = yuzu::server::mfa::current_counter(std::chrono::system_clock::now());
    auto code = yuzu::server::mfa::generate(secret_view, counter);
    REQUIRE(h.db.mfa_verify_enrollment("corrupt1", code, std::nullopt).has_value());

    corrupt_secret(h.conn.get(), "corrupt1");

    // mfa_status must surface SecretUnavailable — NEVER enrolled=false.
    auto status = h.db.mfa_status("corrupt1");
    REQUIRE_FALSE(status.has_value());
    CHECK(status.error() == AuthDBError::SecretUnavailable);

    // mfa_verify_login_code must surface SecretUnavailable — NEVER a silent
    // `false` indistinguishable from "wrong code".
    auto login = h.db.mfa_verify_login_code("corrupt1", "123456");
    REQUIRE_FALSE(login.has_value());
    CHECK(login.error() == AuthDBError::SecretUnavailable);
}

// ── 2026-07-25 review regressions (HIGH #1 / HIGH #2) ────────────────────────
//
// Both of these row states were previously graded as ordinary business
// outcomes ("wrong code" / "no secret"), which is what let a broken second
// factor look like a user typo and a store outage look like a fresh
// enrollment. They are asserted separately from the corrupted-blob cases
// above because they take different branches.

TEST_CASE("AuthDB MFA fail-closed: ENROLLED but NULL secret is SecretUnavailable, never a "
          "silent 'wrong code'",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("nullsec1", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("nullsec1", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw_secret = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw_secret.has_value());
    auto secret_view =
        std::string_view(reinterpret_cast<const char*>(raw_secret->data()), raw_secret->size());
    auto counter = yuzu::server::mfa::current_counter(std::chrono::system_clock::now());
    REQUIRE(h.db.mfa_verify_enrollment("nullsec1", yuzu::server::mfa::generate(secret_view, counter), std::nullopt)
                .has_value());

    null_secret_keep_enrolled(h.conn.get(), "nullsec1");

    // mfa_status graded this correctly all along...
    auto status = h.db.mfa_status("nullsec1");
    REQUIRE_FALSE(status.has_value());
    CHECK(status.error() == AuthDBError::SecretUnavailable);

    // ...but mfa_verify_login_code folded it into `false`, i.e. "wrong code",
    // so every login attempt failed with no signal that the second factor had
    // become unreadable. It must now agree with mfa_status.
    auto login = h.db.mfa_verify_login_code("nullsec1", "123456");
    REQUIRE_FALSE(login.has_value());
    CHECK(login.error() == AuthDBError::SecretUnavailable);
    CHECK(yuzu::server::is_store_unavailable(login.error()));
}

// Inject a statement-level failure that hits ONLY `load_mfa_row`. Its SELECT
// is the sole MFA read that touches `mfa_last_counter`, so dropping that
// column leaves `mfa_status` (which runs first in both call sites below)
// working while load_mfa_row's statement comes back non-PGRES_TUPLES_OK —
// exactly the outage shape HIGH #2 says used to be indistinguishable from
// "this user has no secret". Each test gets its own cloned DB, so the DDL is
// contained.
void break_load_mfa_row_only(PGconn* conn) {
    PgResult res{PQexec(conn, "ALTER TABLE auth.users DROP COLUMN mfa_last_counter")};
    REQUIRE(res.ok());
}

TEST_CASE("AuthDB MFA fail-closed: a FAILED secret read is not 'no secret' — init refuses to "
          "mint over a live provisional secret",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("qfail1", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("qfail1", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto before_hex = read_secret_hex(h.conn.get(), "qfail1");
    REQUIRE_FALSE(before_hex.empty());

    break_load_mfa_row_only(h.conn.get());

    // Before the fix the failed statement returned the same empty answer as
    // "no provisional secret", and this call minted a FRESH secret over the
    // live one — silently invalidating a QR the operator had already scanned.
    auto reinit = h.db.mfa_init_enrollment("qfail1", "Yuzu", std::nullopt);
    REQUIRE_FALSE(reinit.has_value());
    // The reuse guard preserves the actual store-unavailable error (here
    // QueryFailed — a failed statement, not an acquire timeout) rather than
    // flattening to WriteFailed, so the enroll-init degrade metric labels the
    // reason correctly (#2396 adv-review CDX-P2-03). Still fail-closed.
    CHECK(reinit.error() == AuthDBError::QueryFailed);
    CHECK(yuzu::server::is_store_unavailable(reinit.error()));

    // The decisive assertion: the stored bytes are untouched.
    CHECK(read_secret_hex(h.conn.get(), "qfail1") == before_hex);
}

TEST_CASE("AuthDB MFA fail-closed: a FAILED secret read surfaces as a store outage, not "
          "UserNotFound",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("qfail2", "h", "s", yuzu::server::auth::Role::user).has_value());
    REQUIRE(h.db.mfa_init_enrollment("qfail2", "Yuzu", std::nullopt).has_value());

    break_load_mfa_row_only(h.conn.get());

    // A 404-shaped UserNotFound would tell the caller "enroll first" and burn
    // the in-progress enrollment; the caller needs a 503-shaped retry.
    auto verify = h.db.mfa_verify_enrollment("qfail2", "123456", std::nullopt);
    REQUIRE_FALSE(verify.has_value());
    CHECK(verify.error() == AuthDBError::QueryFailed);
    CHECK(yuzu::server::is_store_unavailable(verify.error()));
}

// #2396: under a transient pool outage (every connection held), every login
// acquire fails CLOSED as StoreBusy (empty lease == StoreBusy, retry or not) —
// never a business-outcome error, never a hang, and it recovers once
// connections free (no permanent wedge). The retried decision read `mfa_status`
// returns StoreBusy AFTER exhausting its bounded retry; the lockout reads/
// writes (`lockout_status`/`record_failed_login`/`clear_failed_logins`) return
// it on a single un-retried acquire (they are deliberately not retried —
// worker-pool starvation, Gate 4 — see acquire_with_retry SCOPE). All are
// is_store_unavailable, so all 503 fail-closed, and all label a pool-acquire
// timeout as StoreBusy (-> reason=pool_acquire_timeout) rather than conflating
// it with a query error.
TEST_CASE("AuthDB login acquires fail closed as StoreBusy under pool saturation (#2396)",
          "[pg][auth_db][degrade]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("busy1", "h", "s", yuzu::server::auth::Role::user).has_value());

    // Happy path first: with the pool free the reads succeed.
    CHECK(h.db.mfa_status("busy1").has_value());
    CHECK(h.db.lockout_status("busy1").has_value());

    // Saturate the size-4 pool by holding every connection. A 2s acquire budget
    // absorbs any transient hold by AuthDB's own cleanup thread; once all four
    // are held, nothing else can hold one, so the reads below deterministically
    // find no free connection.
    std::vector<PgPool::Lease> held;
    for (int i = 0; i < 4; ++i) {
        auto lease = h.pool.try_acquire_for(std::chrono::seconds(2));
        REQUIRE(lease);
        held.push_back(std::move(lease));
    }

    // The retried decision read fails CLOSED as StoreBusy, bounded (the test
    // returns — the retry does not hang).
    auto st = h.db.mfa_status("busy1");
    REQUIRE_FALSE(st.has_value());
    CHECK(st.error() == AuthDBError::StoreBusy);
    CHECK(yuzu::server::is_store_unavailable(st.error()));

    // The un-retried lockout read/writes also report an empty lease as
    // StoreBusy (empty lease == StoreBusy) — so a pool-acquire timeout is
    // labelled pool_acquire_timeout, never conflated with a query error.
    auto lk = h.db.lockout_status("busy1");
    REQUIRE_FALSE(lk.has_value());
    CHECK(lk.error() == AuthDBError::StoreBusy);
    CHECK(yuzu::server::is_store_unavailable(lk.error()));

    auto rec = h.db.record_failed_login("busy1", 5, 900);
    REQUIRE_FALSE(rec.has_value());
    CHECK(rec.error() == AuthDBError::StoreBusy);
    CHECK(yuzu::server::is_store_unavailable(rec.error()));
    auto clr = h.db.clear_failed_logins("busy1");
    REQUIRE_FALSE(clr.has_value());
    CHECK(clr.error() == AuthDBError::StoreBusy);
    // The #8215 reservation and its refund: the same single un-retried acquire, StoreBusy.
    auto rsv = h.db.reserve_password_attempt("busy1", "203.0.113.9", {5, 100, 900});
    REQUIRE_FALSE(rsv.has_value());
    CHECK(rsv.error() == AuthDBError::StoreBusy);
    CHECK(yuzu::server::is_store_unavailable(rsv.error()));
    auto rfd = h.db.refund_password_attempt("busy1", "203.0.113.9", 1, {5, 100, 900});
    REQUIRE_FALSE(rfd.has_value());
    CHECK(rfd.error() == AuthDBError::StoreBusy);

    // Releasing the connections restores normal reads — a blip is transient,
    // not a permanent lockout.
    held.clear();
    CHECK(h.db.mfa_status("busy1").has_value());
}

// #2396 fail-closed regression (security-guardian Gate 2 HIGH): the enum change
// routed a load_mfa_row acquire-timeout to StoreBusy, which the mfa_init reuse
// guard's old `== QueryFailed` test missed — letting a transient blip fall
// through to mint-fresh over a provisional/enrolled secret. The guard now gates
// on is_store_unavailable (covers StoreBusy). This proves the SECURITY PROPERTY
// end-to-end: under a store outage, mfa_init_enrollment fails CLOSED and never
// overwrites the stored secret. (Full pool saturation is caught at the mfa_status
// pre-read, itself a StoreBusy site post-#2396; the reuse guard's StoreBusy
// coverage additionally rests on is_store_unavailable — the mapping test above —
// and on the break_load_mfa_row_only QueryFailed guard test below.)
TEST_CASE("AuthDB mfa_init_enrollment fails closed on a store outage, never overwrites the "
          "secret (#2396)",
          "[pg][auth_db][degrade][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("busymfa", "h", "s", yuzu::server::auth::Role::user).has_value());

    // Mint a provisional secret with the pool free.
    REQUIRE(h.db.mfa_init_enrollment("busymfa", "Yuzu", std::nullopt).has_value());
    const std::string before = read_secret_hex(h.conn.get(), "busymfa");
    REQUIRE_FALSE(before.empty());

    // Saturate the pool, then re-init: it must fail CLOSED as a store-unavailable
    // outcome (never a fresh mint), leaving the provisional secret byte-identical.
    std::vector<PgPool::Lease> held;
    for (int i = 0; i < 4; ++i) {
        auto lease = h.pool.try_acquire_for(std::chrono::seconds(2));
        REQUIRE(lease);
        held.push_back(std::move(lease));
    }
    auto reinit = h.db.mfa_init_enrollment("busymfa", "Yuzu", std::nullopt);
    REQUIRE_FALSE(reinit.has_value());
    CHECK(yuzu::server::is_store_unavailable(reinit.error()));

    held.clear();
    CHECK(read_secret_hex(h.conn.get(), "busymfa") == before);
}

TEST_CASE("AuthDB MFA: a genuinely NOT-enrolled user still verifies as a plain false",
          "[pg][auth_db][secrets]") {
    // Guard against over-correcting HIGH #1: only the ENROLLED-with-no-secret
    // state is SecretUnavailable. A user who never enrolled must stay an
    // ordinary `false`, or every non-MFA login would start 503-ing.
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("noenroll", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto login = h.db.mfa_verify_login_code("noenroll", "123456");
    REQUIRE(login.has_value());
    CHECK_FALSE(login->ok);
}

TEST_CASE("AuthDB MFA fail-closed: mfa_init_enrollment never mints a fresh secret over a "
          "corrupted provisional one",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("corrupt2", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("corrupt2", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());

    corrupt_secret(h.conn.get(), "corrupt2");
    auto corrupted_hex = read_secret_hex(h.conn.get(), "corrupt2");

    auto reinit = h.db.mfa_init_enrollment("corrupt2", "Yuzu", std::nullopt);
    REQUIRE_FALSE(reinit.has_value());
    CHECK(reinit.error() == AuthDBError::SecretUnavailable);

    // The stored bytes must be UNCHANGED — no fresh secret was minted over
    // the corrupted one.
    auto after_hex = read_secret_hex(h.conn.get(), "corrupt2");
    CHECK(after_hex == corrupted_hex);
}

TEST_CASE("AuthDB MFA fail-closed: mfa_verify_enrollment refuses a corrupted provisional secret",
          "[pg][auth_db][secrets]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("corrupt3", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto init = h.db.mfa_init_enrollment("corrupt3", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    corrupt_secret(h.conn.get(), "corrupt3");

    auto verify = h.db.mfa_verify_enrollment("corrupt3", "123456", std::nullopt);
    REQUIRE_FALSE(verify.has_value());
    CHECK(verify.error() == AuthDBError::SecretUnavailable);

    // The row must still read as NOT enrolled (the stamp never ran) —
    // mfa_status's documented contract only attempts to decrypt for an
    // ENROLLED row (mfa_enrolled_at set); a corrupted PROVISIONAL secret on
    // a not-yet-enrolled row is irrelevant to it (see auth_db.hpp's
    // mfa_status doc comment: "a provisional secret, if any, does not
    // count"). It must NOT surface SecretUnavailable here.
    auto status = h.db.mfa_status("corrupt3");
    REQUIRE(status.has_value());
    CHECK_FALSE(status->enrolled);
}

// ── MfaStatus enrolment state and the enrolment instant column (#6079) ───────
// `mfa_status` reports whether a factor is enrolled and the account's factor generation; the
// enrolment instant itself is the Postgres-authored `mfa_enrolled_at` column.

namespace {
std::int64_t db_now_ms(PGconn* conn) {
    PgResult r{PQexec(conn, "SELECT (extract(epoch from now())*1000)::bigint")};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return std::stoll(PQgetvalue(r.get(), 0, 0));
}

void enroll(AuthDB& db, const std::string& user) {
    auto init = db.mfa_init_enrollment(user, "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto raw = yuzu::server::mfa::base32_decode(init->secret_base32);
    REQUIRE(raw.has_value());
    const auto code = yuzu::server::mfa::generate(
        std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()),
        yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));
    REQUIRE(db.mfa_verify_enrollment(user, code, std::nullopt).has_value());
}
} // namespace

namespace {
std::int64_t enrolled_column_ms(PGconn* conn, const char* user) {
    return std::stoll(scalar(conn,
                             "SELECT COALESCE((extract(epoch from mfa_enrolled_at)*1000)::bigint, "
                             "0) FROM auth.users WHERE username = $1",
                             {user}));
}
} // namespace

TEST_CASE("AuthDB::mfa_status is not enrolled, at generation 0, for a user who never enrolled, "
          "including one with only a provisional secret",
          "[pg][authdb][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("d1", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto never = h.db.mfa_status("d1");
    REQUIRE(never.has_value());
    CHECK_FALSE(never->enrolled);
    CHECK(never->factor_gen == 0);
    CHECK(enrolled_column_ms(h.conn.get(), "d1") == 0);

    REQUIRE(h.db.mfa_init_enrollment("d1", "Yuzu", std::nullopt).has_value());
    auto provisional = h.db.mfa_status("d1");
    REQUIRE(provisional.has_value());
    CHECK_FALSE(provisional->enrolled);
    CHECK(provisional->factor_gen == 0);
    CHECK(enrolled_column_ms(h.conn.get(), "d1") == 0);
}

TEST_CASE("AuthDB enrolment stamps mfa_enrolled_at with the database instant that completed it",
          "[pg][authdb][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("d2", "h", "s", yuzu::server::auth::Role::user).has_value());

    const std::int64_t lo = db_now_ms(h.conn.get());
    enroll(h.db, "d2");
    const std::int64_t hi = db_now_ms(h.conn.get());

    auto st = h.db.mfa_status("d2");
    REQUIRE(st.has_value());
    REQUIRE(st->enrolled);
    CHECK(st->factor_gen > 0);
    const std::int64_t at = enrolled_column_ms(h.conn.get(), "d2");
    CHECK(at >= lo);
    CHECK(at <= hi);
    CHECK(at > 0);
}

TEST_CASE(
    "AuthDB::mfa_status reports not enrolled after mfa_disable and a different generation and "
    "a later instant on re-enrolment",
    "[pg][authdb][mfa]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("d3", "h", "s", yuzu::server::auth::Role::user).has_value());
    enroll(h.db, "d3");
    auto first = h.db.mfa_status("d3");
    REQUIRE(first.has_value());
    REQUIRE(first->enrolled);
    const std::int64_t first_at = enrolled_column_ms(h.conn.get(), "d3");
    REQUIRE(first_at > 0);

    REQUIRE(h.db.mfa_disable("d3").has_value());
    auto off = h.db.mfa_status("d3");
    REQUIRE(off.has_value());
    CHECK_FALSE(off->enrolled);
    CHECK(enrolled_column_ms(h.conn.get(), "d3") == 0);

    std::this_thread::sleep_for(
        std::chrono::milliseconds(20)); // ms resolution: force a later instant
    const std::int64_t lo = db_now_ms(h.conn.get());
    enroll(h.db, "d3");
    auto again = h.db.mfa_status("d3");
    REQUIRE(again.has_value());
    CHECK(again->enrolled);
    CHECK(again->factor_gen > 0);
    CHECK(again->factor_gen != first->factor_gen);
    const std::int64_t again_at = enrolled_column_ms(h.conn.get(), "d3");
    CHECK(again_at >= lo);
    CHECK(again_at > first_at);
}

// ── #6079: database-owned MFA factor generation (auth v3) ────────────────────
//
// The generation is assigned a fresh random positive token by a row trigger on EVERY change of
// `mfa_enrolled_at`, whichever binary issued the write, so "which factor is enrolled right now"
// cannot be forged by a repeated or skewed enrolment timestamp, and a restored row cannot
// re-issue a value a surviving stored proof carries. Consumers compare it for equality only. The
// three verifiers return the generation read under the row lock plus the DATABASE instant captured
// by the statement that loaded the secret (or the recovery candidates), before any cryptographic
// check, and publish success only after COMMIT.

namespace {

// The pinned trigger function body, copied from auth_db.cpp's kUsersMfaFactorGenBody on purpose:
// the validation compares prosrc byte for byte, so a change to the production text must fail here
// and be re-pinned deliberately.
constexpr const char* kBindingFnBody =
    "\nBEGIN\n"
    "  IF NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at THEN\n"
    "    NEW.mfa_factor_gen := ('x' || substr(replace(gen_random_uuid()::text, '-', ''), 18, 15))"
    "::bit(60)::bigint + 1;\n"
    "    IF NEW.mfa_factor_gen = OLD.mfa_factor_gen THEN\n"
    "      NEW.mfa_factor_gen := OLD.mfa_factor_gen + 1;\n"
    "    END IF;\n"
    "  ELSE\n"
    "    NEW.mfa_factor_gen := OLD.mfa_factor_gen;\n"
    "  END IF;\n"
    "  RETURN NEW;\n"
    "END\n";

void run_sql(PGconn* c, const std::string& stmt) {
    PgResult r{PQexec(c, stmt.c_str())};
    INFO(stmt << " -> " << PQerrorMessage(c));
    REQUIRE(r.ok());
}

std::int64_t gen_of(PGconn* c, const std::string& user) {
    return std::stoll(
        scalar(c, "SELECT mfa_factor_gen FROM auth.users WHERE username = $1", {user}));
}

std::int64_t counter_of(PGconn* c, const std::string& user) {
    return std::stoll(
        scalar(c, "SELECT mfa_last_counter FROM auth.users WHERE username = $1", {user}));
}

std::string code_ids(PGconn* c, const std::string& user) {
    return scalar(c,
                  "SELECT COALESCE(string_agg(id::text, ',' ORDER BY id), '') "
                  "FROM auth.mfa_recovery_codes WHERE username = $1",
                  {user});
}

std::string code_for(const std::string& secret_b32, bool next_step) {
    auto raw = yuzu::server::mfa::base32_decode(secret_b32);
    REQUIRE(raw.has_value());
    auto counter = yuzu::server::mfa::current_counter(std::chrono::system_clock::now());
    if (next_step)
        counter += 1;
    return yuzu::server::mfa::generate(
        std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()), counter);
}

struct Enrolled {
    AuthDB::MfaEnrolment result;
    std::string secret_b32;
};

Enrolled enroll_full(AuthDB& db, const std::string& user) {
    auto init = db.mfa_init_enrollment(user, "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    auto e = db.mfa_verify_enrollment(user, code_for(init->secret_base32, false), std::nullopt);
    REQUIRE(e.has_value());
    return Enrolled{std::move(*e), init->secret_base32};
}

// A store built over a FRESH, un-initialised codec on the same database: exactly the boot path
// (migrations + the trigger validation) with no secret to decrypt.
bool second_store_opens(const std::string& dsn) {
    yuzu::test::TempDir keys{"yuzu_test_keys_"};
    FileKeyProvider provider(keys.path);
    SecretCodec codec(provider);
    PgPool pool{{.conninfo = dsn, .size = 1}};
    AuthDB second{pool, codec, /*cleanup_interval_secs=*/0};
    return second.is_open();
}

constexpr const char* kRestoreTriggerSql =
    "ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen";

// A deferred constraint trigger that raises at COMMIT: the COMMIT itself fails after every
// statement succeeded (the idiom of test_auth_password.cpp's "COMMIT itself fails" case).
void install_commit_failer(PGconn* c, const std::string& table, const std::string& event) {
    run_sql(c, "CREATE OR REPLACE FUNCTION public.yuzu_test_fail_commit() RETURNS trigger LANGUAGE "
               "plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced commit failure'; END $$");
    run_sql(c, "CREATE CONSTRAINT TRIGGER yuzu_test_fail_commit AFTER " + event + " ON " + table +
                   " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION "
                   "public.yuzu_test_fail_commit()");
}

void remove_commit_failer(PGconn* c, const std::string& table) {
    run_sql(c, "DROP TRIGGER yuzu_test_fail_commit ON " + table);
}

} // namespace

TEST_CASE("AuthDB migrates v3 -> v4: the MFA budget columns are added with inert defaults",
          "[pg][auth_db][migration][mfa_budget]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        yuzu::test::TempDir keys{"yuzu_test_keys_"};
        FileKeyProvider provider(keys.path);
        SecretCodec codec(provider);
        PgConn conn = connect(db.dsn());
        REQUIRE(codec.init(conn.get()).has_value());
        AuthDB first{pool, codec, 0};
        REQUIRE(first.is_open());
    }
    PgConn conn = connect(db.dsn());
    // Rewind to the v3 shape and seed a row that predates the columns.
    run_sql(conn.get(), "ALTER TABLE auth.users DROP COLUMN mfa_failed_count, "
                        "DROP COLUMN mfa_locked_until, DROP COLUMN mfa_last_attempt_at, "
                        "DROP COLUMN idp_admin_group, DROP COLUMN idp_admin_asserted_at");
    run_sql(conn.get(), "UPDATE public.schema_meta SET version = 3 WHERE store = 'auth'");
    run_sql(conn.get(), "INSERT INTO auth.users (username) VALUES ('seed_v3')");
    CHECK(second_store_opens(db.dsn())); // applies v4, v5 and v6
    CHECK(scalar(conn.get(), "SELECT version FROM public.schema_meta WHERE store='auth'") == "7");
    CHECK(scalar(conn.get(), "SELECT mfa_failed_count FROM auth.users WHERE username='seed_v3'") ==
          "0");
    CHECK(scalar(conn.get(),
                 "SELECT (mfa_locked_until IS NULL AND mfa_last_attempt_at IS NULL)::text FROM "
                 "auth.users WHERE username='seed_v3'") == "true");
}

TEST_CASE("AuthDB migrates v4 -> v5: the administrator-group columns are added and existing "
          "rows start NULL (nothing is attested at upgrade)",
          "[pg][auth_db][migration][idp_admin_fact]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        yuzu::test::TempDir keys{"yuzu_test_keys_"};
        FileKeyProvider provider(keys.path);
        SecretCodec codec(provider);
        PgConn conn = connect(db.dsn());
        REQUIRE(codec.init(conn.get()).has_value());
        AuthDB first{pool, codec, 0};
        REQUIRE(first.is_open());
    }
    PgConn conn = connect(db.dsn());
    // Rewind to the v4 shape and seed OIDC and local rows that predate the columns.
    run_sql(conn.get(), "ALTER TABLE auth.users DROP COLUMN idp_admin_group, "
                        "DROP COLUMN idp_admin_asserted_at");
    run_sql(conn.get(), "UPDATE public.schema_meta SET version = 4 WHERE store = 'auth'");
    run_sql(conn.get(), "INSERT INTO auth.users (username, role, identity_source) VALUES "
                        "('oidc:https://idp#seed_v4', 'admin', 'oidc'), ('seed_local_v4', "
                        "'admin', 'local')");
    CHECK(second_store_opens(db.dsn())); // applies v5 and v6
    CHECK(scalar(conn.get(), "SELECT version FROM public.schema_meta WHERE store='auth'") == "7");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM auth.users WHERE idp_admin_group IS NULL AND "
                 "idp_admin_asserted_at IS NULL AND username IN ('oidc:https://idp#seed_v4', "
                 "'seed_local_v4')") == "2");
    CHECK(scalar(conn.get(),
                 "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'auth' AND "
                 "table_name = 'users' AND column_name IN ('idp_admin_group', "
                 "'idp_admin_asserted_at')") == "2");
    CHECK(second_store_opens(db.dsn())); // re-opening is a no-op migration
}

TEST_CASE(
    "AuthDB migrates v2 -> v3: existing rows start at generation 0 (hard cutover, no seed) and "
    "the trigger is ENABLE ALWAYS",
    "[pg][auth_db][migration][mfa_binding]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    {
        yuzu::test::TempDir keys{"yuzu_test_keys_"};
        FileKeyProvider provider(keys.path);
        SecretCodec codec(provider);
        PgConn conn = connect(db.dsn());
        REQUIRE(codec.init(conn.get()).has_value());
        AuthDB first{pool, codec, 0};
        REQUIRE(first.is_open());
    }
    PgConn conn = connect(db.dsn());
    CHECK(scalar(conn.get(), "SELECT version FROM public.schema_meta WHERE store='auth'") == "7");

    // Rewind to the v2 shape (also drop the v4 MFA-budget and v5 administrator-group columns,
    // which a v2 database lacks): no column, no trigger, schema_meta at 2.
    run_sql(conn.get(), "DROP TRIGGER users_mfa_factor_gen ON auth.users");
    run_sql(conn.get(), "DROP FUNCTION auth.users_mfa_factor_gen()");
    run_sql(conn.get(), "ALTER TABLE auth.users DROP COLUMN mfa_factor_gen");
    run_sql(conn.get(), "ALTER TABLE auth.users DROP COLUMN mfa_failed_count, "
                        "DROP COLUMN mfa_locked_until, DROP COLUMN mfa_last_attempt_at, "
                        "DROP COLUMN idp_admin_group, DROP COLUMN idp_admin_asserted_at");
    run_sql(conn.get(), "UPDATE public.schema_meta SET version = 2 WHERE store = 'auth'");
    run_sql(conn.get(), "INSERT INTO auth.users (username, mfa_enrolled_at) VALUES "
                        "('seed_enrolled', now()), ('seed_never', NULL)");

    CHECK(second_store_opens(db.dsn())); // applies v3 to v6
    CHECK(scalar(conn.get(), "SELECT version FROM public.schema_meta WHERE store='auth'") == "7");
    // No seed: a row that was already enrolled when the migration ran reads generation 0, which
    // every gate refuses until the account is re-enrolled (the cutover starts from a fresh
    // database). The next enrolment change assigns it a fresh value.
    CHECK(gen_of(conn.get(), "seed_enrolled") == 0);
    CHECK(gen_of(conn.get(), "seed_never") == 0);
    CHECK(scalar(conn.get(),
                 "SELECT tgenabled FROM pg_trigger WHERE tgname = 'users_mfa_factor_gen' "
                 "AND tgrelid = 'auth.users'::regclass") == "A");
    // Re-opening is a no-op migration and the trigger stays in force.
    CHECK(second_store_opens(db.dsn()));
    CHECK(gen_of(conn.get(), "seed_enrolled") == 0);
}

TEST_CASE("AuthDB factor generation is a fresh positive token on every change of mfa_enrolled_at, "
          "whoever writes it",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("g1", "h", "s", yuzu::server::auth::Role::user).has_value());

    // Every value the column is ever assigned for this row: positive, and never seen before.
    std::set<std::int64_t> issued;
    const auto issue = [&](std::int64_t g) {
        INFO("generation " << g);
        CHECK(g > 0);
        CHECK(issued.insert(g).second);
    };

    // Never enrolled, and a provisional secret: generation 0 (mfa_init is not a factor change).
    CHECK(h.db.mfa_status("g1")->factor_gen == 0);
    REQUIRE(h.db.mfa_init_enrollment("g1", "Yuzu", std::nullopt).has_value());
    CHECK(gen_of(h.conn.get(), "g1") == 0);
    REQUIRE(h.db.mfa_disable("g1").has_value());
    CHECK(gen_of(h.conn.get(), "g1") == 0); // NULL -> NULL is not a change

    auto f1 = enroll_full(h.db, "g1");
    issue(f1.result.factor_gen);
    CHECK(h.db.mfa_status("g1")->factor_gen == f1.result.factor_gen);
    const std::string f1_instant =
        scalar(h.conn.get(), "SELECT mfa_enrolled_at::text FROM auth.users WHERE username = 'g1'");

    // Not changed: a login counter advance, a recovery-code regeneration, a lockout counter.
    auto login = h.db.mfa_verify_login_code("g1", code_for(f1.secret_b32, true));
    REQUIRE(login.has_value());
    CHECK(login->ok);
    CHECK(login->factor_gen == f1.result.factor_gen);
    REQUIRE(h.db.mfa_regenerate_recovery_codes("g1", std::nullopt).has_value());
    CHECK(gen_of(h.conn.get(), "g1") == f1.result.factor_gen);

    REQUIRE(h.db.mfa_disable("g1").has_value()); // clear: a change, readable while un-enrolled
    const std::int64_t cleared = h.db.mfa_status("g1")->factor_gen;
    issue(cleared);
    CHECK_FALSE(h.db.mfa_status("g1")->enrolled);
    auto f2 = enroll_full(h.db, "g1");
    issue(f2.result.factor_gen);

    // THE repeated-timestamp case: put F1's exact enrolment instant back. The timestamp alone
    // would read "F1 is enrolled again"; the generation is a new value no earlier proof carries.
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = '" + f1_instant +
                              "'::timestamptz WHERE username = 'g1'");
    CHECK(scalar(h.conn.get(),
                 "SELECT mfa_enrolled_at::text FROM auth.users WHERE username = 'g1'") ==
          f1_instant);
    issue(gen_of(h.conn.get(), "g1"));

    // A direct write of the generation column is reverted; one that also changes the instant
    // gets a fresh token, not the written value; a no-op write of the instant changes nothing.
    const std::int64_t before_direct = gen_of(h.conn.get(), "g1");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_factor_gen = 999 WHERE username = 'g1'");
    CHECK(gen_of(h.conn.get(), "g1") == before_direct);
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_factor_gen = 999, mfa_enrolled_at = now() "
                          "WHERE username = 'g1'");
    CHECK(gen_of(h.conn.get(), "g1") != 999);
    issue(gen_of(h.conn.get(), "g1"));
    const std::int64_t before_noop = gen_of(h.conn.get(), "g1");
    run_sql(h.conn.get(),
            "UPDATE auth.users SET mfa_enrolled_at = mfa_enrolled_at WHERE username = 'g1'");
    CHECK(gen_of(h.conn.get(), "g1") == before_noop);

    // Two changes of one row in one transaction stay distinct, each drawing its own value.
    run_sql(h.conn.get(), "BEGIN");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = now() - interval '1 day' "
                          "WHERE username = 'g1'");
    const std::int64_t in_txn_a = gen_of(h.conn.get(), "g1");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = 'g1'");
    const std::int64_t in_txn_b = gen_of(h.conn.get(), "g1");
    run_sql(h.conn.get(), "COMMIT");
    CHECK(in_txn_a != in_txn_b);
    issue(in_txn_a);
    issue(in_txn_b);
    CHECK(gen_of(h.conn.get(), "g1") == in_txn_b);

    // Soft delete clears the enrolment: a change.
    REQUIRE(h.db.remove_user("g1").has_value());
    issue(gen_of(h.conn.get(), "g1"));
}

// The trigger function is pinned to `search_path = pg_catalog, pg_temp`, so a caller whose
// search_path lists a writable schema before pg_catalog cannot substitute `gen_random_uuid` and
// force a known generation. Without the pin the shadow's constant UUID yields generation 1 (the
// constant's 15 hex digits are all zero, plus one), which is what the assertions below would then
// see.
TEST_CASE("AuthDB factor generation ignores a gen_random_uuid shadowed on the caller's search_path",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("sh", "h", "s", yuzu::server::auth::Role::user).has_value());
    const std::string constant_uuid = "00000000-0000-4000-8000-000000000000";
    run_sql(h.conn.get(), "CREATE SCHEMA yuzu_test_shadow");
    run_sql(h.conn.get(), "CREATE FUNCTION yuzu_test_shadow.gen_random_uuid() RETURNS uuid "
                          "LANGUAGE sql AS $$ SELECT '" +
                              constant_uuid + "'::uuid $$");
    run_sql(h.conn.get(), "SET search_path = yuzu_test_shadow, pg_catalog");
    // The shadow is live in the calling session (the test would otherwise prove nothing).
    REQUIRE(scalar(h.conn.get(), "SELECT gen_random_uuid()::text") == constant_uuid);
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = 'sh'");
    run_sql(h.conn.get(), "RESET search_path");
    const std::int64_t gen = gen_of(h.conn.get(), "sh");
    CHECK(gen > 0);
    CHECK(gen != 1); // the value the shadow's constant would have produced
    run_sql(h.conn.get(), "DROP SCHEMA yuzu_test_shadow CASCADE");
}

// pg_temp is searched FIRST for relations and types even when a pinned search_path omits it, so a
// role with UPDATE on auth.users and the default TEMP privilege could make a temporary composite
// type named `text` plus implicit casts through it and force generation 1. The function's path
// lists pg_temp last, which is what keeps `text` and `uuid` resolving in pg_catalog. Runs in a
// FRESH session (plpgsql caches plans per session) as a non-superuser role.
TEST_CASE("AuthDB factor generation ignores a type shadowed in the caller's temporary schema",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("pt", "h", "s", yuzu::server::auth::Role::user).has_value());
    // Roles are cluster-wide: salt the name with the per-test database name, and drop it on exit.
    const std::string dbname = PQdb(h.conn.get());
    const std::string role = dbname + "_r";
    struct RoleGuard {
        PGconn* c;
        std::string role;
        ~RoleGuard() {
            PgResult owned{PQexec(c, ("DROP OWNED BY \"" + role + "\"").c_str())};
            PgResult dropped{PQexec(c, ("DROP ROLE IF EXISTS \"" + role + "\"").c_str())};
        }
    } guard{h.conn.get(), role};
    {
        // Creating a role needs CREATEROLE or superuser. Skip ONLY on "insufficient privilege"
        // (SQLSTATE 42501) so any other failure still fails loudly.
        PgResult created{
            PQexec(h.conn.get(), ("CREATE ROLE \"" + role + "\" NOSUPERUSER").c_str())};
        if (!created.ok()) {
            const char* state = PQresultErrorField(created.get(), PG_DIAG_SQLSTATE);
            if (state != nullptr && std::string_view{state} == "42501") {
                SKIP("test role cannot CREATE ROLE: the temp-schema shadow case needs CREATEROLE");
            }
            FAIL("CREATE ROLE failed: " << PQerrorMessage(h.conn.get()));
        }
    }
    run_sql(h.conn.get(), "GRANT USAGE ON SCHEMA auth TO \"" + role + "\"");
    run_sql(h.conn.get(), "GRANT SELECT, UPDATE ON auth.users TO \"" + role + "\"");
    run_sql(h.conn.get(), "GRANT TEMP ON DATABASE \"" + dbname + "\" TO \"" + role + "\"");

    PgConn session = connect(db.dsn()); // fresh session: no cached plan of the trigger function
    run_sql(session.get(), "SET ROLE \"" + role + "\"");
    run_sql(session.get(), "CREATE TYPE pg_temp.text AS (a int)");
    // Prove the shadow is live in this session: with the old pg_catalog-only path the cast below
    // would hand the trigger a temp type, so this must resolve through the temporary schema.
    // (No `::text` here: in this session that name now resolves to the temporary type.)
    REQUIRE(scalar(session.get(),
                   "SELECT CASE WHEN (SELECT n.nspname LIKE 'pg\\_temp\\_%' FROM pg_type t "
                   "JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.oid = "
                   "pg_typeof(ROW(1)::pg_temp.text)) THEN 'yes' ELSE 'no' END") == "yes");
    run_sql(session.get(), "CREATE FUNCTION pg_temp.mk(uuid) RETURNS pg_temp.text LANGUAGE sql "
                           "AS 'SELECT ROW(1)::pg_temp.text'");
    run_sql(session.get(), "CREATE FUNCTION pg_temp.back(pg_temp.text) RETURNS pg_catalog.text "
                           "LANGUAGE sql AS 'SELECT ''x000000000000000''::pg_catalog.text'");
    run_sql(session.get(), "CREATE CAST (uuid AS pg_temp.text) WITH FUNCTION pg_temp.mk(uuid) "
                           "AS IMPLICIT");
    run_sql(session.get(), "CREATE CAST (pg_temp.text AS pg_catalog.text) WITH FUNCTION "
                           "pg_temp.back(pg_temp.text) AS IMPLICIT");
    run_sql(session.get(), "UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = 'pt'");
    run_sql(session.get(), "RESET ROLE");
    const std::int64_t gen = gen_of(h.conn.get(), "pt");
    CHECK(gen > 0);
    CHECK(gen != 1); // the value the temporary-schema shadow would have forced
    CHECK(gen != 2);
}

// The restore case the random token exists for. An auth-only database restore (from a backup taken
// before an enrolment) over a newer session_store leaves a stored session proof bound to G1 while
// the restored users row is back at the earlier state. With a counter the row's next enrolment
// would issue G1 again and the stale proof would re-match by equality; a random token does not
// walk back onto it.
TEST_CASE("AuthDB factor generation: re-enrolling a restored row does not re-issue a value a "
          "surviving proof carries",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("rr", "h", "s", yuzu::server::auth::Role::user).has_value());

    auto f1 = enroll_full(h.db, "rr");
    const std::int64_t g1 = f1.result.factor_gen;
    REQUIRE(g1 > 0);

    // The restore: not enrolled, generation one below G1 (the worst case for a counter, where the
    // next change lands exactly on G1). The trigger is switched off for the write only, in one
    // transaction, and put back ENABLE ALWAYS as migration v3 leaves it.
    REQUIRE(h.db.mfa_disable("rr").has_value());
    run_sql(h.conn.get(), "BEGIN; ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen; "
                          "UPDATE auth.users SET mfa_factor_gen = " +
                              std::to_string(g1 - 1) +
                              " WHERE username = 'rr'; "
                              "ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen; "
                              "COMMIT");
    REQUIRE(gen_of(h.conn.get(), "rr") == g1 - 1);
    REQUIRE_FALSE(h.db.mfa_status("rr")->enrolled);

    auto f2 = enroll_full(h.db, "rr");
    CHECK(f2.result.factor_gen > 0);
    CHECK(f2.result.factor_gen != g1);
    const auto st = h.db.mfa_status("rr");
    REQUIRE(st.has_value());
    REQUIRE(st->enrolled);
    CHECK(st->factor_gen == f2.result.factor_gen);

    // The surviving session proof, bound to G1, is a mismatch against the re-enrolled factor; a
    // proof bound to the current one is the control that the judgement is not vacuous.
    yuzu::server::auth::DurableMfaProof proof;
    proof.source = yuzu::server::auth::DurableMfaProof::Source::kRow;
    proof.db_now_ms = st->db_now_ms;
    proof.mfa_verified_ms = st->db_now_ms - 1'000;
    proof.mfa_factor_gen = g1;
    CHECK(yuzu::server::judge_local_mfa_binding(proof, st->factor_gen, st->binding_enforced).kind ==
          yuzu::server::LocalMfaBinding::kMismatch);
    proof.mfa_factor_gen = f2.result.factor_gen;
    CHECK(yuzu::server::judge_local_mfa_binding(proof, st->factor_gen, st->binding_enforced).kind ==
          yuzu::server::LocalMfaBinding::kBound);
}

TEST_CASE("AuthDB::mfa_status carries the database clock and reports the binding as enforced",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("s1", "h", "s", yuzu::server::auth::Role::user).has_value());
    const std::int64_t lo = db_now_ms(h.conn.get());
    auto st = h.db.mfa_status("s1");
    const std::int64_t hi = db_now_ms(h.conn.get());
    REQUIRE(st.has_value());
    CHECK(st->db_now_ms >= lo);
    CHECK(st->db_now_ms <= hi);
    CHECK(st->binding_enforced);
    CHECK(st->factor_gen == 0);
}

TEST_CASE("AuthDB verifiers return the generation and an instant captured BEFORE the check",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("v1", "h", "s", yuzu::server::auth::Role::user).has_value());

    SECTION("enrolment: the instant is the load, not the write, and the pause is counted") {
        auto init = h.db.mfa_init_enrollment("v1", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        const std::string code = code_for(init->secret_base32, false);
        std::int64_t hook_now = 0;
        h.db.set_enrolment_pre_txn_hook_for_test([&] {
            // The pause between the TOTP check and the transaction. 25 ms forces a later
            // millisecond than the load so the strict comparisons below can discriminate.
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            hook_now = db_now_ms(h.conn.get());
        });
        const std::int64_t lo = db_now_ms(h.conn.get());
        auto e = h.db.mfa_verify_enrollment("v1", code, std::nullopt);
        h.db.set_enrolment_pre_txn_hook_for_test(nullptr);
        REQUIRE(e.has_value());
        CHECK(e->factor_gen > 0);
        CHECK(e->factor_gen == gen_of(h.conn.get(), "v1"));
        CHECK(e->verified_ms >= lo);
        CHECK(e->verified_ms <= hook_now);
        const std::int64_t enrolled_ms = std::stoll(
            scalar(h.conn.get(),
                   "SELECT (extract(epoch from mfa_enrolled_at)*1000)::bigint FROM auth.users "
                   "WHERE username = 'v1'"));
        CHECK(e->verified_ms < enrolled_ms); // captured before the pause, so before the UPDATE
        CHECK(e->recovery_codes.size() == 10);
    }

    SECTION("enrolment: a secret rotated in the pause is refused by the identity guard") {
        auto init = h.db.mfa_init_enrollment("v1", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        const std::string code = code_for(init->secret_base32, false);
        h.db.set_enrolment_pre_txn_hook_for_test([&] {
            REQUIRE(h.db.mfa_disable("v1").has_value());
            REQUIRE(h.db.mfa_init_enrollment("v1", "Yuzu", std::nullopt).has_value());
        });
        auto e = h.db.mfa_verify_enrollment("v1", code, std::nullopt);
        h.db.set_enrolment_pre_txn_hook_for_test(nullptr);
        REQUIRE_FALSE(e.has_value());
        CHECK(e.error() == AuthDBError::MfaEnrollmentCancelled);
        CHECK_FALSE(h.db.mfa_status("v1")->enrolled);
        CHECK(code_ids(h.conn.get(), "v1").empty());
    }

    SECTION("login code") {
        auto f = enroll_full(h.db, "v1");
        const std::int64_t lo = db_now_ms(h.conn.get());
        auto v = h.db.mfa_verify_login_code("v1", code_for(f.secret_b32, true));
        const std::int64_t hi = db_now_ms(h.conn.get());
        REQUIRE(v.has_value());
        CHECK(v->ok);
        CHECK(v->factor_gen == f.result.factor_gen);
        CHECK(v->verified_ms >= lo);
        CHECK(v->verified_ms <= hi);
        // A definitive "no" carries zeros.
        auto replay = h.db.mfa_verify_login_code("v1", code_for(f.secret_b32, true));
        REQUIRE(replay.has_value());
        CHECK_FALSE(replay->ok);
        CHECK(replay->factor_gen == 0);
        CHECK(replay->verified_ms == 0);
    }

    SECTION("recovery code") {
        auto f = enroll_full(h.db, "v1");
        const std::int64_t lo = db_now_ms(h.conn.get());
        auto v = h.db.mfa_consume_recovery_code("v1", f.result.recovery_codes[0]);
        const std::int64_t hi = db_now_ms(h.conn.get());
        REQUIRE(v.has_value());
        CHECK(v->ok);
        CHECK(v->factor_gen == f.result.factor_gen);
        CHECK(v->verified_ms >= lo);
        CHECK(v->verified_ms <= hi);
        // The instant precedes the consume's own write.
        CHECK(v->verified_ms <=
              std::stoll(scalar(h.conn.get(),
                                "SELECT (extract(epoch from max(consumed_at))*1000)::bigint "
                                "FROM auth.mfa_recovery_codes WHERE username = 'v1'")));
        auto again = h.db.mfa_consume_recovery_code("v1", f.result.recovery_codes[0]);
        REQUIRE(again.has_value());
        CHECK_FALSE(again->ok);
        CHECK(again->verified_ms == 0);
    }
}

TEST_CASE("AuthDB verifiers publish success only after COMMIT (a failing COMMIT is WriteFailed, "
          "and a genuine rollback leaves the code valid)",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("c1", "h", "s", yuzu::server::auth::Role::user).has_value());

    SECTION("login verifier") {
        auto f = enroll_full(h.db, "c1");
        const std::string code = code_for(f.secret_b32, true);
        const auto before = counter_of(h.conn.get(), "c1");
        install_commit_failer(h.conn.get(), "auth.users", "UPDATE");
        auto v = h.db.mfa_verify_login_code("c1", code);
        REQUIRE_FALSE(v.has_value()); // red on dev: it returned a bare `true` ignoring `committed`
        CHECK(v.error() == AuthDBError::WriteFailed);
        CHECK(yuzu::server::is_store_unavailable(v.error()));
        CHECK(counter_of(h.conn.get(), "c1") == before);
        remove_commit_failer(h.conn.get(), "auth.users");
        auto retry = h.db.mfa_verify_login_code("c1", code); // the rollback left it valid
        REQUIRE(retry.has_value());
        CHECK(retry->ok);
    }

    SECTION("recovery consume") {
        auto f = enroll_full(h.db, "c1");
        install_commit_failer(h.conn.get(), "auth.mfa_recovery_codes", "UPDATE");
        auto v = h.db.mfa_consume_recovery_code("c1", f.result.recovery_codes[0]);
        REQUIRE_FALSE(v.has_value());
        CHECK(v.error() == AuthDBError::WriteFailed);
        CHECK(scalar(h.conn.get(),
                     "SELECT count(*) FROM auth.mfa_recovery_codes WHERE username = 'c1' "
                     "AND consumed_at IS NOT NULL") == "0");
        remove_commit_failer(h.conn.get(), "auth.mfa_recovery_codes");
        auto retry = h.db.mfa_consume_recovery_code("c1", f.result.recovery_codes[0]);
        REQUIRE(retry.has_value());
        CHECK(retry->ok);
    }

    SECTION("enrolment") {
        auto init = h.db.mfa_init_enrollment("c1", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        const std::string code = code_for(init->secret_base32, false);
        install_commit_failer(h.conn.get(), "auth.mfa_recovery_codes", "INSERT");
        auto e = h.db.mfa_verify_enrollment("c1", code, std::nullopt);
        REQUIRE_FALSE(e.has_value());
        CHECK(e.error() == AuthDBError::WriteFailed);
        CHECK_FALSE(h.db.mfa_status("c1")->enrolled);
        CHECK(code_ids(h.conn.get(), "c1").empty());
        remove_commit_failer(h.conn.get(), "auth.mfa_recovery_codes");
        auto retry = h.db.mfa_verify_enrollment("c1", code, std::nullopt);
        REQUIRE(retry.has_value());
        CHECK(retry->factor_gen > 0);
        CHECK(retry->factor_gen == gen_of(h.conn.get(), "c1"));
    }
}

TEST_CASE("AuthDB verifiers: a COMMIT whose acknowledgement is lost publishes nothing and "
          "restores nothing",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("a1", "h", "s", yuzu::server::auth::Role::user).has_value());

    SECTION("recovery consume") {
        auto f = enroll_full(h.db, "a1");
        h.db.set_commit_ack_lost_for_test(true);
        auto v = h.db.mfa_consume_recovery_code("a1", f.result.recovery_codes[0]);
        h.db.set_commit_ack_lost_for_test(false);
        REQUIRE_FALSE(v.has_value());
        CHECK(v.error() == AuthDBError::WriteFailed);
        // The commit really happened: the code stays consumed, nothing restores it.
        CHECK(scalar(h.conn.get(),
                     "SELECT count(*) FROM auth.mfa_recovery_codes WHERE username = 'a1' "
                     "AND consumed_at IS NOT NULL") == "1");
        auto retry = h.db.mfa_consume_recovery_code("a1", f.result.recovery_codes[0]);
        REQUIRE(retry.has_value());
        CHECK_FALSE(retry->ok); // refused as a replay (the route answers 401); no proof row
        auto next = h.db.mfa_consume_recovery_code("a1", f.result.recovery_codes[1]);
        REQUIRE(next.has_value());
        CHECK(next->ok);
    }

    SECTION("login verifier") {
        auto f = enroll_full(h.db, "a1");
        const std::string code = code_for(f.secret_b32, true);
        const auto before = counter_of(h.conn.get(), "a1");
        h.db.set_commit_ack_lost_for_test(true);
        auto v = h.db.mfa_verify_login_code("a1", code);
        h.db.set_commit_ack_lost_for_test(false);
        REQUIRE_FALSE(v.has_value());
        CHECK(v.error() == AuthDBError::WriteFailed);
        CHECK(counter_of(h.conn.get(), "a1") > before); // the advance persisted
        auto retry = h.db.mfa_verify_login_code("a1", code);
        REQUIRE(retry.has_value());
        CHECK_FALSE(retry->ok); // refused as a replay
    }

    SECTION("enrolment: the codes of an enrolment the caller cannot confirm are not revealed") {
        auto init = h.db.mfa_init_enrollment("a1", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        const std::string code = code_for(init->secret_base32, false);
        h.db.set_commit_ack_lost_for_test(true);
        auto e = h.db.mfa_verify_enrollment("a1", code, std::nullopt);
        h.db.set_commit_ack_lost_for_test(false);
        REQUIRE_FALSE(e.has_value());
        CHECK(e.error() == AuthDBError::WriteFailed);
        CHECK(h.db.mfa_status("a1")->enrolled); // it really committed
        auto retry = h.db.mfa_verify_enrollment("a1", code, std::nullopt);
        REQUIRE_FALSE(retry.has_value());
        CHECK(retry.error() == AuthDBError::MfaAlreadyEnrolled);
    }
}

TEST_CASE("AuthDB recovery consume takes the users row lock first, bounded, and fails closed",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("r1", "h", "s", yuzu::server::auth::Role::user).has_value());
    auto f = enroll_full(h.db, "r1");

    SECTION("a held users-row lock times out as QueryFailed and the code stays intact") {
        PgConn locker = connect(db.dsn());
        run_sql(locker.get(), "BEGIN");
        run_sql(locker.get(), "SELECT 1 FROM auth.users WHERE username = 'r1' FOR UPDATE");
        std::optional<std::expected<AuthDB::MfaVerification, AuthDBError>> res;
        {
            std::jthread t(
                [&] { res = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]); });
            CHECK(yuzu::test::wait_for_pg_lock_waiter(db.dsn(), "%WITH u AS MATERIALIZED%"));
        } // joins after the bounded lock wait expires
        run_sql(locker.get(), "ROLLBACK");
        REQUIRE(res.has_value());
        REQUIRE_FALSE(res->has_value());
        CHECK(res->error() == AuthDBError::QueryFailed);
        CHECK(yuzu::server::is_store_unavailable(res->error())); // 503, never a burned attempt
        auto retry = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]);
        REQUIRE(retry.has_value());
        CHECK(retry->ok);
    }

    SECTION("an account cleared between the scan and the lock consumes nothing") {
        // The codes survive (a direct clear, as a partial failure elsewhere would leave them).
        run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = NULL WHERE username = 'r1'");
        auto v = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]);
        REQUIRE(v.has_value());
        CHECK_FALSE(v->ok);
        CHECK(scalar(h.conn.get(),
                     "SELECT count(*) FROM auth.mfa_recovery_codes WHERE username = 'r1' "
                     "AND consumed_at IS NOT NULL") == "0");
    }

    SECTION("a regeneration landing between the scan and the consume consumes nothing") {
        PgConn locker = connect(db.dsn());
        run_sql(locker.get(), "BEGIN");
        run_sql(locker.get(), "SELECT 1 FROM auth.users WHERE username = 'r1' FOR UPDATE");
        std::optional<std::expected<AuthDB::MfaVerification, AuthDBError>> res;
        {
            std::jthread t(
                [&] { res = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]); });
            // The scan has run and matched; the consume is now queued on the users row.
            CHECK(yuzu::test::wait_for_pg_lock_waiter(db.dsn(), "%WITH u AS MATERIALIZED%"));
            run_sql(locker.get(), "DELETE FROM auth.mfa_recovery_codes WHERE username = 'r1'");
            run_sql(locker.get(), "COMMIT");
        }
        REQUIRE(res.has_value());
        REQUIRE(res->has_value());
        CHECK_FALSE((*res)->ok);
    }

    SECTION("an account deactivated between the scan and the lock consumes nothing") {
        PgConn locker = connect(db.dsn());
        run_sql(locker.get(), "BEGIN");
        run_sql(locker.get(), "SELECT 1 FROM auth.users WHERE username = 'r1' FOR UPDATE");
        std::optional<std::expected<AuthDB::MfaVerification, AuthDBError>> res;
        {
            std::jthread t(
                [&] { res = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]); });
            // The lock-free scan saw an active account and matched; the consume is queued on the
            // users row, so only the consuming statement's own `is_active` test can refuse it.
            CHECK(yuzu::test::wait_for_pg_lock_waiter(db.dsn(), "%WITH u AS MATERIALIZED%"));
            run_sql(locker.get(), "UPDATE auth.users SET is_active = FALSE WHERE username = 'r1'");
            run_sql(locker.get(), "COMMIT");
        }
        REQUIRE(res.has_value());
        REQUIRE(res->has_value());
        CHECK_FALSE((*res)->ok);
        CHECK(scalar(h.conn.get(),
                     "SELECT count(*) FROM auth.mfa_recovery_codes WHERE username = 'r1' "
                     "AND consumed_at IS NOT NULL") == "0");
    }

    SECTION("two consumes of one code on two connections: exactly one wins") {
        std::atomic<bool> go{false};
        std::atomic<int> wins{0};
        std::atomic<int> losses{0};
        std::atomic<int> errors{0};
        std::atomic<std::int64_t> gen_seen{-1};
        // The stop token lets a jthread that is unwinding (a later construction threw) leave the
        // start spin instead of waiting for a `go` that will never be set. `go` is re-read with
        // the stop test: the scope exit requests a stop right after `go` is set, and a thread
        // that saw `go` false just before must still run its consume, not return.
        auto fire = [&](std::stop_token st) {
            while (!go.load(std::memory_order_acquire)) {
                if (st.stop_requested() && !go.load(std::memory_order_acquire))
                    return;
                std::this_thread::yield();
            }
            auto r = h.db.mfa_consume_recovery_code("r1", f.result.recovery_codes[0]);
            if (!r.has_value())
                errors.fetch_add(1);
            else if (r->ok) {
                wins.fetch_add(1);
                gen_seen.store(r->factor_gen);
            } else
                losses.fetch_add(1);
        };
        {
            std::jthread t1(fire);
            std::jthread t2(fire);
            go.store(true, std::memory_order_release);
        }
        CHECK(wins.load() == 1);
        CHECK(losses.load() == 1);
        CHECK(errors.load() == 0);
        CHECK(gen_seen.load() == h.db.mfa_status("r1")->factor_gen);
    }
}

TEST_CASE(
    "AuthDB factor mutations compare the admitted generation under the row lock (FactorChanged)",
    "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    CHECK_FALSE(yuzu::server::is_store_unavailable(AuthDBError::FactorChanged));
    REQUIRE(h.db.upsert_user("m1", "h", "s", yuzu::server::auth::Role::user).has_value());
    auto f = enroll_full(h.db, "m1");
    const std::int64_t g = f.result.factor_gen;
    const std::string ids = code_ids(h.conn.get(), "m1");
    REQUIRE_FALSE(ids.empty());

    // Regeneration admitted at a stale generation writes nothing at all.
    auto stale = h.db.mfa_regenerate_recovery_codes("m1", g - 1);
    REQUIRE_FALSE(stale.has_value());
    CHECK(stale.error() == AuthDBError::FactorChanged);
    CHECK(code_ids(h.conn.get(), "m1") == ids);

    // Disable admitted at a stale generation clears nothing and leaves the codes.
    auto no_clear = h.db.mfa_disable_report("m1", g - 1);
    REQUIRE_FALSE(no_clear.has_value());
    CHECK(no_clear.error() == AuthDBError::FactorChanged);
    CHECK(h.db.mfa_status("m1")->enrolled);
    CHECK(code_ids(h.conn.get(), "m1") == ids);

    // At the admitted generation both proceed; with nullopt they behave exactly as before.
    auto regen = h.db.mfa_regenerate_recovery_codes("m1", g);
    REQUIRE(regen.has_value());
    CHECK(regen->size() == 10);
    CHECK(code_ids(h.conn.get(), "m1") != ids);
    REQUIRE(h.db.mfa_regenerate_recovery_codes("m1", std::nullopt).has_value());
    auto cleared = h.db.mfa_disable_report("m1", g);
    REQUIRE(cleared.has_value());
    CHECK(*cleared); // it was enrolled
    CHECK_FALSE(h.db.mfa_status("m1")->enrolled);

    // The provisional cancel: admitted UN-ENROLLED at the generation the clear assigned, then an
    // enrolment lands in between and assigns another: the cancel is refused and must not strip a
    // factor that did not exist at the gate.
    const std::int64_t admitted = h.db.mfa_status("m1")->factor_gen;
    CHECK(admitted > 0);
    CHECK(admitted != g);
    auto f2 = enroll_full(h.db, "m1");
    CHECK(f2.result.factor_gen != admitted);
    auto refused = h.db.mfa_disable_report("m1", admitted);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == AuthDBError::FactorChanged);
    CHECK(h.db.mfa_status("m1")->enrolled);
    CHECK(code_ids(h.conn.get(), "m1") != "");

    // Cancelling a provisional enrolment at the matching generation works and reports false.
    REQUIRE(h.db.mfa_disable("m1").has_value());
    const std::int64_t now_gen = h.db.mfa_status("m1")->factor_gen;
    REQUIRE(h.db.mfa_init_enrollment("m1", "Yuzu", std::nullopt).has_value());
    auto cancel = h.db.mfa_disable_report("m1", now_gen);
    REQUIRE(cancel.has_value());
    CHECK_FALSE(*cancel);
    CHECK(read_secret_hex(h.conn.get(), "m1").empty());

    // An unknown account keeps the fail-safe answers.
    auto unknown_disable = h.db.mfa_disable_report("nobody", 5);
    REQUIRE(unknown_disable.has_value());
    CHECK(*unknown_disable);
    auto unknown_regen = h.db.mfa_regenerate_recovery_codes("nobody", 5);
    REQUIRE_FALSE(unknown_regen.has_value());
    CHECK(unknown_regen.error() == AuthDBError::UserNotFound);
}

TEST_CASE("AuthDB::recheck_role_locked hands the factor generation read under the row lock to the "
          "callback",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("rg", "h0", "s", yuzu::server::auth::Role::user).has_value());
    std::int64_t seen = -1;
    REQUIRE(h.db.recheck_role_locked(
                    "rg",
                    [&](yuzu::server::auth::Role, const std::string& hash, std::int64_t gen) {
                        seen = gen;
                        CHECK(hash == "h0");
                    })
                .has_value());
    CHECK(seen == 0);
    auto f = enroll_full(h.db, "rg");
    REQUIRE(h.db.recheck_role_locked("rg", [&](yuzu::server::auth::Role, const std::string&,
                                               std::int64_t gen) { seen = gen; })
                .has_value());
    CHECK(seen == f.result.factor_gen);
}

TEST_CASE("AuthDB refuses to open when the generation trigger is not in force",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    PgConn conn = connect(db.dsn());
    REQUIRE(second_store_opens(db.dsn())); // baseline: the migrated store opens

    struct Tamper {
        const char* name;
        std::string apply;
        std::string restore;
    };
    // The shipped definition: same body AND the same `SET search_path = pg_catalog, pg_temp`, so each row
    // below that replaces the function isolates ONE pin of the boot check. `fn_with` builds the
    // CREATE OR REPLACE with a chosen SET clause (empty: none, which resets proconfig).
    const auto fn_with = [](const std::string& set_clause) {
        return std::string("CREATE OR REPLACE FUNCTION auth.users_mfa_factor_gen() RETURNS "
                           "trigger LANGUAGE plpgsql ") +
               set_clause + " AS $$" + kBindingFnBody + "$$";
    };
    const std::string recreate_fn = fn_with("SET search_path = pg_catalog, pg_temp");
    const std::string recreate_trigger =
        "CREATE TRIGGER users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen ON "
        "auth.users FOR EACH ROW EXECUTE FUNCTION auth.users_mfa_factor_gen()";
    const std::vector<Tamper> tampers = {
        {"dropped", "DROP TRIGGER users_mfa_factor_gen ON auth.users",
         recreate_trigger + "; " + kRestoreTriggerSql},
        {"disabled", "ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen",
         kRestoreTriggerSql},
        {"replica only", "ALTER TABLE auth.users ENABLE REPLICA TRIGGER users_mfa_factor_gen",
         kRestoreTriggerSql},
        {"origin only (the default, skipped under replica)",
         "ALTER TABLE auth.users ENABLE TRIGGER users_mfa_factor_gen", kRestoreTriggerSql},
        {"function body replaced",
         "CREATE OR REPLACE FUNCTION auth.users_mfa_factor_gen() RETURNS trigger LANGUAGE plpgsql "
         "SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN NEW; END $$",
         recreate_fn},
        {"function recreated without the search_path pin (proconfig reset to NULL)", fn_with(""),
         recreate_fn},
        {"function pinned to a different search_path", fn_with("SET search_path = public"),
         recreate_fn},
        // The regression pin for the temporary-schema finding: a path that omits pg_temp still
        // searches it first for type names, so this must be refused, not accepted as pg_catalog.
        {"function pinned to pg_catalog only (no pg_temp)", fn_with("SET search_path = pg_catalog"),
         recreate_fn},
        {"WHEN clause narrows the firing",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "BEFORE "
         "UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH ROW WHEN "
         "(OLD.is_active) "
         "EXECUTE FUNCTION auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
        {"recreated as AFTER (cannot set the generation on the row being written)",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "AFTER "
         "UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH ROW EXECUTE FUNCTION "
         "auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
        {"recreated as a statement-level trigger (no per-row NEW/OLD)",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "BEFORE "
         "UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH STATEMENT EXECUTE "
         "FUNCTION auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
        {"recreated to also fire on INSERT (tgtype 23, not 19)",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "BEFORE INSERT OR UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH ROW "
         "EXECUTE FUNCTION auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
        {"re-pointed at a byte-identical function under a different name",
         "CREATE FUNCTION auth.users_mfa_factor_gen_shadow() RETURNS trigger LANGUAGE plpgsql "
         "SET search_path = pg_catalog, pg_temp AS $$" +
             std::string(kBindingFnBody) +
             "$$; DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER "
             "users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users "
             "FOR EACH ROW EXECUTE FUNCTION auth.users_mfa_factor_gen_shadow(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql + "; DROP FUNCTION auth.users_mfa_factor_gen_shadow()"},
        {"re-pointed at a byte-identical function of the same name in another schema",
         "CREATE SCHEMA yuzu_test_shadow; CREATE FUNCTION yuzu_test_shadow.users_mfa_factor_gen() "
         "RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$" +
             std::string(kBindingFnBody) +
             "$$; DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER "
             "users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users "
             "FOR EACH ROW EXECUTE FUNCTION yuzu_test_shadow.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql + "; DROP SCHEMA yuzu_test_shadow CASCADE"},
        {"covers a wider column list (a superset of the two)",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen, mfa_last_counter ON auth.users FOR "
         "EACH ROW EXECUTE FUNCTION auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
        {"no longer covers the instant column",
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; CREATE TRIGGER users_mfa_factor_gen "
         "BEFORE "
         "UPDATE OF mfa_factor_gen ON auth.users FOR EACH ROW EXECUTE FUNCTION "
         "auth.users_mfa_factor_gen(); " +
             std::string(kRestoreTriggerSql),
         "DROP TRIGGER users_mfa_factor_gen ON auth.users; " + recreate_trigger + "; " +
             kRestoreTriggerSql},
    };
    for (const auto& t : tampers) {
        INFO("tamper: " << t.name);
        run_sql(conn.get(), t.apply);
        CHECK_FALSE(second_store_opens(db.dsn()));
        run_sql(conn.get(), t.restore);
        CHECK(second_store_opens(db.dsn()));
    }
}

TEST_CASE("AuthDB recovery bypass opens past a tampered trigger and never reports binding enforced",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    PgConn conn = connect(db.dsn());
    // Opens a store with `check`, seeds the account t1 and reads its status, so the status
    // assertions observe `MfaStatus::binding_enforced` (an absent account answers an error before
    // that field is set). `after` runs on the open store, for the recovery primitive.
    const auto open_with = [&](yuzu::server::MfaBindingCheck check, bool& opened,
                               bool& enforced_flag, bool& enforced_status,
                               const std::function<void(AuthDB&)>& after = {},
                               bool read_status = true) {
        yuzu::test::TempDir keys{"yuzu_test_keys_"};
        FileKeyProvider provider(keys.path);
        SecretCodec codec(provider);
        PgPool pool{{.conninfo = db.dsn(), .size = 2}};
        AuthDB store{pool, codec, /*cleanup_interval_secs=*/0, check};
        opened = store.is_open();
        enforced_flag = store.mfa_binding_enforced();
        enforced_status = false;
        if (opened) {
            // The account is created on the first open; a later open finds it already there, so
            // the upsert result is not asserted: the status read below is what must succeed.
            (void)store.upsert_user("t1", "h", "s", yuzu::server::auth::Role::user);
            if (read_status) {
                const auto st = store.mfa_status("t1");
                REQUIRE(st.has_value());
                enforced_status = st->binding_enforced;
            }
            if (after)
                after(store);
        }
    };
    bool opened = false, flag = false, status = false;

    // Tampered: the default refuses to open, the recovery bypass opens.
    run_sql(conn.get(), "ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen");
    open_with(yuzu::server::MfaBindingCheck::kEnforce, opened, flag, status);
    CHECK_FALSE(opened);
    open_with(yuzu::server::MfaBindingCheck::kBypassForRecovery, opened, flag, status);
    CHECK(opened);
    CHECK_FALSE(flag); // fail closed for any binding decision made through it
    CHECK_FALSE(status);

    // The recovery promise itself: with the trigger disabled, the bypassed store can still clear
    // an enrolled account's factor (the whole point of the bypass).
    run_sql(conn.get(), "UPDATE auth.users SET mfa_totp_secret = '\\x01'::bytea, "
                        "mfa_enrolled_at = now() WHERE username = 't1'");
    // (The seeded secret is not a valid envelope, so the status of the still-enrolled row is not
    // read: only the clear is under test.)
    open_with(
        yuzu::server::MfaBindingCheck::kBypassForRecovery, opened, flag, status,
        [&](AuthDB& store) {
            REQUIRE(store.mfa_disable("t1").has_value());
            const auto after_clear = store.mfa_status("t1");
            REQUIRE(after_clear.has_value());
            CHECK_FALSE(after_clear->enrolled);
        },
        /*read_status=*/false);
    CHECK(opened);

    // Intact: the bypass still reports the binding as not enforced (a bypassed instance never
    // vouches for it), while the default is unchanged and DOES report it enforced.
    run_sql(conn.get(), kRestoreTriggerSql);
    open_with(yuzu::server::MfaBindingCheck::kEnforce, opened, flag, status);
    CHECK(opened);
    CHECK(flag);
    CHECK(status);
    open_with(yuzu::server::MfaBindingCheck::kBypassForRecovery, opened, flag, status);
    CHECK(opened);
    CHECK_FALSE(flag);
    CHECK_FALSE(status);
}

TEST_CASE("AuthDB trigger validation is sticky once it observes tampering",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    h.db.set_binding_validation_memo_for_test(std::chrono::milliseconds(0)); // validate every read
    REQUIRE(h.db.upsert_user("t1", "h", "s", yuzu::server::auth::Role::user).has_value());
    CHECK(h.db.mfa_status("t1")->binding_enforced);

    run_sql(h.conn.get(), "ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen");
    auto seen = h.db.mfa_status("t1");
    REQUIRE(seen.has_value()); // logins and proving keep working; only the binding is withdrawn
    CHECK_FALSE(seen->binding_enforced);

    // Re-enabling does not re-admit: changes made while it was off are not reconstructable.
    run_sql(h.conn.get(), kRestoreTriggerSql);
    CHECK_FALSE(h.db.mfa_status("t1")->binding_enforced);
    CHECK_FALSE(h.db.mfa_status("t1")->binding_enforced);

    // A new instance runs the boot check afresh and is the gate back in.
    PgPool pool2{{.conninfo = db.dsn(), .size = 2}};
    yuzu::test::TempDir keys2{"yuzu_test_keys_"};
    FileKeyProvider provider2(keys2.path);
    SecretCodec codec2(provider2);
    AuthDB fresh{pool2, codec2, 0};
    REQUIRE(fresh.is_open());
    CHECK(fresh.mfa_status("t1")->binding_enforced);
}

// cpps-3 / up-2 (#6079 Gate 3/4/8): once ONE validation has come back inconclusive, no reader may
// see "enforced" until a later check returns Valid. Only the compare-exchange winner runs the
// catalog query; before the latch, a loser that arrived while a winner's query was in flight
// read the stale "enforced". The forced-Unknown seam stands in for a catalog query that cannot
// run, and the hook holds the winner INSIDE that check so the loser provably reads mid-flight.
TEST_CASE("AuthDB inconclusive trigger validation reads not-enforced for a reader that loses the "
          "exchange while the winner's check is in flight",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    h.db.set_binding_validation_memo_for_test(std::chrono::milliseconds(60'000));
    REQUIRE(h.db.upsert_user("u1", "h", "s", yuzu::server::auth::Role::user).has_value());
    CHECK(h.db.mfa_status("u1")->binding_enforced); // memo armed, check Valid

    h.db.set_binding_check_unknown_for_test(true); // memo due now; every check is inconclusive
    // First episode: latches (nothing in flight, so a plain sequential read).
    CHECK_FALSE(h.db.mfa_status("u1")->binding_enforced);
    CHECK(h.db.mfa_binding_enforced()); // the sticky gauge flag is NOT touched by an Unknown

    // Second episode, mid-flight: the winner is held inside its inconclusive check; a second
    // reader loses the exchange and must still read "not enforced" (the latch from episode 1).
    std::mutex mu;
    std::condition_variable cv;
    bool in_check = false;
    bool release = false;
    h.db.set_binding_check_hook_for_test([&] {
        std::unique_lock lk(mu);
        in_check = true;
        cv.notify_all();
        cv.wait(lk, [&] { return release; });
    });
    std::optional<bool> winner_enforced;
    std::optional<bool> loser_enforced;
    {
        std::jthread winner([&] {
            auto s = h.db.mfa_status("u1");
            if (s)
                winner_enforced = s->binding_enforced;
        });
        // Declared AFTER the winner so it is destroyed BEFORE the jthread joins: it releases the
        // winner even if a REQUIRE below throws, so the join can never hang (Gate 8b S1).
        struct ReleaseGuard {
            std::mutex& mu;
            std::condition_variable& cv;
            bool& release;
            ~ReleaseGuard() {
                {
                    std::lock_guard lk(mu);
                    release = true;
                }
                cv.notify_all();
            }
        } guard{mu, cv, release};
        {
            std::unique_lock lk(mu);
            REQUIRE(cv.wait_for(lk, std::chrono::seconds(10), [&] { return in_check; }));
        }
        // The winner is inside the check and has advanced the memo: this read loses the exchange.
        auto s = h.db.mfa_status("u1");
        if (s)
            loser_enforced = s->binding_enforced;
    } // the guard releases the winner, then the winner joins, before any assertion about it
    h.db.set_binding_check_hook_for_test({});
    REQUIRE(winner_enforced.has_value());
    REQUIRE(loser_enforced.has_value());
    CHECK_FALSE(*winner_enforced);
    CHECK_FALSE(*loser_enforced); // pre-fix: the loser read the stale "enforced"

    // A concurrent burst while the fault persists: every reader that gets an answer refuses.
    // (Four threads on a pool of four; a busy store is not asserted on.)
    std::atomic<int> enforced{0};
    {
        std::vector<std::jthread> workers;
        workers.reserve(4);
        for (int i = 0; i < 4; ++i) {
            workers.emplace_back([&] {
                for (int round = 0; round < 20; ++round) {
                    auto s = h.db.mfa_status("u1");
                    if (s && s->binding_enforced)
                        ++enforced;
                }
            });
        }
    } // jthreads join here, before any assertion
    CHECK(enforced.load() == 0);

    // Recovery: the latch clears on the next Valid check (the process was never poisoned).
    h.db.set_binding_check_unknown_for_test(false);
    CHECK(h.db.mfa_status("u1")->binding_enforced);
    CHECK(h.db.mfa_binding_enforced());
}

TEST_CASE("AuthDB trigger validation latches (Invalid, sticky) on an AFTER or statement-level "
          "recreation",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    h.db.set_binding_validation_memo_for_test(std::chrono::milliseconds(0));
    REQUIRE(h.db.upsert_user("sh", "h", "s", yuzu::server::auth::Role::user).has_value());
    CHECK(h.db.mfa_status("sh")->binding_enforced);
    std::string shape;
    SECTION("AFTER row trigger") {
        shape = "AFTER UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH ROW";
    }
    SECTION("BEFORE statement-level trigger") {
        shape = "BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen ON auth.users FOR EACH STATEMENT";
    }
    run_sql(h.conn.get(), "DROP TRIGGER users_mfa_factor_gen ON auth.users");
    run_sql(h.conn.get(), "CREATE TRIGGER users_mfa_factor_gen " + shape +
                              " EXECUTE FUNCTION auth.users_mfa_factor_gen()");
    run_sql(h.conn.get(), kRestoreTriggerSql);
    CHECK_FALSE(h.db.mfa_status("sh")->binding_enforced);
    CHECK_FALSE(h.db.mfa_binding_enforced());
    // Restoring the canonical trigger does not re-admit: sticky until restart.
    run_sql(h.conn.get(), "DROP TRIGGER users_mfa_factor_gen ON auth.users");
    run_sql(h.conn.get(), "CREATE TRIGGER users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, "
                          "mfa_factor_gen ON auth.users FOR EACH ROW EXECUTE FUNCTION "
                          "auth.users_mfa_factor_gen()");
    run_sql(h.conn.get(), kRestoreTriggerSql);
    CHECK_FALSE(h.db.mfa_status("sh")->binding_enforced);
}

TEST_CASE("AuthDB trigger validation under 8 concurrent readers latches when the trigger is "
          "disabled between phases and stays latched after it is restored",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    constexpr int kThreads = 8;
    constexpr int kCalls = 25;
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("cc", "h", "s", yuzu::server::auth::Role::user).has_value());
    // A reader store with a pool wide enough for all threads at once (the harness pool is 4).
    yuzu::test::TempDir keys2{"yuzu_test_keys_"};
    FileKeyProvider provider2(keys2.path);
    SecretCodec codec2(provider2);
    PgPool wide{{.conninfo = db.dsn(), .size = kThreads + 1}};
    AuthDB reader{wide, codec2, /*cleanup_interval_secs=*/0};
    REQUIRE(reader.is_open());
    reader.set_binding_validation_memo_for_test(
        std::chrono::milliseconds(0)); // validate every read

    // Three phases separated by barriers, so what each reader must see is deterministic: (1) the
    // trigger is intact, every read is enforced; (2) thread 0 disabled it before the barrier
    // opened, so EVERY read is not-enforced (a flag that did not publish to all threads, or a
    // validation that raced and lost, shows here); (3) thread 0 restored it, and every read is
    // STILL not-enforced (the latch is sticky: a re-enable cannot reconstruct the missed
    // writes). Catch2 macros are used only after the join: they are not thread-safe.
    std::barrier start(kThreads);
    std::atomic<int> read_failures{0};
    std::atomic<int> phase1_unenforced{0};
    std::atomic<int> phase2_enforced{0};
    std::atomic<int> phase3_enforced{0};
    std::atomic<int> ddl_failures{0};
    const auto ddl = [&](const char* statement) {
        PgConn c{PQconnectdb(db.dsn().c_str())};
        PgResult r{PQexec(c.get(), statement)};
        if (PQstatus(c.get()) != CONNECTION_OK || !r.ok())
            ++ddl_failures;
    };
    const auto read_phase = [&](std::atomic<int>& wrong, bool expect_enforced) {
        for (int i = 0; i < kCalls; ++i) {
            auto st = reader.mfa_status("cc");
            if (!st.has_value()) {
                ++read_failures;
                continue;
            }
            if (st->binding_enforced != expect_enforced)
                ++wrong;
        }
    };
    {
        std::vector<std::jthread> threads;
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                start.arrive_and_wait();
                read_phase(phase1_unenforced, /*expect_enforced=*/true);
                start.arrive_and_wait();
                if (t == 0) {
                    ddl("ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen");
                    // One read completes the validation that observes the disabled trigger and
                    // latches the flag, so the barrier below publishes a finished observation:
                    // concurrent readers of the same expiry elect ONE validator and the losers
                    // proceed on the previous flag, which would make "every read is
                    // not-enforced" racy.
                    (void)reader.mfa_status("cc");
                }
                start.arrive_and_wait();
                read_phase(phase2_enforced, /*expect_enforced=*/false);
                start.arrive_and_wait();
                if (t == 0)
                    ddl("ALTER TABLE auth.users ENABLE ALWAYS TRIGGER users_mfa_factor_gen");
                start.arrive_and_wait();
                read_phase(phase3_enforced, /*expect_enforced=*/false);
            });
        }
    } // jthreads join here
    CHECK(ddl_failures.load() == 0);
    CHECK(read_failures.load() == 0);
    CHECK(phase1_unenforced.load() == 0);
    CHECK(phase2_enforced.load() == 0);
    CHECK(phase3_enforced.load() == 0);
    // Every call that starts after the join sees it too.
    CHECK_FALSE(reader.mfa_binding_enforced());
    CHECK_FALSE(reader.mfa_status("cc")->binding_enforced);
}

TEST_CASE(
    "binding-enforcement gauge is registered, reads 1 while healthy, and flips to 0 per store",
    "[pg][auth_db][mfa_binding]") {
    using yuzu::server::SessionStore;
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    SessionStore sessions{h.pool}; // the production shape: one database, both stores
    REQUIRE(sessions.is_open());

    yuzu::MetricsRegistry reg;
    yuzu::server::describe_mfa_binding_gauge(reg);
    const auto sample = [&](const char* store) {
        return reg.gauge(yuzu::server::kMfaBindingEnforcementGauge, {{"store", store}}).value();
    };

    // A store that is not wired publishes nothing: no series, never a false healthy value.
    yuzu::server::publish_mfa_binding_gauges(reg, nullptr, nullptr);
    CHECK(reg.serialize().find("{store=") == std::string::npos);

    yuzu::server::publish_mfa_binding_gauges(reg, &h.db, &sessions);
    const auto text = reg.serialize();
    CHECK(text.find("# TYPE yuzu_auth_mfa_binding_enforcement_ok gauge") != std::string::npos);
    CHECK(text.find("yuzu_auth_mfa_binding_enforcement_ok{store=\"auth\"} 1") != std::string::npos);
    CHECK(text.find("yuzu_auth_mfa_binding_enforcement_ok{store=\"session\"} 1") !=
          std::string::npos);

    // The auth flag flips only once a validation observes the fault, and the session store is
    // unaffected: the label names the store that failed.
    h.db.set_binding_validation_memo_for_test(std::chrono::milliseconds(0));
    sessions.set_binding_validation_memo_for_test(std::chrono::milliseconds{0});
    REQUIRE(h.db.upsert_user("g1", "h", "s", yuzu::server::auth::Role::user).has_value());
    run_sql(h.conn.get(), "ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen");
    yuzu::server::publish_mfa_binding_gauges(reg, &h.db, &sessions);
    CHECK(sample("auth") == 1.0); // tampered but not yet observed: request-driven validation
    REQUIRE(h.db.mfa_status("g1").has_value());
    yuzu::server::publish_mfa_binding_gauges(reg, &h.db, &sessions);
    CHECK(sample("auth") == 0.0);
    CHECK(sample("session") == 1.0);

    run_sql(h.conn.get(),
            "ALTER TABLE session_store.sessions DISABLE TRIGGER sessions_mfa_rebind_guard");
    REQUIRE(sessions.find("no-such-hash").has_value());
    yuzu::server::publish_mfa_binding_gauges(reg, &h.db, &sessions);
    CHECK(sample("session") == 0.0);
    CHECK(reg.serialize().find("yuzu_auth_mfa_binding_enforcement_ok{store=\"auth\"} 0") !=
          std::string::npos);

    // Sticky: repairing the triggers does not bring either gauge back; a restart does.
    run_sql(h.conn.get(), kRestoreTriggerSql);
    run_sql(h.conn.get(),
            "ALTER TABLE session_store.sessions ENABLE ALWAYS TRIGGER sessions_mfa_rebind_guard");
    REQUIRE(h.db.mfa_status("g1").has_value());
    REQUIRE(sessions.find("no-such-hash").has_value());
    yuzu::server::publish_mfa_binding_gauges(reg, &h.db, &sessions);
    CHECK(sample("auth") == 0.0);
    CHECK(sample("session") == 0.0);
}

TEST_CASE("AuthDB trigger validation cannot see a disable that ends before the next validation",
          "[pg][auth_db][mfa_binding][known-limitation]") {
    // Documented limit, asserted so the docs cannot overclaim: validation is request-driven and
    // looks at the catalog as it is NOW. A disable, a factor change and a re-enable that complete
    // between two validations pass the next one, and the generation did not move for the change
    // made in the window. The trust boundary is the database role.
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    h.db.set_binding_validation_memo_for_test(std::chrono::milliseconds(0));
    REQUIRE(h.db.upsert_user("k1", "h", "s", yuzu::server::auth::Role::user).has_value());
    auto f = enroll_full(h.db, "k1");
    REQUIRE(h.db.mfa_status("k1")->binding_enforced);

    run_sql(h.conn.get(), "ALTER TABLE auth.users DISABLE TRIGGER users_mfa_factor_gen");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = NULL WHERE username = 'k1'");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = 'k1'");
    run_sql(h.conn.get(), kRestoreTriggerSql);

    auto st = h.db.mfa_status("k1");
    REQUIRE(st.has_value());
    CHECK(st->binding_enforced);
    CHECK(st->factor_gen == f.result.factor_gen); // the generation did not move
}

TEST_CASE("AuthDB generation trigger fires under session_replication_role = replica; an origin "
          "trigger does not",
          "[pg][auth_db][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    REQUIRE(h.db.upsert_user("rp", "h", "s", yuzu::server::auth::Role::user).has_value());
    {
        PgResult probe{PQexec(h.conn.get(), "SET session_replication_role = replica")};
        if (!probe.ok()) {
            SKIP("test role is not a superuser: session_replication_role is not settable");
        }
    }
    // Negative control: a default ('O') trigger on a scratch table is skipped under replica.
    run_sql(h.conn.get(), "RESET session_replication_role");
    run_sql(h.conn.get(),
            "CREATE TABLE public.yuzu_test_ctrl (id int PRIMARY KEY, v int NOT NULL)");
    run_sql(h.conn.get(), "INSERT INTO public.yuzu_test_ctrl VALUES (1, 0)");
    run_sql(h.conn.get(),
            "CREATE FUNCTION public.yuzu_test_ctrl_fn() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN NEW.v := OLD.v + 100; RETURN NEW; END $$");
    run_sql(h.conn.get(),
            "CREATE TRIGGER yuzu_test_ctrl_trg BEFORE UPDATE ON public.yuzu_test_ctrl "
            "FOR EACH ROW EXECUTE FUNCTION public.yuzu_test_ctrl_fn()");
    run_sql(h.conn.get(), "SET session_replication_role = replica");
    run_sql(h.conn.get(), "UPDATE public.yuzu_test_ctrl SET v = 7 WHERE id = 1");
    run_sql(h.conn.get(), "UPDATE auth.users SET mfa_enrolled_at = now() WHERE username = 'rp'");
    const auto ctrl = scalar(h.conn.get(), "SELECT v FROM public.yuzu_test_ctrl WHERE id = 1");
    const auto gen = gen_of(h.conn.get(), "rp");
    run_sql(h.conn.get(), "RESET session_replication_role");
    CHECK(ctrl == "7"); // the origin trigger did NOT fire under replica
    CHECK(gen > 0);     // the ENABLE ALWAYS generation trigger DID (assigned a token)
}

#endif // YUZU_TEST_ENABLE_PG

TEST_CASE("AuthDB consume_and_enroll(require_single_use): a multi-use token is refused INSIDE the "
          "consume UPDATE, never counted, never enrolling; a single-use token still works (WP01)",
          "[pg][auth_db][enrollment][wp01]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    auto multi = h.db.create_token("fleet", 5, std::chrono::seconds(3600), "admin");
    auto unlimited = h.db.create_token("unlimited", 0, std::chrono::seconds(3600), "admin");
    auto single = h.db.create_token("recover", 1, std::chrono::seconds(3600), "admin");
    REQUIRE(multi.has_value());
    REQUIRE(unlimited.has_value());
    REQUIRE(single.has_value());

    for (const auto& t : {*multi, *unlimited}) {
        auto r = h.db.consume_and_enroll(t.raw_token, "agent-su", "h", "", "", "",
                                         /*enforce_new_id_charset=*/true, /*require_single_use=*/true);
        REQUIRE(r.has_value());
        CHECK(r->kind == CEK::token_rejected);
        CHECK(r->not_single_use);
        // Nothing was consumed and no enrollment row was created.
        CHECK(scalar(h.conn.get(),
                     "SELECT use_count::text FROM auth.enrollment_tokens WHERE token_id = $1",
                     {t.token_id}) == "0");
        CHECK(scalar(h.conn.get(), "SELECT count(*) FROM auth.pending_agents WHERE agent_id = $1",
                     {"agent-su"}) == "0");
    }
    // The same multi-use token is still usable WITHOUT the requirement (ordinary enrolment).
    auto ok = h.db.consume_and_enroll(multi->raw_token, "agent-su", "h", "", "", "");
    REQUIRE(ok.has_value());
    CHECK(ok->kind == CEK::enrolled);
    CHECK_FALSE(ok->not_single_use);

    auto s1 = h.db.consume_and_enroll(single->raw_token, "agent-su2", "h", "", "", "", true, true);
    REQUIRE(s1.has_value());
    CHECK(s1->kind == CEK::enrolled);
    // A spent single-use token is "already consumed", not "not single use".
    auto s2 = h.db.consume_and_enroll(single->raw_token, "agent-su3", "h", "", "", "", true, true);
    REQUIRE(s2.has_value());
    CHECK(s2->kind == CEK::token_rejected);
    CHECK_FALSE(s2->not_single_use);
    CHECK(s2->token_error == EnrollmentTokenError::already_consumed);
}

// OIDC sign-in administrator-group fact (#5182)
//
// `upsert_sso_identity` records, on EVERY sign-in and in BOTH arms, the group the sign-in
// resolved admin through (with the database clock) or NULL when it resolved user.

namespace {

struct IdpFact {
    std::string group;       ///< "" when the column is NULL
    bool group_null{false};
    bool at_null{false};
};

IdpFact idp_fact(PGconn* c, const std::string& principal) {
    const auto col = [&](const char* sql) { return scalar(c, sql, {principal}); };
    return IdpFact{
        col("SELECT coalesce(idp_admin_group, '') FROM auth.users WHERE username = $1"),
        col("SELECT (idp_admin_group IS NULL)::text FROM auth.users WHERE username = $1") == "true",
        col("SELECT (idp_admin_asserted_at IS NULL)::text FROM auth.users WHERE username = $1") ==
            "true"};
}

} // namespace

TEST_CASE("AuthDB upsert_sso_identity writes the administrator-group fact in the INSERT arm",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string admin = "oidc:https://idp.example#adm";
    const std::string user = "oidc:https://idp.example#usr";
    REQUIRE(h.db.upsert_sso_identity(admin, "https://idp.example", "adm", "A", "oidc", "grp-admin")
                .has_value());
    REQUIRE(h.db.upsert_sso_identity(user, "https://idp.example", "usr", "U", "oidc", "")
                .has_value());
    const auto a = idp_fact(h.conn.get(), admin);
    CHECK(a.group == "grp-admin");
    CHECK_FALSE(a.group_null);
    CHECK_FALSE(a.at_null);
    const auto u = idp_fact(h.conn.get(), user);
    CHECK(u.group_null);
    CHECK(u.at_null);
    // The fact never promotes: role stays 'user' on first insert, whatever the group.
    CHECK(h.db.get_user(admin)->role == yuzu::server::auth::Role::user);
}

TEST_CASE("AuthDB upsert_sso_identity asserts, clears and re-asserts the administrator-group fact "
          "in the conflict arm without touching role, is_active or elevation_eligible",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#sub-9";
    const auto sign_in = [&](const std::string& group) {
        REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "sub-9", "N", "oidc", group)
                    .has_value());
    };
    const auto frozen = [&] {
        return scalar(h.conn.get(),
                      "SELECT role || '|' || is_active::text || '|' || elevation_eligible::text "
                      "FROM auth.users WHERE username = $1",
                      {p});
    };

    sign_in(""); // INSERT arm, user: nothing attested
    CHECK(idp_fact(h.conn.get(), p).group_null);
    // Out-of-band standing grants a re-login must never disturb.
    run_sql(h.conn.get(), "UPDATE auth.users SET role = 'admin', elevation_eligible = TRUE "
                          "WHERE username = '" + p + "'");
    const std::string before = frozen();
    CHECK(before == "admin|true|true");

    sign_in("grp-admin"); // conflict arm asserts
    auto f = idp_fact(h.conn.get(), p);
    CHECK(f.group == "grp-admin");
    CHECK_FALSE(f.at_null);
    CHECK(frozen() == before);

    sign_in(""); // a later non-admin sign-in clears both columns
    f = idp_fact(h.conn.get(), p);
    CHECK(f.group_null);
    CHECK(f.at_null);
    CHECK(frozen() == before);

    sign_in("grp-admin-2"); // re-asserts, through a (reconfigured) group
    f = idp_fact(h.conn.get(), p);
    CHECK(f.group == "grp-admin-2");
    CHECK_FALSE(f.at_null);
    CHECK(frozen() == before);

    // The five-argument form carries no admin decision and therefore clears.
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "sub-9", "N", "oidc").has_value());
    CHECK(idp_fact(h.conn.get(), p).group_null);

    // A deactivated row stays deactivated (is_active untouched) and takes no fact, so a retry
    // cannot refresh the assertion time. The row is deactivated directly, leaving an earlier
    // fact in place, to show the sign-in itself removes it.
    sign_in("grp-admin");
    run_sql(h.conn.get(), "UPDATE auth.users SET is_active = FALSE WHERE username = '" + p + "'");
    for (int i = 0; i < 2; ++i) {
        sign_in("grp-admin");
        CHECK(scalar(h.conn.get(), "SELECT is_active::text FROM auth.users WHERE username = $1",
                     {p}) == "false");
        f = idp_fact(h.conn.get(), p);
        CHECK(f.group_null);
        CHECK(f.at_null);
    }
}

TEST_CASE("AuthDB upsert_sso_identity: an older sign-in cannot restore the administrator-group "
          "fact, a demotion always clears it, last_seen_at never moves back",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#order";
    const auto sign_in = [&](const std::string& group) {
        auto r = h.db.upsert_sso_identity(p, "https://idp.example", "order", "N", "oidc", group);
        REQUIRE(r.has_value());
        return *r;
    };
    // Stands for a row written by a sign-in whose transaction began after this one's.
    const auto newer_sign_in_wrote = [&](const std::string& set_fact) {
        run_sql(h.conn.get(), "UPDATE auth.users SET last_seen_at = now() + interval '1 hour', " +
                                  set_fact + " WHERE username = '" + p + "'");
    };
    const auto seen = [&] {
        return scalar(h.conn.get(), "SELECT last_seen_at::text FROM auth.users WHERE username = $1",
                      {p});
    };

    sign_in("grp-admin");
    newer_sign_in_wrote("idp_admin_group = NULL, idp_admin_asserted_at = NULL"); // a demotion
    const auto newest = seen();
    // The older administrator sign-in does not restore the fact, twice over: the first must not
    // have moved last_seen_at back for the second to pass.
    for (int i = 0; i < 2; ++i) {
        const auto change = sign_in("grp-admin");
        CHECK(change.previous_group.empty());
        CHECK(change.stored_group.empty());
        CHECK(idp_fact(h.conn.get(), p).group_null);
        CHECK(seen() == newest);
    }

    // A demoting sign-in always clears, even when the row looks newer (a database clock that
    // stepped back must not hold off a demotion), and last_seen_at still does not move back.
    newer_sign_in_wrote("idp_admin_group = 'grp-admin', idp_admin_asserted_at = now()");
    const auto before_demotion = seen();
    const auto change = sign_in("");
    CHECK(change.previous_group == "grp-admin");
    CHECK(change.stored_group.empty());
    CHECK(idp_fact(h.conn.get(), p).group_null);
    CHECK(seen() == before_demotion);
}

TEST_CASE("AuthDB upsert_sso_identity reports the recorded group before and after each write",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#pre";
    const auto expect = [&](const std::string& group, const std::string& before) {
        auto r = h.db.upsert_sso_identity(p, "https://idp.example", "pre", "N", "oidc", group);
        REQUIRE(r.has_value());
        CHECK(r->previous_group == before);
        CHECK(r->stored_group == group);
    };
    expect("g1", "");   // INSERT arm
    expect("g1", "g1"); // re-assertion: no transition
    expect("g2", "g1");
    expect("", "g2");
    expect("", "");
}

TEST_CASE("AuthDB remove_user clears the administrator-group fact",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#gone";
    const std::string other = "oidc:https://idp.example#stays";
    for (const auto& [who, sub] : {std::pair<std::string, std::string>{p, "gone"},
                                   std::pair<std::string, std::string>{other, "stays"}})
        REQUIRE(h.db.upsert_sso_identity(who, "https://idp.example", sub, "N", "oidc", "grp-admin")
                    .has_value());
    auto removed = h.db.remove_user(p);
    REQUIRE(removed.has_value());
    CHECK(*removed);
    const auto f = idp_fact(h.conn.get(), p);
    CHECK(f.group_null);
    CHECK(f.at_null);
    CHECK(idp_fact(h.conn.get(), other).group == "grp-admin");
}

TEST_CASE("AuthDB upsert_sso_identity refuses an embedded NUL in the group and leaves the fact",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#nul";
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "nul", "N", "oidc", "grp-admin")
                .has_value());
    auto bad = h.db.upsert_sso_identity(p, "https://idp.example", "nul", "N", "oidc",
                                        std::string("grp\0x", 5));
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error() == AuthDBError::WriteFailed);
    CHECK(idp_fact(h.conn.get(), p).group == "grp-admin");
}

TEST_CASE("AuthDB upsert_sso_identity drops an embedded NUL from the display name and still "
          "writes the fact, while a NUL in the match key or the group is refused",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#nulname";
    const std::string nul_name("Ev\0e", 4);
    REQUIRE(nul_name.size() == 4);
    // INSERT arm, then the conflict arm: both write the fact and the name with the NUL removed.
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "nulname", nul_name, "oidc",
                                     "grp-admin")
                .has_value());
    const auto name = [&] {
        return scalar(h.conn.get(), "SELECT display_name FROM auth.users WHERE username = $1",
                      {p});
    };
    CHECK(name() == "Eve");
    CHECK(idp_fact(h.conn.get(), p).group == "grp-admin");
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "nulname",
                                     std::string("Ann\0a", 5), "oidc", "")
                .has_value());
    CHECK(name() == "Anna");
    CHECK(idp_fact(h.conn.get(), p).group_null);

    // The match key is never stripped: a NUL in `sub` or `iss` is refused and the row stays.
    const std::string idp = "https://idp.example";
    for (const auto& [iss, sub] : {std::pair<std::string, std::string>{idp, {"nul\0name", 8}},
                                   std::pair<std::string, std::string>{{"https://idp\0x", 13},
                                                                       "nulname"}}) {
        auto bad = h.db.upsert_sso_identity(p, iss, sub, "Anna", "oidc", "grp-admin");
        REQUIRE_FALSE(bad.has_value());
        CHECK(bad.error() == AuthDBError::WriteFailed);
    }
    CHECK(idp_fact(h.conn.get(), p).group_null);
}

// The assertion time is authored in SQL from the DATABASE clock, never by the replica. The test
// makes the two clocks disagree: a function public.now() placed ahead of pg_catalog on the
// database's search path answers a fixed instant in 2001, so a statement that reads `now()` gets
// that instant, while a replica-authored timestamp (the system clock here) would not.
TEST_CASE("AuthDB upsert_sso_identity authors idp_admin_asserted_at from the database clock",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    {
        PgConn setup = connect(db.dsn());
        run_sql(setup.get(), "CREATE FUNCTION public.now() RETURNS timestamptz LANGUAGE sql "
                             "AS $$ SELECT '2001-02-03 04:05:06+00'::timestamptz $$");
        PgResult alter{PQexec(setup.get(),
                              "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = "
                              "public, pg_catalog', current_database()); END $$")};
        REQUIRE(alter.ok());
    }
    // New sessions (the harness pool) pick the search path up.
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#clock";
    // The rig works: this session's now() is the planted one, not the real clock.
    REQUIRE(scalar(h.conn.get(), "SELECT extract(year FROM now())::int::text") == "2001");
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "clock", "C", "oidc", "grp-admin")
                .has_value());
    const auto asserted = [&] {
        return scalar(h.conn.get(),
                      "SELECT to_char(idp_admin_asserted_at AT TIME ZONE 'UTC', "
                      "'YYYY-MM-DD HH24:MI:SS') FROM auth.users WHERE username = $1",
                      {p});
    };
    CHECK(asserted() == "2001-02-03 04:05:06"); // INSERT arm
    run_sql(h.conn.get(), "UPDATE auth.users SET idp_admin_asserted_at = NULL WHERE username = '" +
                              p + "'");
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "clock", "C", "oidc", "grp-admin")
                .has_value());
    CHECK(asserted() == "2001-02-03 04:05:06"); // conflict arm
}

// The upsert's wait on a contended users row is bounded by a transaction-scoped lock_timeout at
// the write budget (kAuthRecheckLockTimeout, 2 s), not by the pool's longer per-connection
// lock_timeout and statement_timeout. The expiry reads WriteFailed, leaves the row unchanged and
// leaks no transaction, so a retry after the lock is released succeeds on the same pool.
TEST_CASE("AuthDB upsert_sso_identity bounds its lock wait and fails closed on a held row",
          "[pg][auth_db][idp_admin_fact]") {
    YUZU_REQUIRE_PG_DB_TPL(db, auth_db_tpl);
    Harness h{db.dsn()};
    const std::string p = "oidc:https://idp.example#locked";
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "locked", "Old", "oidc", "")
                .has_value());
    const auto before = [&] {
        return scalar(h.conn.get(),
                      "SELECT display_name || '|' || (idp_admin_group IS NULL)::text "
                      "FROM auth.users WHERE username = $1",
                      {p});
    };
    REQUIRE(before() == "Old|true");

    PgConn locker = connect(db.dsn());
    run_sql(locker.get(), "BEGIN");
    run_sql(locker.get(), "SELECT 1 FROM auth.users WHERE username = '" + p + "' FOR UPDATE");
    std::optional<std::expected<yuzu::server::auth::SsoAdminFactChange, AuthDBError>> res;
    std::chrono::steady_clock::duration waited{};
    {
        std::jthread t([&] {
            const auto start = std::chrono::steady_clock::now();
            res = h.db.upsert_sso_identity(p, "https://idp.example", "locked", "New", "oidc",
                                           "grp-admin");
            waited = std::chrono::steady_clock::now() - start;
        });
        CHECK(yuzu::test::wait_for_pg_lock_waiter(db.dsn(), "%FOR NO KEY UPDATE%"));
    } // joins once the bounded lock wait expires, with the row lock still held
    run_sql(locker.get(), "ROLLBACK");
    REQUIRE(res.has_value());
    REQUIRE_FALSE(res->has_value());
    CHECK(res->error() == AuthDBError::WriteFailed);
    // Lower bound pins "waited the 2 s budget, then expired", not an instant refusal.
    CHECK(waited >= std::chrono::milliseconds{1500});
    CHECK(waited < std::chrono::seconds(5)); // below the pool's 10 s lock_timeout
    CHECK(before() == "Old|true");            // rolled back: no half-written fact

    // The pool is intact: the retry after the release lands both columns.
    REQUIRE(h.db.upsert_sso_identity(p, "https://idp.example", "locked", "New", "oidc",
                                     "grp-admin")
                .has_value());
    CHECK(before() == "New|false");
    CHECK(idp_fact(h.conn.get(), p).group == "grp-admin");
}
