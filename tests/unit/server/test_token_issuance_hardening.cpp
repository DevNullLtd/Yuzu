/**
 * test_token_issuance_hardening.cpp - ApiTokenStore token issuance hardening
 * (create_token_for / rotate_token_for), against live Postgres.
 *
 * What is pinned here:
 *   - A bearer whose token another replica has revoked, but that THIS replica still holds in its
 *     60 s validate cache, cannot mint or rotate (two ApiTokenStore instances over one PgPool
 *     are two replicas with separate caches). The legacy create_token is the control.
 *   - The recheck runs UNDER the principal advisory lock and sees every revoke committed while the
 *     issuance was parked, at READ COMMITTED and at a REPEATABLE READ or SERIALIZABLE database
 *     default (the store pins READ COMMITTED as its first statement): a raw revoke committed from
 *     a separate connection while the mint (or rotation) is parked makes it refuse and write
 *     nothing.
 *   - A concurrent revoke_for_principal queues behind a parked issuance (observed in pg_locks)
 *     and then covers the token the issuance minted (lock queueing only).
 *   - The lineage lifetime (lifetime_origin_at) survives rotation, confirm and the sweep, and the
 *     bearer lifetime rule refuses a longer-lived bearer rotating a shorter-lived plain sibling.
 *   - Every degraded path (gate refusal, gate unavailable, gate throwing, caller row unreadable,
 *     pool exhausted) refuses and writes zero rows.
 *   - The v5 migration backfills lifetime_origin_at.
 */

#include "api_token_store.hpp"
#include "engine_store_error_class.hpp"
#include "token_lifetime_policy.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "test_principal_lock_gate.hpp" // PrincipalLockGate
#include "test_token_issuance_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <expected>
#include <future>
#include <latch>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgConn;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;
using namespace std::chrono_literals;

namespace {

constexpr int64_t kDay = 24 * 3600;

int64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void exec_sql(PgPool& pool, const std::string& sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    PgResult r = pg::exec_params(lease.get(), sql.c_str(), params);
    REQUIRE((r.status() == PGRES_COMMAND_OK || r.status() == PGRES_TUPLES_OK));
}

// Every row for `principal`, revoked or not (list_tokens is owner-scoped and not filtered).
std::vector<ApiToken> all_rows(const ApiTokenStore& store, const std::string& principal) {
    auto rows = store.list_tokens(principal);
    REQUIRE(rows.has_value());
    return *rows;
}

// The ApiToken row a raw secret resolves to, via validate_token (which also warms THIS store's
// cache, exactly what the cross-replica tests rely on).
ApiToken resolve(ApiTokenStore& store, const std::string& raw) {
    auto tok = store.validate_token(raw);
    REQUIRE(tok.has_value());
    return *tok;
}

// The stored row for the (only) token of `principal` named `name`, read fresh from the database.
ApiToken row_named(const ApiTokenStore& store, const std::string& principal, const std::string& name) {
    for (const auto& r : all_rows(store, principal))
        if (r.name == name)
            return r;
    FAIL("no token named " << name);
    return {};
}

const ApiToken* find_by_id(const std::vector<ApiToken>& rows, const std::string& id) {
    for (const auto& r : rows)
        if (r.token_id == id)
            return &r;
    return nullptr;
}

} // namespace

// ── The cross-replica race ────────────────────────────────────────────────

TEST_CASE("issuance: a bearer revoked on another replica but cached here cannot MINT",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    REQUIRE(pool.valid());
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};
    REQUIRE(a.is_open());
    REQUIRE(b.is_open());

    const std::string principal = "alice-issuance";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw); // B now caches the bearer for 60 s

    auto revoked = a.revoke_for_principal(principal); // another replica revokes
    REQUIRE(revoked.has_value());
    CHECK(*revoked == 1);

    // The documented residual this PR closes for issuance: B still believes the token.
    CHECK(b.validate_token(*raw).has_value());

    const auto before = all_rows(b, principal).size();
    auto minted = b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "child", principal,
                                     now_s() + 30 * kDay);
    REQUIRE_FALSE(minted.has_value());
    CHECK(minted.error().find("token issuance refused") != std::string::npos);
    CHECK(detail::classify_engine_store_error(minted.error()) ==
          detail::EngineStoreErrorClass::IssuanceRefused);
    CHECK(all_rows(b, principal).size() == before); // zero rows written
    CHECK(b.issuance_caller_invalid() == 1);

    // Control: the legacy, unchecked form still mints for the stale cache holder. This is the
    // behaviour the checked form replaces on every production route.
    auto control = b.create_token("control", principal, now_s() + 30 * kDay);
    CHECK(control.has_value());
}

TEST_CASE("issuance: a bearer revoked on another replica but cached here cannot ROTATE",
          "[pg][token][issuance][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};
    REQUIRE(a.is_open());

    const std::string principal = "bob-issuance";
    auto bearer_raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    auto sibling_raw = a.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(bearer_raw.has_value());
    REQUIRE(sibling_raw.has_value());
    const ApiToken bearer = resolve(b, *bearer_raw);
    const ApiToken sibling = resolve(b, *sibling_raw);

    REQUIRE(a.revoke_token(bearer.token_id).has_value()); // only the bearer is revoked
    REQUIRE(b.validate_token(*bearer_raw).has_value());   // still cached on B

    const auto before = all_rows(b, principal).size();
    auto rotated = b.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                      7 * kDay, now_s(), principal, "", "");
    REQUIRE_FALSE(rotated.has_value());
    CHECK(rotated.error().find("token issuance refused") != std::string::npos);
    CHECK(all_rows(b, principal).size() == before);

    // Control: the unchecked legacy form rotates for the same stale caller.
    auto control = b.rotate_token(sibling.token_id, 7 * kDay, now_s(), principal, "", "");
    CHECK(control.has_value());
}

TEST_CASE("issuance: a revoked bearer is not handed an in-flight successor's secret (re-serve arm)",
          "[pg][token][issuance][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "carol-reserve";
    auto bearer_raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    auto sibling_raw = store.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(bearer_raw.has_value());
    REQUIRE(sibling_raw.has_value());
    const ApiToken bearer = resolve(store, *bearer_raw);
    const ApiToken sibling = resolve(store, *sibling_raw);

    // An interactive session starts the rotation: the successor's raw secret is now cached.
    auto first = store.rotate_token_for(IssuanceCaller::interactive(), sibling.token_id, 7 * kDay,
                                        now_s(), principal, "", "");
    REQUIRE(first.has_value());

    // The same principal's bearer is revoked; a re-serve would hand it the cached secret.
    REQUIRE(store.revoke_token(bearer.token_id).has_value());
    auto again = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error().find("token issuance refused") != std::string::npos);
}

// ── The recheck under the lock ────────────────────────────────────────────

namespace {

// Runs `mint` on a worker thread, parks it just after it takes the principal advisory lock
// (before the caller recheck), runs `while_parked` on the calling thread, releases the worker
// and returns what `mint` returned. The release guard is declared AFTER the future so that it is
// destroyed BEFORE it: a failed REQUIRE inside `while_parked` (or a timeout waiting for the
// park) still releases the parked worker, instead of the future's destructor blocking forever
// on a thread nobody will wake.
template <class Mint, class WhileParked>
auto run_parked(ApiTokenStore& store, Mint&& mint, WhileParked&& while_parked) {
    std::promise<void> reached;
    std::promise<void> release;
    auto reached_f = reached.get_future();
    auto release_f = release.get_future().share();
    std::atomic<bool> released{false};
    // Declared BEFORE the future, so it is destroyed AFTER the future has joined the worker: on an
    // unwind the hook (which captures this frame's promises) is cleared only once no thread can
    // still be running it, and never outlives this frame.
    struct ClearHookOnExit {
        ApiTokenStore& store;
        ~ClearHookOnExit() { store.test_hook_after_issuance_lock_ = nullptr; }
    } clear_hook{store};
    store.test_hook_after_issuance_lock_ = [&] {
        reached.set_value();
        release_f.wait();
    };
    auto fut = std::async(std::launch::async, std::forward<Mint>(mint));
    struct ReleaseOnExit {
        std::promise<void>& promise;
        std::atomic<bool>& done;
        ~ReleaseOnExit() {
            if (!done.exchange(true))
                promise.set_value();
        }
    } guard{release, released};
    REQUIRE(reached_f.wait_for(10s) == std::future_status::ready);
    while_parked();
    if (!released.exchange(true))
        release.set_value();
    return fut.get();
}

// One autocommit statement on a connection of its own (never the store's pool), committed before
// it returns: what another replica's revoke looks like to a transaction that is already open.
void commit_on_separate_connection(const std::string& dsn, const std::string& sql) {
    PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    PgResult r{PQexec(conn.get(), sql.c_str())};
    REQUIRE(r.ok());
}

// Sets the per-database default isolation level. It applies to connections opened AFTER the
// call, so the caller builds its pool afterwards.
void set_database_default_isolation(const std::string& dsn, const std::string& level) {
    commit_on_separate_connection(
        dsn, "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation = "
             "%L', current_database(), '" +
                 level + "'); END $$");
}

// True once a backend of THIS test database is waiting on an advisory lock (the queued revoke or
// confirm). Scoped to the test database: advisory locks of other databases show in pg_locks.
// Polled against a deadline, never a fixed sleep; the 10 s deadline matches the park wait in
// `run_parked`, so a loaded runner cannot fail this poll while the park itself is still allowed.
bool wait_for_advisory_waiter(const std::string& dsn) {
    for (int i = 0; i < 200; ++i) {
        PgConn conn{PQconnectdb(dsn.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult r{PQexec(conn.get(),
                          "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                          "AND database = (SELECT oid FROM pg_database WHERE datname = "
                          "current_database())")};
        if (r.ok() && PQntuples(r.get()) == 1 && std::string(PQgetvalue(r.get(), 0, 0)) != "0")
            return true;
        std::this_thread::sleep_for(50ms);
    }
    return false;
}

std::string default_isolation_seen_by(PgPool& pool) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    PgResult r{PQexec(lease.get(), "SHOW default_transaction_isolation")};
    REQUIRE(r.ok());
    REQUIRE(PQntuples(r.get()) == 1);
    return PQgetvalue(r.get(), 0, 0);
}

} // namespace

TEST_CASE("issuance: a bearer revoked while its mint is parked behind the principal lock is "
          "refused at every default isolation level (create)",
          "[pg][token][issuance][isolation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    // Read committed is the control. The other two are a server, role or DSN default that would
    // take the transaction's snapshot at the lock SELECT, before it waits, and so hide a revoke
    // that commits while it is parked, unless the store pins READ COMMITTED first.
    const std::string level = GENERATE(as<std::string>{}, "read committed", "repeatable read",
                                       "serializable");
    INFO("database default_transaction_isolation = " << level);
    set_database_default_isolation(db.dsn(), level);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}}; // opened after the ALTER
    REQUIRE(pool.valid());
    REQUIRE(default_isolation_seen_by(pool) == level);
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dave-interleave";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw); // B caches the live bearer
    const auto before = all_rows(b, principal).size();

    auto minted = run_parked(
        b,
        [&] {
            return b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "parked", principal,
                                      now_s() + 30 * kDay);
        },
        [&] {
            commit_on_separate_connection(
                db.dsn(), "UPDATE api_token_store.api_tokens SET revoked = TRUE WHERE token_id = '" +
                              bearer.token_id + "'");
        });

    REQUIRE_FALSE(minted.has_value());
    CHECK(minted.error() == kIssuanceRefusedMsg);
    CHECK(all_rows(b, principal).size() == before); // zero rows written for the principal
    CHECK(b.issuance_caller_invalid() == 1);
}

TEST_CASE("issuance: a bearer revoked while its rotation is parked behind the principal lock is "
          "refused at every default isolation level (rotate)",
          "[pg][token][issuance][isolation][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    const std::string level = GENERATE(as<std::string>{}, "read committed", "repeatable read",
                                       "serializable");
    INFO("database default_transaction_isolation = " << level);
    set_database_default_isolation(db.dsn(), level);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    REQUIRE(default_isolation_seen_by(pool) == level);
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dora-interleave";
    auto bearer_raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    auto sibling_raw = a.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(bearer_raw.has_value());
    REQUIRE(sibling_raw.has_value());
    const ApiToken bearer = resolve(b, *bearer_raw);
    const ApiToken sibling = resolve(b, *sibling_raw);
    const auto before = all_rows(b, principal).size();

    auto rotated = run_parked(
        b,
        [&] {
            return b.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                      7 * kDay, now_s(), principal, "", "");
        },
        [&] {
            commit_on_separate_connection(
                db.dsn(), "UPDATE api_token_store.api_tokens SET revoked = TRUE WHERE token_id = '" +
                              bearer.token_id + "'");
        });

    REQUIRE_FALSE(rotated.has_value());
    CHECK(rotated.error() == kIssuanceRefusedMsg);
    CHECK(all_rows(b, principal).size() == before);
    CHECK(row_named(b, principal, "sibling").rotation_group.empty()); // nothing was stamped
    CHECK(b.issuance_caller_invalid() == 1);
}

TEST_CASE("issuance: a revoke_for_principal queues behind a parked issuance on the principal lock and "
          "then covers what it minted (lock queueing only; the recheck is pinned above)",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dave-queue";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw);

    std::future<std::expected<std::size_t, std::string>> revoke;
    bool saw_waiter = false;
    bool still_blocked = false;
    auto minted = run_parked(
        b,
        [&] {
            return b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "parked", principal,
                                      now_s() + 30 * kDay);
        },
        [&] {
            // The revoke arrives while the issuance holds the lock: it must queue, not slip past.
            revoke = std::async(std::launch::async, [&] { return a.revoke_for_principal(principal); });
            saw_waiter = wait_for_advisory_waiter(db.dsn());
            still_blocked = revoke.wait_for(0ms) == std::future_status::timeout;
        });
    CHECK(saw_waiter);
    CHECK(still_blocked);
    auto revoked = revoke.get();
    REQUIRE(minted.has_value()); // ordered before the revoke
    REQUIRE(revoked.has_value());
    CHECK(*revoked == 2); // the bearer AND the token it just minted
    CHECK(a.list_active_for_principal(principal).empty());
}

TEST_CASE("issuance: a revoke_for_principal queued behind a parked mint covers the minted token "
          "at every default isolation level (the revoker takes the lock at READ COMMITTED too)",
          "[pg][token][issuance][isolation][revoke]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    // Read committed is the control. At a REPEATABLE READ or SERIALIZABLE database default a
    // revoker whose transaction took its snapshot at the lock SELECT (before it waited) would not
    // see the row the mint commits while it waits, and would report success over a live token.
    const std::string level = GENERATE(as<std::string>{}, "read committed", "repeatable read",
                                       "serializable");
    INFO("database default_transaction_isolation = " << level);
    set_database_default_isolation(db.dsn(), level);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}}; // opened after the ALTER
    REQUIRE(pool.valid());
    REQUIRE(default_isolation_seen_by(pool) == level);
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dave-revoker";
    auto raw = a.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(b, *raw);

    std::future<std::expected<std::size_t, std::string>> revoke;
    bool saw_waiter = false;
    auto minted = run_parked(
        b,
        [&] {
            return b.create_token_for(IssuanceCaller::bearer(bearer.token_id), "parked", principal,
                                      now_s() + 30 * kDay);
        },
        [&] {
            revoke = std::async(std::launch::async, [&] { return a.revoke_for_principal(principal); });
            saw_waiter = wait_for_advisory_waiter(db.dsn());
        });
    CHECK(saw_waiter);
    REQUIRE(minted.has_value()); // ordered before the revoke
    auto revoked = revoke.get();
    REQUIRE(revoked.has_value());
    CHECK(*revoked == 2); // the bearer AND the token minted while the revoke waited
    CHECK(a.list_active_for_principal(principal).empty());
    const auto rows = all_rows(a, principal);
    REQUIRE(rows.size() == 2);
    for (const auto& r : rows)
        CHECK(r.revoked);
    CHECK_FALSE(a.validate_token(*minted).has_value()); // and the minted secret no longer works
}

TEST_CASE("issuance: a rotation confirm queued behind a parked mint sees a revoke committed while it "
          "waited, at every default isolation level (the confirm takes the lock at READ COMMITTED)",
          "[pg][token][issuance][isolation][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    const std::string level = GENERATE(as<std::string>{}, "read committed", "repeatable read",
                                       "serializable");
    INFO("database default_transaction_isolation = " << level);
    set_database_default_isolation(db.dsn(), level);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    REQUIRE(pool.valid());
    REQUIRE(default_isolation_seen_by(pool) == level);
    ApiTokenStore a{pool};
    ApiTokenStore b{pool};

    const std::string principal = "dora-confirm";
    auto old_raw = a.create_token("old", principal, now_s() + 30 * kDay);
    REQUIRE(old_raw.has_value());
    const ApiToken old_tok = resolve(a, *old_raw);
    auto succ_raw = a.rotate_token_for(IssuanceCaller::interactive(), old_tok.token_id, 7 * kDay,
                                       now_s(), principal, "", "");
    REQUIRE(succ_raw.has_value());
    const ApiToken succ = resolve(a, *succ_raw); // the in-flight rotation pair is old + succ

    std::future<std::expected<void, std::string>> confirm;
    bool saw_waiter = false;
    auto minted = run_parked(
        b,
        [&] { return b.create_token_for(IssuanceCaller::interactive(), "parked", principal, 0); },
        [&] {
            confirm = std::async(std::launch::async, [&] {
                return a.confirm_token_rotation(succ.token_id, *succ_raw, principal, "", "");
            });
            saw_waiter = wait_for_advisory_waiter(db.dsn());
            // A write another replica commits AFTER the confirm is queued (so after any snapshot
            // it took at its first statement) and before it gets the lock.
            commit_on_separate_connection(
                db.dsn(), "UPDATE api_token_store.api_tokens SET revoked = TRUE WHERE token_id = '" +
                              succ.token_id + "'");
        });
    CHECK(saw_waiter);
    REQUIRE(minted.has_value());
    auto confirmed = confirm.get();
    // The confirm reads the successor as revoked: the group has one live credential left and
    // nothing is confirmed. A snapshot taken before the wait would still see the pair and go on to
    // confirm (or fail on the concurrent update) instead.
    REQUIRE_FALSE(confirmed.has_value());
    CHECK(confirmed.error().find("unresolved rotation metadata") != std::string::npos);
    CHECK_FALSE(row_named(a, principal, "old").revoked); // the predecessor was not retired
}

// ── Lineage lifetime across rotation ──────────────────────────────────────

namespace {

// Rewrites a minted token so it reads as granted `age_days` ago with `remaining_days` left.
void age_token(PgPool& pool, const std::string& token_id, int64_t age_days, int64_t remaining_days) {
    const int64_t now = now_s();
    exec_sql(pool,
             "UPDATE api_token_store.api_tokens SET created_at = $1::bigint, "
             "lifetime_origin_at = $1::bigint, expires_at = $2::bigint WHERE token_id = $3",
             {std::to_string(now - age_days * kDay), std::to_string(now + remaining_days * kDay),
              token_id});
}

// Rewrites a token's three grant instants independently (age_token moves created_at and the
// lineage origin together, which cannot tell the two apart). `origin` 0 leaves the lineage
// unstamped; `expires` 0 is perpetual.
void set_instants(PgPool& pool, const std::string& token_id, int64_t created, int64_t origin,
                  int64_t expires) {
    exec_sql(pool,
             "UPDATE api_token_store.api_tokens SET created_at = $1::bigint, "
             "lifetime_origin_at = $2::bigint, expires_at = $3::bigint WHERE token_id = $4",
             {std::to_string(created), std::to_string(origin), std::to_string(expires), token_id});
}

} // namespace

TEST_CASE("issuance: a 365-day token rotated on day 300 keeps its 365-day lineage across "
          "rotate, confirm and a three-hop chain",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "erin-lineage";
    auto raw = store.create_token("long", principal, now_s() + 365 * kDay);
    REQUIRE(raw.has_value());
    ApiToken tok = row_named(store, principal, "long");
    age_token(pool, tok.token_id, 300, 65);
    tok = row_named(store, principal, "long");
    const int64_t origin = tok.lifetime_origin();
    REQUIRE(token_lifetime::lineage_lifetime(origin, tok.expires_at).secs == 365 * kDay);

    std::string current_id = tok.token_id;
    for (int hop = 1; hop <= 3; ++hop) {
        auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), current_id, 7 * kDay,
                                               now_s(), principal, "", "");
        REQUIRE(succ_raw.has_value());
        ApiToken succ = resolve(store, *succ_raw);
        // created_at is the successor's own mint instant, but the lineage origin is carried.
        CHECK(succ.created_at >= now_s() - 5);
        CHECK(succ.lifetime_origin() == origin);
        CHECK(token_lifetime::lineage_lifetime(succ.lifetime_origin(), succ.expires_at).secs ==
              365 * kDay);
        // Confirm clears the rotation linkage; the surviving successor keeps the origin.
        REQUIRE(store.confirm_token_rotation(succ.token_id, *succ_raw, principal, "", "")
                    .has_value());
        auto rows = all_rows(store, principal);
        const ApiToken* survivor = find_by_id(rows, succ.token_id);
        REQUIRE(survivor != nullptr);
        CHECK(survivor->rotation_group.empty());
        CHECK(survivor->lifetime_origin() == origin);
        current_id = succ.token_id;
    }
}

TEST_CASE("issuance: the rotation sweep keeps the successor's lineage origin",
          "[pg][token][issuance][rotation][lifetime][sweep]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const int64_t now = now_s();
    // Settle the sweep's clock-guard bootstrap over an empty table (see test_api_token_store.cpp).
    auto anchor = store.sweep_expired_rotations(now);
    REQUIRE(anchor.outcome != ApiTokenStore::SweepOutcome::Failed);

    const std::string principal = "frank-sweep";
    auto raw = store.create_token("long", principal, now + 200 * kDay);
    REQUIRE(raw.has_value());
    ApiToken tok = row_named(store, principal, "long");
    age_token(pool, tok.token_id, 100, 200);
    tok = row_named(store, principal, "long");
    const int64_t origin = tok.lifetime_origin();

    auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), tok.token_id, 7 * kDay,
                                           now, principal, "", "");
    REQUIRE(succ_raw.has_value());
    ApiToken succ = resolve(store, *succ_raw); // UP-5: the sweep needs the successor presented
    exec_sql(pool,
             "UPDATE api_token_store.api_tokens SET overlap_expires_at = $1::bigint WHERE "
             "token_id = $2",
             {std::to_string(now - 1), tok.token_id});

    auto swept = store.sweep_expired_rotations(now);
    REQUIRE(swept.outcome == ApiTokenStore::SweepOutcome::Ok);
    auto rows = all_rows(store, principal);
    const ApiToken* survivor = find_by_id(rows, succ.token_id);
    REQUIRE(survivor != nullptr);
    CHECK_FALSE(survivor->revoked);
    CHECK(survivor->rotation_group.empty()); // linkage cleared by the sweep
    CHECK(survivor->lifetime_origin() == origin);
}

TEST_CASE("issuance: an explicit successor_expires_at override only moves the lineage end, never the "
          "origin",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "gina-override";
    auto raw = store.create_token("long", principal, now_s() + 100 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken tok = resolve(store, *raw);
    const int64_t shorter = now_s() + 40 * kDay;
    auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), tok.token_id, 7 * kDay,
                                           now_s(), principal, "", "", shorter);
    REQUIRE(succ_raw.has_value());
    const ApiToken succ = resolve(store, *succ_raw);
    CHECK(succ.expires_at == shorter);
    CHECK(succ.lifetime_origin() == tok.lifetime_origin());
    CHECK(token_lifetime::lineage_lifetime(succ.lifetime_origin(), succ.expires_at).secs <
          token_lifetime::lineage_lifetime(tok.lifetime_origin(), tok.expires_at).secs);
}

// ── Bearer lifetime rule ──────────────────────────────────────────────────

TEST_CASE("issuance: bearer lifetime rule - who may rotate which sibling",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "hana-rule";
    const int64_t now = now_s();
    auto perpetual_raw = store.create_token("perpetual", principal, 0);
    auto short_raw = store.create_token("short", principal, now + 30 * kDay);
    auto long_raw = store.create_token("long", principal, now + 200 * kDay);
    REQUIRE(perpetual_raw.has_value());
    REQUIRE(short_raw.has_value());
    REQUIRE(long_raw.has_value());
    const ApiToken perpetual = resolve(store, *perpetual_raw);
    const ApiToken shortt = resolve(store, *short_raw);
    const ApiToken longt = resolve(store, *long_raw);
    auto rotate_as = [&](const IssuanceCaller& c, const ApiToken& target) {
        return store.rotate_token_for(c, target.token_id, 7 * kDay, now_s(), principal, "", "");
    };

    SECTION("a perpetual bearer cannot rotate a 30-day sibling") {
        auto r = rotate_as(IssuanceCaller::bearer(perpetual.token_id), shortt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate"); // folded, no oracle
        CHECK(store.issuance_bearer_lifetime_refused() == 1);
        CHECK(all_rows(store, principal).size() == 3); // nothing minted
    }
    SECTION("a long bearer cannot rotate a shorter sibling either") {
        CHECK_FALSE(rotate_as(IssuanceCaller::bearer(longt.token_id), shortt).has_value());
    }
    SECTION("a 30-day bearer may rotate itself") {
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), shortt).has_value());
    }
    SECTION("a perpetual bearer may rotate itself") {
        CHECK(rotate_as(IssuanceCaller::bearer(perpetual.token_id), perpetual).has_value());
    }
    SECTION("a 30-day bearer may rotate a longer or perpetual sibling") {
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), longt).has_value());
        CHECK(rotate_as(IssuanceCaller::bearer(shortt.token_id), perpetual).has_value());
    }
    SECTION("an interactive caller may rotate any sibling") {
        CHECK(rotate_as(IssuanceCaller::interactive(), shortt).has_value());
    }
    SECTION("the re-serve arm is covered by the same rule") {
        REQUIRE(rotate_as(IssuanceCaller::interactive(), shortt).has_value()); // mint arm
        auto again = rotate_as(IssuanceCaller::bearer(perpetual.token_id), shortt);
        REQUIRE_FALSE(again.has_value());
        CHECK(again.error() == "no such token to rotate");
    }
}

TEST_CASE("issuance: a tiered sibling is exempt from the bearer lifetime rule",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "ivan-tiered";
    const int64_t now = now_s();
    auto perpetual_raw = store.create_token("perpetual", principal, 0);
    auto tiered_raw = store.create_token("tiered", principal, now + 30 * kDay, "", "operator");
    REQUIRE(perpetual_raw.has_value());
    REQUIRE(tiered_raw.has_value());
    const ApiToken perpetual = resolve(store, *perpetual_raw);
    const ApiToken tiered = resolve(store, *tiered_raw);

    // The perpetual bearer is untiered (caller tier "" scope ""): the successor stays tiered, so
    // no lifetime ceiling is dodged and the rule does not apply.
    auto r = store.rotate_token_for(IssuanceCaller::bearer(perpetual.token_id), tiered.token_id,
                                    7 * kDay, now_s(), principal, "", "");
    CHECK(r.has_value());
    CHECK(store.issuance_bearer_lifetime_refused() == 0);
}

TEST_CASE("issuance: the bearer lifetime rule reads the LINEAGE origin, not created_at",
          "[pg][token][issuance][rotation][lifetime]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "nina-lineage-rule";
    const int64_t now = now_s();

    SECTION("a rotation successor of a 365-day lineage may not rotate a shorter plain sibling") {
        // A real rotation successor: created_at is its own mint instant (now) while its lineage is
        // 365 days. Read by created_at it would look 65 days long and be admitted below.
        auto long_raw = store.create_token("long", principal, now + 365 * kDay);
        REQUIRE(long_raw.has_value());
        ApiToken longt = row_named(store, principal, "long");
        age_token(pool, longt.token_id, 300, 65);
        longt = row_named(store, principal, "long");
        auto succ_raw = store.rotate_token_for(IssuanceCaller::interactive(), longt.token_id,
                                               7 * kDay, now_s(), principal, "", "");
        REQUIRE(succ_raw.has_value());
        const ApiToken succ = resolve(store, *succ_raw);
        REQUIRE(succ.created_at >= now - 5);
        REQUIRE(token_lifetime::lineage_lifetime(succ.lifetime_origin(), succ.expires_at).secs ==
                365 * kDay);

        auto other_raw = store.create_token("hundred", principal, now + 100 * kDay);
        REQUIRE(other_raw.has_value());
        const ApiToken other = resolve(store, *other_raw);

        auto r = store.rotate_token_for(IssuanceCaller::bearer(succ.token_id), other.token_id,
                                        7 * kDay, now_s(), principal, "", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate");
        CHECK(store.issuance_bearer_lifetime_refused() == 1);
    }
    SECTION("a plain bearer may rotate a sibling that is an aged 365-day lineage") {
        // The sibling's own created_at is recent and its remaining life short: only its lineage
        // origin shows it is the longer-lived credential. Read by created_at it would be
        // refused (65 days against the bearer's 200).
        auto bearer_raw = store.create_token("bearer", principal, now + 200 * kDay);
        auto sibling_raw = store.create_token("aged", principal, now + 65 * kDay);
        REQUIRE(bearer_raw.has_value());
        REQUIRE(sibling_raw.has_value());
        const ApiToken bearer = resolve(store, *bearer_raw);
        const ApiToken sibling = resolve(store, *sibling_raw);
        set_instants(pool, sibling.token_id, now - kDay, now - 300 * kDay, now + 65 * kDay);

        auto r = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
        CHECK(r.has_value());
        CHECK(store.issuance_bearer_lifetime_refused() == 0);
    }
    SECTION("an equal-lifetime sibling is admitted (not longer, not shorter)") {
        auto bearer_raw = store.create_token("bearer", principal, now + 30 * kDay);
        auto sibling_raw = store.create_token("twin", principal, now + 30 * kDay);
        REQUIRE(bearer_raw.has_value());
        REQUIRE(sibling_raw.has_value());
        const ApiToken bearer = resolve(store, *bearer_raw);
        const ApiToken sibling = resolve(store, *sibling_raw);
        const int64_t t0 = now - 3600;
        set_instants(pool, bearer.token_id, t0, t0, t0 + 30 * kDay);
        set_instants(pool, sibling.token_id, t0, t0, t0 + 30 * kDay);

        auto r = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
        CHECK(r.has_value());
        CHECK(store.issuance_bearer_lifetime_refused() == 0);
    }
    SECTION("a perpetual bearer may rotate another perpetual sibling") {
        auto bearer_raw = store.create_token("bearer", principal, 0);
        auto sibling_raw = store.create_token("also-perpetual", principal, 0);
        REQUIRE(bearer_raw.has_value());
        REQUIRE(sibling_raw.has_value());
        const ApiToken bearer = resolve(store, *bearer_raw);
        const ApiToken sibling = resolve(store, *sibling_raw);

        auto r = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
        CHECK(r.has_value());
        CHECK(store.issuance_bearer_lifetime_refused() == 0);
    }
    SECTION("a bearer with created_at 0 and a bounded expiry is not comparable and is refused") {
        auto bearer_raw = store.create_token("bearer", principal, now + 30 * kDay);
        auto sibling_raw = store.create_token("sibling", principal, now + 30 * kDay);
        REQUIRE(bearer_raw.has_value());
        REQUIRE(sibling_raw.has_value());
        const ApiToken bearer = resolve(store, *bearer_raw);
        const ApiToken sibling = resolve(store, *sibling_raw);
        set_instants(pool, bearer.token_id, 0, 0, now + 30 * kDay);

        auto r = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                        7 * kDay, now_s(), principal, "", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate"); // folded, no oracle
        CHECK(store.issuance_bearer_lifetime_refused() == 1);
        CHECK(row_named(store, principal, "sibling").rotation_group.empty());
    }
}

TEST_CASE("issuance: an engine-principal token cannot be the calling bearer",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "oscar-engine-bearer";
    auto raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(store, *raw);
    // Control: as a human token the same bearer mints.
    REQUIRE(store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "control", principal,
                                   now_s() + 30 * kDay)
                .has_value());

    exec_sql(pool, "UPDATE api_token_store.api_tokens SET principal_kind = 'engine' WHERE token_id "
                   "= $1",
             {bearer.token_id});
    const auto before = all_rows(store, principal).size();
    auto minted = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal,
                                         now_s() + 30 * kDay);
    REQUIRE_FALSE(minted.has_value());
    CHECK(minted.error() == kIssuanceRefusedMsg);
    auto sibling_raw = store.create_token("sibling", principal, now_s() + 30 * kDay);
    REQUIRE(sibling_raw.has_value());
    const ApiToken sibling = resolve(store, *sibling_raw);
    auto rotated = store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), sibling.token_id,
                                          7 * kDay, now_s(), principal, "", "");
    REQUIRE_FALSE(rotated.has_value());
    CHECK(rotated.error() == kIssuanceRefusedMsg);
    CHECK(store.issuance_caller_invalid() == 2);
    CHECK(all_rows(store, principal).size() == before + 1); // only the sibling created above
}

// ── Degraded paths: refuse, write nothing ─────────────────────────────────

TEST_CASE("issuance: the pre-lock gate refuses, reports unavailable, or throws - never admits",
          "[pg][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "judy-gate";
    CHECK_FALSE(store.issuance_gate_wired());
    // Unwired = admit (the documented default; the tripwire and the boot assertion pin the wiring).
    REQUIRE(store.create_token_for(IssuanceCaller::interactive(), "t0", principal, 0).has_value());

    SECTION("refused") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kRefused; });
        CHECK(store.issuance_gate_wired());
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kIssuanceRefusedMsg);
        CHECK(store.issuance_gate_refused() == 1);
        // Rotation is gated the same way, ahead of any secret generation.
        const auto rows = all_rows(store, principal);
        REQUIRE(rows.size() == 1);
        auto rot = store.rotate_token_for(IssuanceCaller::interactive(), rows[0].token_id, 7 * kDay,
                                          now_s(), principal, "", "");
        REQUIRE_FALSE(rot.has_value());
        CHECK(rot.error() == kIssuanceRefusedMsg);
        CHECK(store.issuance_gate_refused() == 2); // once per refusal: the create and the rotation
        CHECK(store.issuance_gate_unavailable() == 0);
        CHECK(store.issuance_store_unavailable() == 0);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("unavailable") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kUnavailable; });
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(store.issuance_gate_unavailable() == 1);
        CHECK(store.issuance_gate_refused() == 0);
        CHECK(store.issuance_store_unavailable() == 0); // a distinct counter
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("throwing") {
        store.set_issuance_gate([](const std::string&) -> IssuanceVerdict {
            throw std::runtime_error("scim store exploded");
        });
        auto r = store.create_token_for(IssuanceCaller::interactive(), "t1", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("the engine-arm create_token and legacy rotate_token run the gate too") {
        store.set_issuance_gate([](const std::string&) { return IssuanceVerdict::kRefused; });
        CHECK_FALSE(store.create_token("legacy", principal, 0).has_value());
    }
}

TEST_CASE("issuance: an unrecognised caller, an empty bearer id, a foreign or expired bearer are "
          "refused",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "kara-caller";
    auto raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(store, *raw);

    CHECK_FALSE(store.create_token_for(IssuanceCaller::from_session_fields("scim", ""), "x",
                                       principal, 0)
                    .has_value());
    CHECK_FALSE(store.create_token_for(IssuanceCaller::from_session_fields("api_token", ""), "x",
                                       principal, 0)
                    .has_value());
    CHECK(store.issuance_caller_invalid() == 2);

    // A bearer may not mint for another principal.
    auto foreign = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x",
                                          "someone-else", 0);
    REQUIRE_FALSE(foreign.has_value());
    CHECK(foreign.error() == kIssuanceRefusedMsg);

    // A bearer id that names no row.
    CHECK_FALSE(store.create_token_for(IssuanceCaller::bearer("0123456789abcdef01234567"), "x",
                                       principal, 0)
                    .has_value());

    // An expired bearer.
    exec_sql(pool, "UPDATE api_token_store.api_tokens SET expires_at = $1::bigint WHERE token_id = $2",
             {std::to_string(now_s() - 10), bearer.token_id});
    CHECK_FALSE(store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0)
                    .has_value());

    // The unrecognised and empty ids never wrote a row.
    CHECK(all_rows(store, principal).size() == 1);

    // An interactive caller is unaffected by every bearer rule above.
    CHECK(store.create_token_for(IssuanceCaller::interactive(), "ok", principal, 0).has_value());
}

TEST_CASE("issuance: an unreadable caller row fails retryable, never admitted; an exhausted pool "
          "fails retryable with no row",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 3}};
    ApiTokenStore store{pool};

    const std::string principal = "liam-degraded";
    auto raw = store.create_token("bearer", principal, now_s() + 30 * kDay);
    REQUIRE(raw.has_value());
    const ApiToken bearer = resolve(store, *raw);

    SECTION("caller-row read failure") {
        exec_sql(pool, "ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at TO "
                       "lifetime_origin_at_x");
        auto r = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0);
        exec_sql(pool, "ALTER TABLE api_token_store.api_tokens RENAME COLUMN lifetime_origin_at_x "
                       "TO lifetime_origin_at");
        REQUIRE_FALSE(r.has_value());
        // Fail-closed AND retryable: the exact unavailable answer, not the refusal and not an admit.
        CHECK(r.error() == kIssuanceGateUnavailableMsg);
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(store.issuance_store_unavailable() == 1);
        CHECK(store.issuance_caller_invalid() == 0);
        CHECK(all_rows(store, principal).size() == 1);
    }
    SECTION("pool exhausted by held leases") {
        std::vector<PgPool::Lease> held;
        for (int i = 0; i < 3; ++i) {
            auto l = pool.acquire();
            REQUIRE(l);
            held.push_back(std::move(l));
        }
        auto r = store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "x", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kIssuanceStoreFailedMsg); // a fixed message, never the pool's own text
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::Transient);
        CHECK(store.issuance_store_unavailable() == 1);
        held.clear();
        CHECK(all_rows(store, principal).size() == 1);
    }
}

TEST_CASE("issuance: a permanent SQLSTATE rejection of the INSERT is a non-retryable fault, "
          "never the retryable default (UP-7)",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ApiTokenStore store{pool};
    REQUIRE(store.is_open());

    const std::string principal = "erin-permanent";
    // The rotation's predecessor exists BEFORE the constraint, which is NOT VALID so it spares it
    // and rejects every later row named 'poison' (SQLSTATE 23514, integrity constraint).
    auto pre = store.create_token("poison", principal, now_s() + 30 * kDay);
    REQUIRE(pre.has_value());
    const std::string pre_id = row_named(store, principal, "poison").token_id;
    exec_sql(pool, "ALTER TABLE api_token_store.api_tokens ADD CONSTRAINT yuzu_test_poison "
                   "CHECK (name <> 'poison') NOT VALID");

    SECTION("create: the rejection text, class and counter") {
        auto r = store.create_token_for(IssuanceCaller::interactive(), "poison", principal, 0);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kIssuanceStoreRejectedMsg); // never the database's own text
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::PermanentStoreFault);
        CHECK(store.issuance_store_unavailable() == 1);
        // A row the constraint admits still mints: only the rejected statement is permanent.
        CHECK(store.create_token_for(IssuanceCaller::interactive(), "fine", principal, 0)
                  .has_value());
    }
    SECTION("rotate: the successor INSERT is rejected the same way") {
        auto r = store.rotate_token_for(IssuanceCaller::interactive(), pre_id, 7 * kDay, now_s(),
                                        principal, "", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kIssuanceStoreRejectedMsg);
        CHECK(detail::classify_engine_store_error(r.error()) ==
              detail::EngineStoreErrorClass::PermanentStoreFault);
        CHECK(store.get_token(pre_id).value()->rotation_group.empty());
    }
}

TEST_CASE("issuance: two principals whose 32-bit hashtext keys collide do not serialize (UP-2)",
          "[pg][token][issuance]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 8}};
    ApiTokenStore store{pool};
    REQUIRE(store.is_open());

    // A birthday pair found by scanning 'p' || 1..400000 on PostgreSQL 18: equal 32-bit hashtext.
    const std::string a = "p41579";
    const std::string b = "p172953";
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        PgResult r = pg::exec_params(
            lease.get(),
            "SELECT hashtext($1) = hashtext($2), "
            "hashtextextended('api_token_store:principal:' || $1, 0) = "
            "hashtextextended('api_token_store:principal:' || $2, 0)",
            std::vector<std::string>{a, b});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(std::string(PQgetvalue(r.get(), 0, 0)) == "t"); // collides at 32 bits
        REQUIRE(std::string(PQgetvalue(r.get(), 0, 1)) == "f"); // and not at 64
    }

    yuzu::test::PrincipalLockGate gate(pool, a); // another session holds A's lock
    auto fa = std::async(std::launch::async, [&] {
        return store.create_token_for(IssuanceCaller::interactive(), "ta", a, 0);
    });
    REQUIRE(gate.wait_until_contended()); // A's issuance is parked behind the held lock
    auto fb = std::async(std::launch::async, [&] {
        return store.create_token_for(IssuanceCaller::interactive(), "tb", b, 0);
    });
    // B shares A's 32-bit key but not its lock: it finishes while A is still parked. A shared
    // key would hold it behind A's holder until the 10 s lock timeout.
    REQUIRE(fb.wait_for(5s) == std::future_status::ready);
    CHECK(fb.get().has_value());
    CHECK(fa.wait_for(0ms) == std::future_status::timeout);
    gate.release();
    CHECK(fa.get().has_value());
}

// ── Migration v5 ──────────────────────────────────────────────────────────

TEST_CASE("issuance: the v5 migration backfills lifetime_origin_at (best effort) and the store opens",
          "[pg][token][issuance][migration]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        PgResult meta{PQexec(conn.get(),
                             "CREATE TABLE public.schema_meta ("
                             "  store TEXT PRIMARY KEY, version INTEGER NOT NULL,"
                             "  upgraded_at BIGINT NOT NULL)")};
        REQUIRE(meta.ok());
        REQUIRE(PgResult{PQexec(conn.get(), "CREATE SCHEMA api_token_store")}.ok());
        // v1..v4 DDL, copied from migrations() in api_token_store.cpp (file-local there), which is
        // the source of truth: a column added by a migration at or below v4 must be mirrored here.
        PgResult ddl{PQexec(
            conn.get(),
            "CREATE TABLE api_token_store.api_tokens ("
            "  token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL,"
            "  principal_id TEXT NOT NULL DEFAULT '', scope_service TEXT NOT NULL DEFAULT '',"
            "  mcp_tier TEXT NOT NULL DEFAULT '',"
            "  principal_kind TEXT NOT NULL DEFAULT 'human' CHECK (principal_kind IN "
            "('human','engine')),"
            "  created_at BIGINT NOT NULL DEFAULT 0, expires_at BIGINT NOT NULL DEFAULT 0,"
            "  last_used_at BIGINT NOT NULL DEFAULT 0, revoked BOOLEAN NOT NULL DEFAULT FALSE,"
            "  rotation_group TEXT NOT NULL DEFAULT '', supersedes_token_id TEXT NOT NULL DEFAULT '',"
            "  overlap_expires_at BIGINT NOT NULL DEFAULT 0, confirmed_at BIGINT NOT NULL DEFAULT 0,"
            "  rotation_initiator TEXT NOT NULL DEFAULT '');"
            "CREATE INDEX api_tokens_principal_idx ON api_token_store.api_tokens (principal_id);"
            "CREATE TABLE api_token_store.rotation_retention_meta ("
            "  key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            // standalone row, an unconfirmed pair (predecessor 1000, successor 5000), a row with no
            // creation instant, and a successor whose predecessor row no longer exists
            "INSERT INTO api_token_store.api_tokens (token_id, token_hash, name, principal_id, "
            "created_at, expires_at) VALUES ('solo','h1','solo','p', 2000, 9000), "
            "('pred','h2','pred','p', 1000, 9000), ('nots','h4','nots','p', 0, 0);"
            "INSERT INTO api_token_store.api_tokens (token_id, token_hash, name, principal_id, "
            "created_at, expires_at, rotation_group, supersedes_token_id) "
            "VALUES ('succ','h3','succ','p', 5000, 9000, 'succ', 'pred'), "
            "('dang','h5','dang','p', 3000, 9000, 'dang', 'ghost');"
            "INSERT INTO public.schema_meta (store, version, upgraded_at) "
            "VALUES ('api_token_store', 4, extract(epoch FROM now())::bigint)")};
        REQUIRE(ddl.ok());
    }
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ApiTokenStore store{pool};
    REQUIRE(store.is_open());

    auto rows = store.list_tokens("p");
    REQUIRE(rows.has_value());
    auto origin_of = [&](const std::string& id) {
        const ApiToken* t = find_by_id(*rows, id);
        REQUIRE(t != nullptr);
        return t->lifetime_origin();
    };
    CHECK(origin_of("solo") == 2000);
    CHECK(origin_of("pred") == 1000);
    CHECK(origin_of("succ") == 1000); // the unconfirmed successor takes the predecessor's mint time
    CHECK(origin_of("nots") == 0);    // nothing to backfill from; lifetime_origin() reads created_at
    // A successor whose predecessor row is gone has nothing to take: it reads its own created_at.
    CHECK(origin_of("dang") == 3000);

    // The stored column itself: only the linked successor was stamped; the rest stay unstamped.
    auto stored_origin = [&](const std::string& id) {
        auto lease = pool.acquire();
        REQUIRE(lease);
        PgResult r = pg::exec_params(lease.get(),
                                     "SELECT lifetime_origin_at FROM api_token_store.api_tokens "
                                     "WHERE token_id = $1",
                                     std::vector<std::string>{id});
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(r.get()) == 1);
        return std::string(PQgetvalue(r.get(), 0, 0));
    };
    CHECK(stored_origin("solo") == "0");
    CHECK(stored_origin("pred") == "0");
    CHECK(stored_origin("succ") == "1000");
    CHECK(stored_origin("nots") == "0");
    CHECK(stored_origin("dang") == "0");
}

TEST_CASE("issuance: opening the store a second time leaves the v5 backfill result unchanged",
          "[pg][token][issuance][migration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    {
        ApiTokenStore first{pool};
        REQUIRE(first.is_open());
        REQUIRE(first.create_token("t", "p", now_s() + kDay).has_value());
    }
    // A stamped origin that differs from created_at: a second open must not run the backfill again.
    exec_sql(pool, "UPDATE api_token_store.api_tokens SET lifetime_origin_at = 7777 WHERE "
                   "principal_id = 'p'");
    ApiTokenStore second{pool};
    REQUIRE(second.is_open());
    auto rows = second.list_tokens("p");
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].lifetime_origin_at == 7777);
    auto lease = pool.acquire();
    REQUIRE(lease);
    PgResult v = pg::exec_params(lease.get(),
                                 "SELECT version FROM public.schema_meta WHERE store = $1",
                                 std::vector<std::string>{"api_token_store"});
    REQUIRE(v.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(v.get()) == 1);
    CHECK(std::atoi(PQgetvalue(v.get(), 0, 0)) >= 5);
}

// ── A bearer may not create a token of a higher class than its own ─────────

namespace {

// Mints a token through the unchecked interactive form and returns its stored row.
ApiToken seed_token(ApiTokenStore& store, const std::string& principal, const std::string& name,
                    int64_t expires_at, const std::string& scope = {},
                    const std::string& tier = {}) {
    REQUIRE(store.create_token(name, principal, expires_at, scope, tier).has_value());
    return row_named(store, principal, name);
}

void check_bearer_ineligible(const std::expected<std::string, std::string>& r) {
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == kIssuanceBearerIneligibleMsg);
    CHECK(detail::classify_engine_store_error(r.error()) ==
          detail::EngineStoreErrorClass::IssuanceRefused);
}

} // namespace

TEST_CASE("issuance: a bearer that may not carry administrator authority cannot create a token "
          "that may",
          "[pg][token][issuance][eligibility]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "oidc:olga-elig";
    const int64_t now = now_s();
    auto mint_as = [&](const ApiToken& bearer, int64_t expires_at, const std::string& scope = {},
                       const std::string& tier = {}) {
        return store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "child", principal,
                                      expires_at, scope, tier);
    };
    auto refused_and_nothing_written = [&](const ApiToken& bearer, int64_t expires_at) {
        const auto before = all_rows(store, principal).size();
        const auto counted = store.issuance_bearer_admin_ineligible();
        check_bearer_ineligible(mint_as(bearer, expires_at));
        CHECK(all_rows(store, principal).size() == before);
        CHECK(store.issuance_bearer_admin_ineligible() == counted + 1);
        CHECK(store.issuance_caller_invalid() == 0);
    };

    SECTION("a never-expiring bearer: an eligible target is refused, an ineligible one minted") {
        const ApiToken bearer = seed_token(store, principal, "bearer", 0);
        refused_and_nothing_written(bearer, now + 30 * kDay);
        CHECK(mint_as(bearer, 0).has_value());
        CHECK(mint_as(bearer, now + 91 * kDay).has_value());
        CHECK(mint_as(bearer, now + 30 * kDay, "", "readonly").has_value());
        CHECK(mint_as(bearer, now + 30 * kDay, "payments").has_value());
        CHECK(store.issuance_bearer_admin_ineligible() == 1);
    }
    SECTION("a 91-day bearer: refused at the default limit, admitted with no limit") {
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 91 * kDay);
        CHECK_FALSE(store.sso_admin_token_policy_wired());
        refused_and_nothing_written(bearer, now + 30 * kDay);
        store.set_sso_admin_token_policy(make_token_admin_policy(0));
        CHECK(store.sso_admin_token_policy_wired());
        CHECK(mint_as(bearer, now + 30 * kDay).has_value());
    }
    SECTION("authority switched off: no bearer creates a plain token, whatever either lifetime") {
        const ApiToken perpetual = seed_token(store, principal, "perpetual", 0);
        const ApiToken longer = seed_token(store, principal, "longer", now + 91 * kDay);
        const ApiToken shorter = seed_token(store, principal, "shorter", now + 30 * kDay);
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        for (const ApiToken* bearer : {&perpetual, &longer, &shorter}) {
            refused_and_nothing_written(*bearer, now + 1 * kDay);
            refused_and_nothing_written(*bearer, now + 91 * kDay);
            refused_and_nothing_written(*bearer, 0);
        }
        CHECK(mint_as(shorter, now + 7 * kDay, "", "readonly").has_value());
        CHECK(mint_as(shorter, now + 7 * kDay, "payments").has_value());
    }
    SECTION("the configured limit applies to both the target and the bearer") {
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 30 * kDay);
        store.set_sso_admin_token_policy(make_token_admin_policy(7));
        // Bearer over the limit: an eligible (in-limit) target is refused, a longer one is not.
        refused_and_nothing_written(bearer, now + 5 * kDay);
        CHECK(mint_as(bearer, now + 20 * kDay).has_value());
    }
    SECTION("an eligible bearer creates an eligible token") {
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 60 * kDay);
        CHECK(mint_as(bearer, now + 30 * kDay).has_value());
        CHECK(store.issuance_bearer_admin_ineligible() == 0);
    }
    SECTION("an admin-capable token created by a token may not outlive it") {
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 30 * kDay);
        CHECK(mint_as(bearer, now + 30 * kDay).has_value()); // the same instant
        refused_and_nothing_written(bearer, now + 30 * kDay + 1);
        refused_and_nothing_written(bearer, now + 60 * kDay); // within the 90-day limit
        // A token that cannot carry administrator authority is not held to it.
        CHECK(mint_as(bearer, now + 60 * kDay, "payments").has_value());
    }
    SECTION("with no limit, an expiring token still cannot create a never-expiring one") {
        store.set_sso_admin_token_policy(make_token_admin_policy(0));
        const ApiToken expiring = seed_token(store, principal, "expiring", now + 30 * kDay);
        refused_and_nothing_written(expiring, 0);
        const ApiToken never = seed_token(store, principal, "never", 0);
        CHECK(mint_as(never, 0).has_value());
        CHECK(mint_as(never, now + 400 * kDay).has_value());
    }
    SECTION("a tiered or service-scoped bearer cannot create a plain token, only its own class") {
        const ApiToken tiered =
            seed_token(store, principal, "tiered", now + 30 * kDay, "", "supervised");
        const ApiToken scoped = seed_token(store, principal, "scoped", now + 30 * kDay, "payments");
        refused_and_nothing_written(tiered, now + 30 * kDay);
        refused_and_nothing_written(scoped, now + 30 * kDay);
        CHECK(mint_as(tiered, now + 30 * kDay, "", "supervised").has_value());
        CHECK(mint_as(scoped, now + 30 * kDay, "payments").has_value());
    }
    SECTION("the bearer is judged on its lineage, not on created_at") {
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 10 * kDay);
        set_instants(pool, bearer.token_id, now, now - 100 * kDay, now + 10 * kDay);
        refused_and_nothing_written(bearer, now + 30 * kDay);
    }
    SECTION("a bearer with an untrusted lineage is ineligible even with no limit") {
        store.set_sso_admin_token_policy(make_token_admin_policy(0));
        const ApiToken bearer = seed_token(store, principal, "bearer", now + 30 * kDay);
        set_instants(pool, bearer.token_id, now, now + 100 * kDay, now + 30 * kDay);
        refused_and_nothing_written(bearer, now + 30 * kDay);
    }
    SECTION("an interactive caller is not subject to the rule") {
        CHECK(store
                  .create_token_for(IssuanceCaller::interactive(), "child", principal,
                                    now + 30 * kDay)
                  .has_value());
        CHECK(store.issuance_bearer_admin_ineligible() == 0);
    }
}

TEST_CASE("issuance: a bearer cannot rotate its way to a later-expiring administrator-capable "
          "token",
          "[pg][token][issuance][eligibility]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "oidc:rita-rotate";
    const int64_t now = now_s();
    const ApiToken bearer = seed_token(store, principal, "bearer", now + 30 * kDay);
    const auto rotate_as_bearer = [&](const std::string& target, std::optional<int64_t> expires) {
        return store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), target, 7 * kDay,
                                      now_s(), principal, "", "", expires);
    };
    const auto refused = [&](const std::string& target, std::optional<int64_t> expires) {
        const auto before = all_rows(store, principal).size();
        const auto counted = store.issuance_bearer_lifetime_refused();
        const auto r = rotate_as_bearer(target, expires);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate");
        CHECK(all_rows(store, principal).size() == before);
        CHECK(store.issuance_bearer_lifetime_refused() == counted + 1);
    };

    SECTION("a sibling that expires later") {
        const ApiToken later = seed_token(store, principal, "later", now + 60 * kDay);
        refused(later.token_id, std::nullopt);
    }
    SECTION("a later expiry asked for on itself") {
        refused(bearer.token_id, now + 60 * kDay);
    }
    SECTION("authority switched off: a never-expiring sibling") {
        const ApiToken perpetual = seed_token(store, principal, "perpetual", 0);
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        refused(perpetual.token_id, std::nullopt);
    }
    SECTION("authority switched off: a later expiry asked for on itself") {
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        refused(bearer.token_id, now + 200 * kDay);
    }
    SECTION("authority switched off: itself, expiry unchanged, still rotates") {
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        CHECK(rotate_as_bearer(bearer.token_id, std::nullopt).has_value());
    }
    SECTION("authority switched off: re-serving an in-flight successor that expires later") {
        const ApiToken sibling = seed_token(store, principal, "sibling", now + 30 * kDay);
        set_instants(pool, bearer.token_id, now, now, now + 30 * kDay);
        set_instants(pool, sibling.token_id, now, now, now + 30 * kDay);
        REQUIRE(store
                    .rotate_token(sibling.token_id, 7 * kDay, now_s(), principal, "", "",
                                  now + 200 * kDay)
                    .has_value());
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        refused(sibling.token_id, std::nullopt);
    }
    SECTION("authority switched off: a later tiered sibling still rotates") {
        const ApiToken tiered =
            seed_token(store, principal, "tiered", now + 60 * kDay, "", "supervised");
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        CHECK(rotate_as_bearer(tiered.token_id, std::nullopt).has_value());
    }
    SECTION("authority switched off: a later sibling over the default limit") {
        const ApiToken later = seed_token(store, principal, "later", now + 200 * kDay);
        store.set_sso_admin_token_policy(make_token_admin_policy(-1));
        refused(later.token_id, std::nullopt);
    }
    SECTION("itself, expiry unchanged") {
        CHECK(rotate_as_bearer(bearer.token_id, std::nullopt).has_value());
    }
    SECTION("re-serving an in-flight successor that expires later") {
        const ApiToken sibling = seed_token(store, principal, "sibling", now + 30 * kDay);
        // Same lineage as the bearer, so the lifetime rule admits it and only the expiry
        // rule can refuse.
        set_instants(pool, bearer.token_id, now, now, now + 30 * kDay);
        set_instants(pool, sibling.token_id, now, now, now + 30 * kDay);
        REQUIRE(store
                    .rotate_token(sibling.token_id, 7 * kDay, now_s(), principal, "", "",
                                  now + 60 * kDay)
                    .has_value());
        refused(sibling.token_id, std::nullopt);
    }
}

TEST_CASE("issuance: a local principal's bearer is not subject to the eligibility refusal",
          "[pg][token][issuance][eligibility]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "pete-local";
    const ApiToken bearer = seed_token(store, principal, "bearer", 0);
    CHECK(store
              .create_token_for(IssuanceCaller::bearer(bearer.token_id), "child", principal,
                                now_s() + 30 * kDay)
              .has_value());
    CHECK(store.issuance_bearer_admin_ineligible() == 0);
}

TEST_CASE("issuance: the eligibility refusal judges the bearer row read under the lock",
          "[pg][token][issuance][eligibility][isolation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "oidc:quinn-locked";
    const int64_t now = now_s();
    const ApiToken bearer = seed_token(store, principal, "bearer", now + 30 * kDay);
    auto minted = run_parked(
        store,
        [&] {
            return store.create_token_for(IssuanceCaller::bearer(bearer.token_id), "child",
                                          principal, now + 30 * kDay);
        },
        [&] {
            commit_on_separate_connection(
                db.dsn(), "UPDATE api_token_store.api_tokens SET lifetime_origin_at = " +
                              std::to_string(now - 365 * kDay) + " WHERE token_id = '" +
                              bearer.token_id + "'");
        });
    check_bearer_ineligible(minted);
    CHECK(all_rows(store, principal).size() == 1);
}

// Rotation carries no eligibility check of its own: the tier guard and the bearer lifetime rule
// already keep a bearer from obtaining an eligible successor it could not have held.
TEST_CASE("issuance: rotation gives an ineligible bearer no eligible credential it did not have",
          "[pg][token][issuance][eligibility][rotation]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ApiTokenStore store{pool};

    const std::string principal = "oidc:rosa-rotate";
    const int64_t now = now_s();
    const ApiToken eligible = seed_token(store, principal, "eligible", now + 30 * kDay);
    auto rotate_as = [&](const ApiToken& bearer, const ApiToken& target,
                         const std::string& tier = {}, const std::string& scope = {}) {
        return store.rotate_token_for(IssuanceCaller::bearer(bearer.token_id), target.token_id,
                                      7 * kDay, now_s(), principal, tier, scope);
    };
    auto eligibility_of = [&](const std::string& raw) {
        const ApiToken t = resolve(store, raw);
        return token_admin_eligibility(t.principal_kind, t.principal_id, t.scope_service,
                                       t.mcp_tier, t.lifetime_origin(), t.expires_at,
                                       TokenAdminPolicy{});
    };
    auto refused = [&](const std::expected<std::string, std::string>& r) {
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == "no such token to rotate");
    };

    SECTION("a never-expiring or 91-day bearer cannot rotate an eligible sibling") {
        const ApiToken perpetual = seed_token(store, principal, "perpetual", 0);
        const ApiToken longer = seed_token(store, principal, "longer", now + 91 * kDay);
        refused(rotate_as(perpetual, eligible));
        refused(rotate_as(longer, eligible));
    }
    SECTION("a tiered or service-scoped bearer cannot rotate a plain sibling") {
        const ApiToken tiered =
            seed_token(store, principal, "tiered", now + 30 * kDay, "", "supervised");
        const ApiToken scoped = seed_token(store, principal, "scoped", now + 30 * kDay, "payments");
        refused(rotate_as(tiered, eligible, "supervised"));
        refused(rotate_as(scoped, eligible, "", "payments"));
    }
    SECTION("an ineligible bearer's own successor stays ineligible") {
        const ApiToken longer = seed_token(store, principal, "longer", now + 91 * kDay);
        auto succ = rotate_as(longer, longer);
        REQUIRE(succ.has_value());
        CHECK(eligibility_of(*succ) == TokenAdminEligibility::kLifetimeTooLong);
    }
    SECTION("an eligible bearer rotating a never-expiring sibling gets an ineligible successor") {
        const ApiToken perpetual = seed_token(store, principal, "perpetual", 0);
        auto succ = rotate_as(eligible, perpetual);
        REQUIRE(succ.has_value());
        CHECK(eligibility_of(*succ) == TokenAdminEligibility::kLifetimeUnbounded);
    }
}
