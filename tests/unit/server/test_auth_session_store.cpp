/**
 * test_auth_session_store.cpp -- AuthManager ↔ durable SessionStore integration
 * (HA WS-1/1a, ADR-2002 §4).
 *
 * Exercises the store-backed AuthManager path: sessions written through to
 * Postgres, validated against it, and surviving on a FRESH AuthManager that
 * shares the same store — the stand-in for a second core replica / a restart
 * (the in-memory cache is cold there, so validation reads the durable row).
 *
 * A separate AuthManager with no store wired keeps the legacy in-memory path;
 * that is covered by test_auth_jit_elevation / test_mfa_step_up. Behind
 * YUZU_TEST_ENABLE_PG (server suite only) — skipped when the DSN is unset.
 */

#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp> // Config (for the /logout route-sink harness)

#include "auth_routes.hpp"    // AuthRoutes — the /logout route under test (#3716)
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "rbac_store.hpp"
#include "session_store.hpp"
#include "test_rbac_store_pg_helper.hpp" // RbacStorePg — RbacStore is PG-only (ADR-0041)
#include "test_principal_lock_gate.hpp" // SqlFault / SessionWipeFault (real, RAII-scoped faults)
#include "test_route_sink.hpp" // in-process HttpRouteSink (no socket — TSan-safe, #438)

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

using yuzu::server::auth::SessionTouch;

using yuzu::server::AuthRoutes;
using yuzu::server::Config;
using yuzu::server::SessionStore;
using yuzu::server::auth::AuthManager;
using yuzu::server::auth::effective_role;
using yuzu::server::auth::is_elevated;
using yuzu::server::auth::Role;
using yuzu::server::pg::PgPool;

namespace {

// Setup constructs the store (runs the migration), then closes all conns.
yuzu::test::PgTestTemplate authsess_tpl{"authsess", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    SessionStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("authsess template: store failed to migrate");
}};

// A store-backed AuthManager with no config file / AuthDB — just the session
// store, which is all the session lifecycle needs.
std::unique_ptr<AuthManager> make_mgr(SessionStore& store) {
    auto mgr = std::make_unique<AuthManager>();
    mgr->set_session_store(&store);
    return mgr;
}

// A store-backed AuthManager with a config file behind it, so user-management
// methods (upsert_user/update_role/remove_user) work in the config-file path.
std::unique_ptr<AuthManager> make_mgr_with_config(SessionStore& store) {
    auto mgr = std::make_unique<AuthManager>();
    auto cfg = yuzu::test::unique_temp_path("yuzu_test_authsess_");
    cfg += ".cfg";
    std::filesystem::create_directories(cfg.parent_path());
    std::filesystem::remove(cfg);
    mgr->load_config(cfg);
    mgr->set_session_store(&store);
    return mgr;
}

// A minimal AuthRoutes wired against a store-backed AuthManager and an
// in-process TestRouteSink, for the /logout route-sink test (#3716). Only the
// session store is real (so a fault-inject can force invalidate_session to
// fail); every other store is null — audit_log and emit_event both null-guard
// their store, and /logout dereferences nothing else. Member order is
// load-bearing: `routes` is declared BEFORE `sink` so the handlers the sink
// captures (which hold `routes`' `this`) outlive the sink on teardown
// (test_route_sink.hpp invariant #1).
struct LogoutHarness {
    Config cfg{};
    std::unique_ptr<AuthManager> mgr;
    std::shared_mutex oidc_mu;
    std::unique_ptr<yuzu::server::oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> routes;
    yuzu::server::test::TestRouteSink sink;

    explicit LogoutHarness(SessionStore& store) : mgr(make_mgr(store)) {
        cfg.https_enabled = false; // no `Secure` cookie suffix to reason about
        routes = std::make_unique<AuthRoutes>(cfg, *mgr, /*rbac=*/nullptr,
                                              /*api_token=*/nullptr, /*audit=*/nullptr,
                                              /*mgmt_group=*/nullptr, /*tag=*/nullptr,
                                              /*analytics=*/nullptr, oidc_mu, oidc_provider);
        routes->register_routes(sink);
    }
};

// A Cookie header carrying the session token; add HX-Request for the HTMX arm.
std::unordered_map<std::string, std::string> cookie_hdrs(const std::string& token, bool htmx) {
    std::unordered_map<std::string, std::string> h{{"Cookie", "yuzu_session=" + token}};
    if (htmx)
        h["HX-Request"] = "true";
    return h;
}

// Fault-inject: drop the durable schema so the next store op (DELETE / find /
// read_generation) fails — the standing pattern in this file's revoke tests.
void drop_session_schema(PgPool& pool) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    yuzu::server::pg::exec_params(lease.get(), "DROP SCHEMA session_store CASCADE",
                                  std::vector<std::string>{});
}

using yuzu::server::LocalMfaProof;

std::int64_t pg_now_ms(PgPool& pool) {
    auto lease = pool.acquire();
    auto r = yuzu::server::pg::exec_params(
        lease.get(), "SELECT (extract(epoch from now())*1000)::bigint", std::vector<std::string>{});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    return std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10);
}

} // namespace

TEST_CASE("AuthManager+SessionStore: mark_session_mfa_verified stores the carried DB-clock proof "
          "and advances the generation",
          "[auth][session_store][pg][stepup]") {
    // The Settings enrol-confirm stamp and POST /login/mfa/stepup both go through this primitive; the
    // bare-AuthManager route tests only reach its legacy system_clock branch, so this is the case
    // that pins the production (durable) one.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto mgr = make_mgr(store);

    auto token = mgr->create_local_session_for_test("alice", Role::admin, /*mfa_verified=*/false);
    REQUIRE_FALSE(token.empty());
    auto before = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(before.has_value());
    CHECK(before->steady_mfa_verified.time_since_epoch().count() == 0);

    auto g0 = store.read_generation();
    REQUIRE(g0.has_value());
    REQUIRE(mgr->mark_session_mfa_verified(token, LocalMfaProof{0, pg_now_ms(pool)}));
    auto g1 = store.read_generation();
    REQUIRE(g1.has_value());
    CHECK(*g1 > *g0); // every replica's cache drops its stale copy on the next refresh

    auto after = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK(after->steady_mfa_verified.time_since_epoch().count() != 0);
    // A fresh proof: derived from the DB-authored instant, so its age is small and never negative.
    const auto age = std::chrono::steady_clock::now() - after->steady_mfa_verified;
    CHECK(age >= std::chrono::steady_clock::duration::zero());
    CHECK(age < std::chrono::seconds(30));

    // A second manager on the same store (another replica) sees the proof through the durable row.
    auto other = make_mgr(store);
    auto seen = other->validate_session(token, SessionTouch::kSlide);
    REQUIRE(seen.has_value());
    CHECK(seen->steady_mfa_verified.time_since_epoch().count() != 0);

    // No such durable session: nothing is stamped and the caller is told so.
    CHECK_FALSE(
        mgr->mark_session_mfa_verified("no-such-session-token", LocalMfaProof{0, pg_now_ms(pool)}));
}

TEST_CASE("AuthManager+SessionStore: create_local_session → validate round-trips",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto mgr = make_mgr(store);
    REQUIRE(mgr->is_session_store_ok());

    auto token = mgr->create_local_session_for_test("alice", Role::admin, /*mfa_verified=*/true);
    REQUIRE_FALSE(token.empty());

    auto s = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK(s->username == "alice");
    CHECK(s->role == Role::admin);
    CHECK(effective_role(*s) == Role::admin);
    CHECK(s->auth_source == "local");
    // MFA proof was seeded — the wall-clock timestamp round-trips as non-sentinel.
    CHECK(s->mfa_verified_at.time_since_epoch().count() != 0);

    // The raw token is NEVER the store row key (secret-at-rest): the durable row
    // is keyed by the SHA-256 hash, so a find on the raw token misses.
    auto by_raw = store.find(token);
    REQUIRE(by_raw.has_value());
    CHECK_FALSE(by_raw->has_value());
    // The SHA-256 digest of the token is that key, and is also what an audit row's
    // session_id carries for the same cookie.
    auto by_digest = store.find(AuthManager::sha256_hex(token));
    REQUIRE(by_digest.has_value());
    CHECK(by_digest->has_value());
}

namespace {

// Move a durable session row's idle anchor `ms` into the past (the store authors it from the
// database clock, so the only way to age it without sleeping is to edit the row).
void age_session_row(PgPool& pool, const std::string& token, long long ms) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(
        lease.get(),
        "UPDATE session_store.sessions SET last_activity_ms = last_activity_ms - $2::bigint "
        "WHERE token_hash = $1",
        std::vector<std::string>{AuthManager::sha256_hex(token), std::to_string(ms)});
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

std::int64_t stored_last_activity_ms(SessionStore& store, const std::string& token) {
    auto found = store.find(AuthManager::sha256_hex(token));
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    return found->value().row.last_activity_ms;
}

} // namespace

TEST_CASE("AuthManager+SessionStore: SessionTouch::kNone adjudicates but records no activity (#7815)",
          "[auth][session_store][pg][touch][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto minter = make_mgr(store);
    minter->set_session_inactivity(std::chrono::seconds(4));
    const auto token = minter->create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());

    // Three seconds idle: inside the 4 s window, and old enough that an ordinary request slides
    // the anchor in the cache AND writes it through (the persist throttle is half the window).
    age_session_row(pool, token, 3000);
    const auto aged_ms = stored_last_activity_ms(store, token);

    // A COLD replica reads the aged row.
    auto b = make_mgr(store);
    b->set_session_inactivity(std::chrono::seconds(4));
    const auto age_of = [](const yuzu::server::auth::Session& s) {
        return std::chrono::system_clock::now() - s.last_activity_at;
    };

    const auto first = b->validate_session(token, yuzu::server::auth::SessionTouch::kNone);
    REQUIRE(first.has_value());
    CHECK(age_of(*first) >= std::chrono::milliseconds(2800));
    CHECK(stored_last_activity_ms(store, token) == aged_ms); // no touch_activity

    // A cache hit under kNone slides nothing either, in the cache or in the row.
    for (int i = 0; i < 3; ++i) {
        const auto again = b->validate_session(token, yuzu::server::auth::SessionTouch::kNone);
        REQUIRE(again.has_value());
        CHECK(again->last_activity_at == first->last_activity_at);
        CHECK(again->steady_last_activity == first->steady_last_activity);
    }
    CHECK(stored_last_activity_ms(store, token) == aged_ms);

    // The control: an ordinary request slides the cache entry and writes the row through.
    const auto slid = b->validate_session(token, yuzu::server::auth::SessionTouch::kSlide);
    REQUIRE(slid.has_value());
    CHECK(age_of(*slid) < std::chrono::milliseconds(1000));
    CHECK(slid->steady_last_activity > first->steady_last_activity);
    CHECK(stored_last_activity_ms(store, token) > aged_ms);
}

TEST_CASE("AuthManager+SessionStore: SessionTouch verdicts are identical in both modes (#7815)",
          "[auth][session_store][pg][touch][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto minter = make_mgr(store);
    minter->set_session_inactivity(std::chrono::seconds(4));

    for (const auto touch : {yuzu::server::auth::SessionTouch::kSlide,
                             yuzu::server::auth::SessionTouch::kNone}) {
        // Idle past the window on a cold replica: refused in both modes.
        const auto idle = minter->create_local_session_for_test("alice", Role::user, false);
        age_session_row(pool, idle, 10'000);
        auto cold = make_mgr(store);
        cold->set_session_inactivity(std::chrono::seconds(4));
        CHECK_FALSE(cold->validate_session(idle, touch).has_value());

        // Absolute expiry on a cold replica: refused in both modes.
        const auto expiring = minter->create_local_session_for_test("alice", Role::user, false);
        {
            auto lease = pool.acquire();
            REQUIRE(lease);
            auto r = yuzu::server::pg::exec_params(
                lease.get(),
                "UPDATE session_store.sessions SET expires_at_ms = "
                "(extract(epoch from now())*1000)::bigint - 1000 WHERE token_hash = $1",
                std::vector<std::string>{AuthManager::sha256_hex(expiring)});
            INFO(PQresultErrorMessage(r.get()));
            REQUIRE(r.status() == PGRES_COMMAND_OK);
        }
        auto cold2 = make_mgr(store);
        CHECK_FALSE(cold2->validate_session(expiring, touch).has_value());

        // A stale cache entry is checked against the authoritative row before it is evicted:
        // a session active on another replica is kept, in both modes.
        const auto live = minter->create_local_session_for_test("alice", Role::user, false);
        auto warm = make_mgr(store);
        warm->set_session_inactivity(std::chrono::seconds(4));
        REQUIRE(warm->validate_session(live, yuzu::server::auth::SessionTouch::kNone).has_value());
        warm->idle_session_for_test(live, std::chrono::milliseconds(5000)); // cache says idle
        CHECK(warm->validate_session(live, touch).has_value());             // the row says active

        // An unknown, an empty and an over-long token.
        CHECK_FALSE(warm->validate_session("no-such-session", touch).has_value());
        CHECK_FALSE(warm->validate_session("", touch).has_value());
        CHECK_FALSE(warm->validate_session(std::string(65, 'a'), touch).has_value());
    }
}

TEST_CASE("AuthManager+SessionStore: a failed idle re-read is unreadable, not a revocation (#7815)",
          "[auth][session_store][pg][touch][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto mgr = make_mgr(store);
    mgr->set_session_inactivity(std::chrono::seconds(4));
    const auto token = mgr->create_local_session_for_test("alice", Role::user, false);

    // A healthy validation confirms the generation view and caches the row, so the next call
    // is a cache hit (not the cold-miss read, which already reports `unreadable`).
    REQUIRE(mgr->validate_session(token, yuzu::server::auth::SessionTouch::kNone).has_value());
    mgr->idle_session_for_test(token, std::chrono::milliseconds(5000)); // the cached anchor is old

    // Break the row read only: the generation read still answers, so the view stays fresh.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(),
            "ALTER TABLE session_store.sessions RENAME COLUMN display_name TO display_name_gone",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }
    REQUIRE(store.read_generation().has_value());
    REQUIRE_FALSE(store.find(AuthManager::sha256_hex(token)).has_value());

    bool unreadable = false;
    CHECK_FALSE(mgr->validate_session(token, yuzu::server::auth::SessionTouch::kNone, &unreadable)
                    .has_value()); // still refused: no false keep-alive
    CHECK(unreadable);             // but not read as a definitive "no"
}

TEST_CASE("AuthManager+SessionStore: a session survives on a fresh replica",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("bob", Role::user, /*mfa_verified=*/false);
    REQUIRE_FALSE(token.empty());

    // A fresh AuthManager sharing the same store = a second replica / a restart:
    // its cache is cold, so validation must read the durable row.
    auto b = make_mgr(store);
    auto s = b->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK(s->username == "bob");
    CHECK(s->role == Role::user);
}

TEST_CASE("AuthManager+SessionStore: elevation persists and is honored on a fresh replica",
          "[auth][session_store][pg][jit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("carol", Role::user, /*mfa_verified=*/true);
    REQUIRE_FALSE(token.empty());

    // Base role is user until elevated.
    CHECK(effective_role(*a->validate_session(token, SessionTouch::kSlide)) == Role::user);

    auto until = a->elevate_session(token, std::chrono::seconds(120));
    REQUIRE(until.has_value());

    // Reflected on the SAME manager…
    {
        auto s = a->validate_session(token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        CHECK(is_elevated(*s));
        CHECK(effective_role(*s) == Role::admin);
    }
    // …and on a FRESH replica: the elevation + its issued-at anchor round-trip
    // through the durable row, so the kMaxElevationWindow ceiling still admits
    // the (120s) window and is_elevated holds.
    {
        auto b = make_mgr(store);
        auto s = b->validate_session(token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        CHECK(is_elevated(*s));
        CHECK(effective_role(*s) == Role::admin);
    }

    // Revoke on A → the fresh replica no longer sees an elevation.
    CHECK(a->revoke_elevation(token).value_or(false));
    {
        auto c = make_mgr(store);
        auto s = c->validate_session(token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        CHECK_FALSE(is_elevated(*s));
        CHECK(effective_role(*s) == Role::user);
    }
}

TEST_CASE("AuthManager+SessionStore: invalidate deletes the durable session",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("dave", Role::admin, /*mfa_verified=*/true);
    REQUIRE(a->validate_session(token, SessionTouch::kSlide).has_value());

    CHECK(a->invalidate_session(token)); // happy path: durable delete persisted
    // Gone on A (local cache + durable row erased)…
    CHECK_FALSE(a->validate_session(token, SessionTouch::kSlide).has_value());
    // …and on a fresh replica (the durable row is deleted).
    auto b = make_mgr(store);
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("AuthManager+SessionStore: invalidate_user_sessions kills every device",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto t1 = a->create_local_session_for_test("erin", Role::user, false);
    auto t2 = a->create_local_session_for_test("erin", Role::user, false);
    auto other = a->create_local_session_for_test("frank", Role::user, false);

    auto res = a->invalidate_user_sessions("erin");
    CHECK(res.db_persisted);
    CHECK(res.count == 2);

    auto b = make_mgr(store);
    CHECK_FALSE(b->validate_session(t1, SessionTouch::kSlide).has_value());
    CHECK_FALSE(b->validate_session(t2, SessionTouch::kSlide).has_value());
    CHECK(b->validate_session(other, SessionTouch::kSlide).has_value()); // frank untouched
}

TEST_CASE("AuthManager+SessionStore: a role change durably wipes the user's sessions",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr_with_config(store);
    REQUIRE(a->upsert_user("gina", "secret123456", Role::user));
    auto token = a->create_local_session_for_test("gina", Role::user, false);
    REQUIRE(a->validate_session(token, SessionTouch::kSlide).has_value());

    // Promote gina → the stale-role session must not survive on any replica:
    // wipe_user_sessions_durable deletes the durable rows (fail-closed on error).
    REQUIRE(a->update_role("gina", Role::admin));
    CHECK_FALSE(a->validate_session(token, SessionTouch::kSlide).has_value());
    auto b = make_mgr(store);
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value()); // gone fleet-wide
}

TEST_CASE("AuthManager+SessionStore: a durable-clear failure fails revoke CLOSED, not false-ok",
          "[auth][session_store][pg][jit]") {
    // Adversarial C2: a durable elevation-clear that fails must be
    // type-distinguishable from a legitimate no-op, so the route fails closed
    // instead of auditing a false revocation while the elevation stays live.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("jack", Role::user, /*mfa_verified=*/true);
    REQUIRE(a->elevate_session(token, std::chrono::seconds(120)).has_value());
    REQUIRE(is_elevated(*a->validate_session(token, SessionTouch::kSlide))); // live elevation, cached on `a`

    // Fault-inject: drop the schema so the durable clear_elevation UPDATE fails.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        yuzu::server::pg::exec_params(lease.get(), "DROP SCHEMA session_store CASCADE",
                                      std::vector<std::string>{});
    }

    // revoke_elevation must return `unexpected` (a store error), NOT expected(false)
    // (a successful no-op). value_or(false) would mask it; assert on has_value().
    auto rev = a->revoke_elevation(token);
    CHECK_FALSE(rev.has_value()); // fail closed — the elevation is still live durably

    // revoke_user_elevations likewise surfaces the failure, not a false "0 cleared".
    auto rvu = a->revoke_user_elevations("jack");
    CHECK_FALSE(rvu.has_value());
}

// ── revoke_elevation after elevate_session (the cache is cold) ───────────────────────

namespace {
// Fails `SessionStore::find` (its SELECT names display_name) but not `clear_elevation`, whose
// UPDATE and generation bump never touch that column: the "degraded read, working write" fault.
class SessionReadFault : public yuzu::test::SqlFault {
public:
    explicit SessionReadFault(PgPool& pool)
        : SqlFault(pool,
                   "ALTER TABLE session_store.sessions RENAME COLUMN display_name TO display_name_gone",
                   "ALTER TABLE session_store.sessions RENAME COLUMN display_name_gone TO "
                   "display_name") {}
};
} // namespace

TEST_CASE("AuthManager+SessionStore: revoke_elevation after elevate_session still clears when the "
          "durable find is degraded",
          "[auth][session_store][pg][jit]") {
    // elevate_session drops the cached entry, so the /elevate audit-failure rollback calls
    // revoke_elevation cache-cold. A failing find must not stop the CLEAR: otherwise the
    // elevation stays live and unrecorded.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("lena", Role::user, /*mfa_verified=*/true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a->elevate_session(token, std::chrono::seconds(120)).has_value()); // cache now cold

    SessionReadFault read_fault{pool};
    read_fault.arm();
    // The fault does what it claims: the read fails, so the old code returned before the clear.
    REQUIRE_FALSE(store.find(AuthManager::sha256_hex(token)).has_value());

    bool lookup_degraded = false;
    const auto rev = a->revoke_elevation(token, &lookup_degraded);
    read_fault.repair();

    REQUIRE(rev.has_value()); // the clear succeeded, so success even with the read degraded
    CHECK(*rev);              // was_elevated unknown: reported true because a row existed
    // The caller is told the answer is "unknown", so it cannot audit `was_elevated=true`.
    CHECK(lookup_degraded);
    auto b = make_mgr(store); // a fresh replica reads the durable row
    const auto s = b->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK_FALSE(is_elevated(*s)); // the durable elevation is gone
    CHECK(effective_role(*s) == Role::user);
}

TEST_CASE("AuthManager+SessionStore: revoke_elevation with BOTH the find and the clear failing "
          "fails closed and leaves the elevation live",
          "[auth][session_store][pg][jit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("mona", Role::user, /*mfa_verified=*/true);
    REQUIRE(a->elevate_session(token, std::chrono::seconds(120)).has_value()); // cache now cold

    yuzu::test::SessionWipeFault both_fault{pool}; // the table is gone: find AND clear fail
    both_fault.arm();
    const auto rev = a->revoke_elevation(token);
    both_fault.repair();

    REQUIRE_FALSE(rev.has_value());
    CHECK(rev.error().find("session lookup degraded") != std::string::npos);
    CHECK(rev.error().find("durable clear also failed") != std::string::npos);
    auto b = make_mgr(store);
    const auto s = b->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK(is_elevated(*s)); // still live durably: the caller must see the failure
}

TEST_CASE("AuthManager+SessionStore: revoke_elevation after elevate_session reports was_elevated "
          "from the durable read when it works",
          "[auth][session_store][pg][jit]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("nora", Role::user, /*mfa_verified=*/true);
    REQUIRE(a->elevate_session(token, std::chrono::seconds(120)).has_value()); // cache now cold

    bool degraded = true; // reset to false by every call
    const auto first = a->revoke_elevation(token, &degraded);
    REQUIRE(first.has_value());
    CHECK(*first); // a real step-down
    CHECK_FALSE(degraded);
    const auto second = a->revoke_elevation(token, &degraded);
    REQUIRE(second.has_value());
    CHECK_FALSE(*second); // nothing left to step down from
    CHECK_FALSE(degraded);
}

TEST_CASE("AuthManager+SessionStore: a failed single-session invalidate reports db_persisted=false",
          "[auth][session_store][pg]") {
    // Adversarial-round #2 C2/C3 / PR #3702 blocker #3: a logout whose durable
    // delete fails must NOT report a clean logout — invalidate_session returns
    // false so /logout can fail closed (keep the cookie, 503) rather than clear
    // the cookie over a still-valid durable session.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    auto a = make_mgr(store);
    auto token = a->create_local_session_for_test("kate", Role::user, /*mfa_verified=*/false);
    REQUIRE(a->validate_session(token, SessionTouch::kSlide).has_value());

    // Fault-inject: drop the schema so the durable DELETE fails.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        yuzu::server::pg::exec_params(lease.get(), "DROP SCHEMA session_store CASCADE",
                                      std::vector<std::string>{});
    }
    CHECK_FALSE(a->invalidate_session(token)); // db_persisted=false — logout must fail closed
}

// ── #3716 deferred coverage ───────────────────────────────────────────────────

TEST_CASE("AuthRoutes /logout: success clears the cookie; a durable-delete failure fails CLOSED "
          "on BOTH HTMX and non-HTMX (#3716)",
          "[auth][session_store][pg][logout]") {
    // The route wrapper for the invalidate_session()==false fail-closed fix
    // (adversarial-round #2, C2): on a durable-delete failure /logout must keep
    // the cookie (still signed in), NOT emit an HX-Redirect, and return 503 on
    // BOTH surfaces — never a clean 200 that clears the cookie over a session
    // that still rehydrates on another replica. test_auth_session_store's
    // db_persisted=false case covers the AuthManager return; this covers the
    // HTTP handler that consumes it.
    //
    // Content-type is irrelevant here (the handler reads the Cookie + HX-Request
    // headers, not a form body), so the #1786 urlencoded-vs-json trap does not
    // arise; the branch is selected by the HX-Request header alone.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    LogoutHarness h{store};

    SECTION("success — HTMX: cookie cleared + HX-Redirect to /home (the sign-in panel)") {
        auto tok = h.mgr->create_local_session_for_test("htmx-ok", Role::user, /*mfa=*/false);
        auto res = h.sink.dispatch("POST", "/logout", "", "application/json", cookie_hdrs(tok, true));
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("HX-Redirect") == "/home");
        CHECK(res->get_header_value("Set-Cookie").find("Max-Age=0") != std::string::npos);
        CHECK_FALSE(h.mgr->validate_session(tok, SessionTouch::kSlide).has_value()); // durable row gone
    }

    SECTION("success — non-HTMX: cookie cleared + {\"status\":\"ok\"}") {
        auto tok = h.mgr->create_local_session_for_test("json-ok", Role::user, /*mfa=*/false);
        auto res = h.sink.dispatch("POST", "/logout", "", "application/json", cookie_hdrs(tok, false));
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("\"status\":\"ok\"") != std::string::npos);
        CHECK(res->get_header_value("Set-Cookie").find("Max-Age=0") != std::string::npos);
        CHECK_FALSE(h.mgr->validate_session(tok, SessionTouch::kSlide).has_value());
    }

    SECTION("durable-delete failure — HTMX fails CLOSED (503, cookie kept, no redirect)") {
        auto tok = h.mgr->create_local_session_for_test("htmx-degrade", Role::user, /*mfa=*/false);
        REQUIRE(h.mgr->validate_session(tok, SessionTouch::kSlide).has_value());
        drop_session_schema(pool); // the DELETE inside invalidate_session now fails
        auto res = h.sink.dispatch("POST", "/logout", "", "application/json", cookie_hdrs(tok, true));
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("HX-Redirect").empty());  // no false clean-logout redirect
        CHECK(res->get_header_value("Set-Cookie").empty());   // cookie KEPT — still signed in
        CHECK(res->body.find("has signed this session out") != std::string::npos);
    }

    SECTION("durable-delete failure — non-HTMX fails CLOSED (503, cookie kept, partial)") {
        auto tok = h.mgr->create_local_session_for_test("json-degrade", Role::user, /*mfa=*/false);
        REQUIRE(h.mgr->validate_session(tok, SessionTouch::kSlide).has_value());
        drop_session_schema(pool);
        auto res = h.sink.dispatch("POST", "/logout", "", "application/json", cookie_hdrs(tok, false));
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Set-Cookie").empty()); // cookie KEPT
        CHECK(res->body.find("\"status\":\"partial\"") != std::string::npos);
    }
}

TEST_CASE("AuthManager+SessionStore: the validate cache is trusted only after the generation view "
          "is confirmed — unconfirmed fails CLOSED; confirmed rides a brownout (#3716)",
          "[auth][session_store][pg]") {
    // The generation-gated validate cache (mirrors rbac_store). Two halves of
    // the stale-serve trust gate, both deterministic without a wall-clock sleep:
    //   * a CONFIRMED generation view keeps serving the cached session through a
    //     PG brownout (up to kSessionGenStaleServeBoundMs) — the whole point of
    //     the bounded cache;
    //   * an UNCONFIRMED view (no successful read_generation yet) is NEVER
    //     trusted, so a cached session is withheld and validate fails closed on
    //     the authoritative path.
    // The numeric 30s ELAPSED bound (a confirmed view going stale purely by time
    // passing) needs an injectable clock to test without a real sleep; that leg
    // is deferred (see #3716 / #3715) — the security-relevant trust gate is the
    // pair below.
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    SECTION("confirmed view rides a PG brownout within the stale-serve bound") {
        auto a = make_mgr(store);
        auto tok = a->create_local_session_for_test("kate", Role::user, /*mfa=*/false);
        // First validate on a healthy store CONFIRMS the generation view and
        // re-caches the row (session_gen_valid_ = true, anchor = now).
        REQUIRE(a->validate_session(tok, SessionTouch::kSlide).has_value());
        // Brownout: the durable store vanishes. Well within the stale-serve
        // bound the confirmed view is still trusted, so the cached session is
        // served WITHOUT the store — a cache hit, not an authoritative read.
        drop_session_schema(pool);
        // Self-verify the fault-inject actually took effect. This is the ONE
        // section a silently no-op DROP (schema rename, permission drift) would
        // false-green: with the store still healthy the second validate would
        // succeed via an AUTHORITATIVE read rather than the cache, so without
        // this the section could pass without exercising stale-serve at all (the
        // degrade/unconfirmed sections instead go RED on a no-op DROP, so they
        // self-report). Timing note: a >30s STEADY-clock stall between the two
        // validates (an oversubscribed shared runner, a sanitizer pause) can
        // legitimately age the confirmed view past kSessionGenStaleServeBoundMs
        // and turn this into the authoritative path — a bounded, low-probability
        // false-red inherent to testing a 30s bound without an injectable clock
        // (that numeric leg is deferred with #3716 / #3715).
        REQUIRE_FALSE(store.read_generation().has_value()); // schema is really gone
        CHECK(a->validate_session(tok, SessionTouch::kSlide).has_value());
    }

    SECTION("unconfirmed view is never trusted — a cached session fails closed") {
        auto a = make_mgr(store);
        // create_local_session caches the row but does NOT confirm the
        // generation view (no read_generation), so session_gen_valid_ stays
        // false. The row sits in this manager's cache.
        auto tok = a->create_local_session_for_test("nick", Role::user, /*mfa=*/false);
        // Degrade before any validate confirms the view. An unconfirmed view is
        // distrusted, so validate bypasses the (populated) cache, goes
        // authoritative, and fails closed on the degraded store — proving the
        // cache is not served under an unconfirmed generation view (a trusted
        // cache would have returned the session without touching the store).
        drop_session_schema(pool);
        CHECK_FALSE(a->validate_session(tok, SessionTouch::kSlide).has_value());
    }
}

TEST_CASE("AuthManager+SessionStore: an empty token is refused without touching the store",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    yuzu::MetricsRegistry metrics;
    auto mgr = make_mgr(store);
    mgr->set_metrics_registry(&metrics);

    // The observable for "the store was consulted": with the schema gone every lookup fails and
    // is counted as a validate degrade, so a store call shows up as a counter increment.
    drop_session_schema(pool);
    REQUIRE_FALSE(store.read_generation().has_value()); // schema is really gone
    // Two store touches are observable: the cache-generation read that precedes a lookup
    // (`generation_refresh`) and the lookup itself (`validate`). An empty token must reach
    // neither, so both counters are asserted.
    const auto degrades = [&](const std::string& op) {
        const std::string needle =
            "yuzu_auth_session_store_degrade_total{op=\"" + op + "\"}";
        const auto text = metrics.serialize();
        const auto pos = text.find(needle);
        if (pos == std::string::npos)
            return 0;
        return std::stoi(text.substr(pos + needle.size() + 1));
    };
    const auto validate_degrades = [&] { return degrades("validate"); };
    const auto refresh_degrades = [&] { return degrades("generation_refresh"); };

    // An empty token (the no-cookie case) never reaches the store.
    CHECK_FALSE(mgr->validate_session("", SessionTouch::kSlide).has_value());
    CHECK(validate_degrades() == 0);
    CHECK(refresh_degrades() == 0);

    // Positive control: a non-empty token the replica has not seen DOES go to the store, so
    // both counters above are able to move.
    CHECK_FALSE(mgr->validate_session("not-a-session-token", SessionTouch::kSlide).has_value());
    CHECK(validate_degrades() == 1);
    CHECK(refresh_degrades() == 1);

    // And the empty token still does not move either of them.
    CHECK_FALSE(mgr->validate_session("", SessionTouch::kSlide).has_value());
    CHECK(validate_degrades() == 1);
    CHECK(refresh_degrades() == 1);
}

// A behaviour pin only: the legacy in-memory path has no store to touch and an empty token
// misses its map whether or not validate_session short-circuits it, so this case does not
// fail if the early return is removed. The store-call coverage above is what guards that.
TEST_CASE("AuthManager legacy path: an empty token never matches a session",
          "[auth][session]") {
    AuthManager mgr;
    CHECK_FALSE(mgr.validate_session("", SessionTouch::kSlide).has_value());
    const auto token = mgr.create_local_session_for_test("alice", Role::user, /*mfa=*/false);
    REQUIRE_FALSE(token.empty());
    CHECK(mgr.validate_session(token, SessionTouch::kSlide).has_value());
    CHECK_FALSE(mgr.validate_session("", SessionTouch::kSlide).has_value());
}

namespace {

// Raw write of the durable write_generation counter, standing in for a
// point-in-time restore / a failover to a lagging standby (which can lower it)
// or for another replica's bump. REQUIREs the statement took effect.
void set_write_generation_raw(PgPool& pool, std::uint64_t value) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(
        lease.get(),
        "UPDATE session_store.session_meta SET value = $1 WHERE key = 'write_generation'",
        std::vector<std::string>{std::to_string(value)});
    REQUIRE(r.ok());
    REQUIRE(std::string(PQcmdTuples(r.get())) == "1");
}

// Delete every durable session row WITHOUT bumping the generation: an
// out-of-band row change only the cache-clear decision can mask or expose.
void delete_session_rows_raw(PgPool& pool) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(lease.get(), "DELETE FROM session_store.sessions",
                                           std::vector<std::string>{});
    REQUIRE(r.ok());
}

// Validate `tok` on `mgr` after forcing the generation poll to run now.
bool validates_after_poll(AuthManager& mgr, const std::string& tok) {
    mgr.expire_session_generation_poll_for_test();
    return mgr.validate_session(tok, SessionTouch::kSlide).has_value();
}

} // namespace

TEST_CASE("AuthManager+SessionStore: a LOWER durable generation clears the replica session cache "
          "(restore/lagging-standby regression, #6079)",
          "[auth][session_store][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());

    SECTION("a revocation after the counter regressed is not masked by the cached session") {
        auto a = make_mgr(store); // replica A: holds the high cached generation
        auto b = make_mgr(store); // replica B: the "other replica" that revokes
        auto tok = a->create_local_session_for_test("rhea", Role::user, /*mfa=*/false);

        // A adopts generation 100 (clearing its cache), then re-caches the
        // session from its row on the validate.
        set_write_generation_raw(pool, 100);
        REQUIRE(validates_after_poll(*a, tok));

        // Recovery lowers the stored counter to 40; replica B then revokes the
        // session (generation 41). A's cached value is still 100.
        set_write_generation_raw(pool, 40);
        REQUIRE(b->invalidate_session(tok));
        // Old forward-only code: 41 < 100 keeps A's cache and A keeps serving the
        // revoked session. Any-difference adoption drops it and re-reads the row.
        CHECK_FALSE(validates_after_poll(*a, tok));

        // The LOWER value was ADOPTED (not merely noticed): with the counter back at 41,
        // an unchanged read must not clear again. A session cached on A survives an
        // out-of-band row delete (no bump), which a replica still holding the old 100
        // would have cleared on this poll (it differs from 41) and failed to re-read.
        // Creating tok2 bumps the stored counter to 42 without A polling, so A
        // still caches 41; the raw set puts the counter back to exactly 41, so
        // the poll below reads a value equal to A's cache (unchanged).
        auto tok2 = a->create_local_session_for_test("rhea2", Role::user, /*mfa=*/false);
        set_write_generation_raw(pool, 41);
        delete_session_rows_raw(pool);
        CHECK(validates_after_poll(*a, tok2));
    }

    SECTION("an unchanged generation does not clear the cache (no thrash)") {
        auto a = make_mgr(store);
        auto tok = a->create_local_session_for_test("sol", Role::user, /*mfa=*/false);
        REQUIRE(a->validate_session(tok, SessionTouch::kSlide).has_value()); // confirms the view, re-caches
        // Remove the row out-of-band with NO generation bump. Only a cache clear
        // could expose it: an unchanged generation must keep serving the cache.
        delete_session_rows_raw(pool);
        CHECK(validates_after_poll(*a, tok));
        CHECK(validates_after_poll(*a, tok)); // repeated polls stay a no-op
    }

    SECTION("a normal advance still clears the cache") {
        auto a = make_mgr(store);
        auto tok = a->create_local_session_for_test("tess", Role::user, /*mfa=*/false);
        REQUIRE(a->validate_session(tok, SessionTouch::kSlide).has_value());
        delete_session_rows_raw(pool);
        set_write_generation_raw(pool, 1'000'000); // far above any plausible cached value
        CHECK_FALSE(validates_after_poll(*a, tok));
    }

    SECTION("a failed generation read keeps the cache unchanged") {
        auto a = make_mgr(store);
        auto tok = a->create_local_session_for_test("uma", Role::user, /*mfa=*/false);
        REQUIRE(a->validate_session(tok, SessionTouch::kSlide).has_value());
        drop_session_schema(pool);
        REQUIRE_FALSE(store.read_generation().has_value()); // fault-inject took effect
        // The poll runs and fails: the cached session is still served (inside
        // the stale-serve bound) rather than being cleared on the failure.
        CHECK(validates_after_poll(*a, tok));
    }
}

// ── #2343 / #7223: a stored (engine_token source, human kind) row is refused before any gate ──
//
// The bearer path cannot produce a Session whose stored kind says human while its source is
// engine_token (synthesize_token_session sets both together), so the only way to put one in
// front of the gates is the durable row, restored by a fresh (cold-cache) AuthManager. The v2
// CHECK forbids the row, so the test drops it first, exactly as a hand edit of an older
// database would. Before #7223 such a row was served and every gate took the engine branch
// (403). The durable-session account gate is now a closed three-way on the stored auth source
// (local, oidc, saml), so the row is refused at validation: no session resolves, every gate
// answers 401 and the audit class stays at the cookie presentation ("human"). That is the
// stronger outcome: a stored engine-source row never reaches a gate in either class. The engine
// branch of each gate is pinned by the synthesized-session tests in
// test_engine_principal_integration.cpp (require_permission, require_scoped_permission,
// require_list_read, require_fleet_read, make_audit_event) and the engine audit class by
// test_auth_routes.cpp (the audit_as_session_fn case for an engine-source, human-kind
// session). An ordinary human admin is still admitted by the legacy path (or,
// for require_fleet_read, reaches the 503 arm of an unwired store) as the control.
TEST_CASE("Gates: a restored (engine_token source, human kind) session is refused at validation",
          "[auth_session_store][pg][engine_principal]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    SessionStore store{pool};
    REQUIRE(store.is_open());

    std::string split_token;
    std::string human_token;
    {
        auto minter = make_mgr(store);
        split_token = minter->create_local_session_for_test("mallory", Role::admin, false);
        human_token = minter->create_local_session_for_test("alice", Role::admin, false);
    }
    REQUIRE(!split_token.empty());
    REQUIRE(!human_token.empty());
    {
        auto lease = pool.acquire();
        REQUIRE(yuzu::server::pg::exec_params(lease.get(),
                                              "ALTER TABLE session_store.sessions DROP CONSTRAINT "
                                              "sessions_principal_kind_consistent",
                                              std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(
                    lease.get(),
                    "UPDATE session_store.sessions SET auth_source = 'engine_token' "
                    "WHERE username = 'mallory'",
                    std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }

    yuzu::test::RbacStorePg rbac_bundle;
    yuzu::server::RbacStore& rbac = *rbac_bundle;
    REQUIRE(rbac.is_open());
    REQUIRE_FALSE(rbac.is_rbac_enabled()); // the default posture
    auto mgr = make_mgr(store);            // cold cache: the rows are read back from the store
    Config cfg{};
    std::shared_mutex oidc_mu;
    std::unique_ptr<yuzu::server::oidc::OidcProvider> oidc_provider; // empty
    AuthRoutes ar(cfg, *mgr, &rbac, /*api_token=*/nullptr, /*audit=*/nullptr,
                  /*mgmt_group=*/nullptr, /*tag=*/nullptr, /*analytics=*/nullptr, oidc_mu,
                  oidc_provider);
    auto request_for = [](const std::string& token) {
        httplib::Request req;
        req.headers.emplace("Cookie", "yuzu_session=" + token);
        return req;
    };

    SECTION("require_permission") {
        auto req = request_for(human_token);
        httplib::Response res;
        CHECK(ar.require_permission(req, res, "Infrastructure", "Read")); // control

        auto sreq = request_for(split_token);
        httplib::Response sres;
        CHECK_FALSE(ar.require_permission(sreq, sres, "Infrastructure", "Read"));
        CHECK(sres.status == 401); // no session resolved: the engine-source row was refused
    }
    SECTION("require_scoped_permission") {
        auto req = request_for(human_token);
        httplib::Response res;
        CHECK(ar.require_scoped_permission(req, res, "Execution", "Execute", "agent-1"));

        auto sreq = request_for(split_token);
        httplib::Response sres;
        CHECK_FALSE(
            ar.require_scoped_permission(sreq, sres, "Execution", "Execute", "agent-1"));
        CHECK(sres.status == 401); // no session resolved: the engine-source row was refused
    }
    SECTION("require_list_read") {
        auto req = request_for(human_token);
        httplib::Response res;
        CHECK(ar.require_list_read(req, res, "GuaranteedState", "Read").admitted);

        auto sreq = request_for(split_token);
        httplib::Response sres;
        CHECK_FALSE(ar.require_list_read(sreq, sres, "GuaranteedState", "Read").admitted);
        CHECK(sres.status == 401); // no session resolved: the engine-source row was refused
    }
    SECTION("require_fleet_read") {
        auto req = request_for(human_token);
        httplib::Response res;
        // No management-group store is wired here, so a human session stops at that
        // check and is answered 503; the refused split row never resolves a session and is
        // answered 401. The two statuses differ, so the 401 below is the refusal and not the
        // human arm.
        auto control = ar.require_fleet_read(req, res, "GuaranteedState", "Read");
        CHECK_FALSE(control.has_value());
        CHECK(res.status == 503);

        auto sreq = request_for(split_token);
        httplib::Response sres;
        CHECK_FALSE(ar.require_fleet_read(sreq, sres, "GuaranteedState", "Read").has_value());
        CHECK(sres.status == 401); // no session resolved: the engine-source row was refused
    }
    SECTION("make_audit_event") {
        // The audit class starts from the credential presentation (a cookie reads "human") and
        // is re-stamped "engine" only from a RESOLVED session's is_engine(). The split row
        // resolves no session, so it stays at the presentation class.
        auto req = request_for(human_token);
        CHECK(ar.make_audit_event(req, "test.action", "success").principal_class == "human");

        auto sreq = request_for(split_token);
        CHECK(ar.make_audit_event(sreq, "test.action", "success").principal_class == "human");
    }
}

// ── #6079: carried, factor-bound MFA proofs through AuthManager ────────────────────────────────
//
// AuthManager hands the store the verifier's {factor generation, DB instant} unchanged, refuses an
// instant later than the DB clock (never clamps it). The AuthDB-dependent rechecks (S1) are in
// test_auth.cpp.

namespace {

using yuzu::server::auth::DurableMfaProof;

void exec_sql(PgPool& pool, const std::string& sql) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    INFO(PQresultErrorMessage(r.get()));
    REQUIRE(r.status() == PGRES_COMMAND_OK);
}

std::int64_t count_sessions(PgPool& pool, const std::string& user) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(
        lease.get(), "SELECT count(*) FROM session_store.sessions WHERE username = $1",
        std::vector<std::string>{user});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    return std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10);
}

yuzu::server::SessionRow durable_row(SessionStore& store, const std::string& token) {
    auto found = store.find(AuthManager::sha256_hex(token));
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    return found->value().row;
}

double counter_value(yuzu::MetricsRegistry& m, const std::string& name,
                     const yuzu::Labels& labels = {}) {
    return labels.empty() ? m.counter(name).value() : m.counter(name, labels).value();
}

} // namespace

TEST_CASE("AuthManager+SessionStore: create_local_session stores the carried proof exactly",
          "[auth][session_store][pg][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto mgr = make_mgr(store);

    // A verification that began 20 s ago on the DATABASE clock.
    const std::int64_t verified = pg_now_ms(pool) - 20'000;
    auto token = mgr->create_local_session("alice", Role::admin, "", LocalMfaProof{7, verified});
    REQUIRE_FALSE(token.empty());

    // The row holds the carried instant and generation, not the write's own now().
    const auto row = durable_row(store, token);
    CHECK(row.mfa_verified_ms == verified);
    CHECK(row.mfa_factor_gen == 7);
    CHECK(row.mfa_bind_seq == 1);

    // The cached proof ages from the verification, so it is already ~20 s old.
    auto s = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    const auto age = std::chrono::steady_clock::now() - s->steady_mfa_verified;
    CHECK(age >= std::chrono::seconds(19));
    CHECK(age < std::chrono::seconds(60));

    // The authoritative read hands the gates the generation with the instants.
    const auto durable = mgr->read_durable_mfa_proof(token, "alice");
    REQUIRE(durable.source == DurableMfaProof::Source::kRow);
    CHECK(durable.mfa_verified_ms == verified);
    CHECK(durable.mfa_factor_gen == 7);
    CHECK(durable.db_now_ms >= verified);

    // No-proof overload: a session with no proof and no binding.
    auto bare = mgr->create_local_session("bob", Role::user, "");
    REQUIRE_FALSE(bare.empty());
    const auto bare_row = durable_row(store, bare);
    CHECK(bare_row.mfa_verified_ms == 0);
    CHECK(bare_row.mfa_factor_gen == 0);
}

TEST_CASE("AuthManager+SessionStore: a future-dated proof refuses the mint and leaves nothing",
          "[auth][session_store][pg][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    auto mgr = make_mgr(store);
    mgr->set_metrics_registry(&metrics);

    // The DB clock "stepped back": the carried instant is a minute ahead of it.
    AuthManager::MintDenial why = AuthManager::MintDenial::kNone;
    auto token = mgr->create_local_session("alice", Role::admin, "",
                                           LocalMfaProof{7, pg_now_ms(pool) + 60'000}, &why);
    CHECK(token.empty());
    CHECK(why == AuthManager::MintDenial::kVerificationFutureDated);
    // Refused, not clamped to an age-zero proof: the row written for it is gone.
    CHECK(count_sessions(pool, "alice") == 0);
    CHECK(counter_value(metrics, "yuzu_auth_mfa_verification_future_dated_total") == 1.0);

    // Control: the same call with a past instant mints, so the refusal was the instant.
    why = AuthManager::MintDenial::kPersistFailed;
    auto ok = mgr->create_local_session("alice", Role::admin, "",
                                        LocalMfaProof{7, pg_now_ms(pool) - 1'000}, &why);
    CHECK_FALSE(ok.empty());
    CHECK(why == AuthManager::MintDenial::kNone);
    CHECK(count_sessions(pool, "alice") == 1);
}

TEST_CASE("AuthManager+SessionStore: a malformed proof mints and stamps nothing",
          "[auth][session_store][pg][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto mgr = make_mgr(store);

    // A binding without an instant, a zero proof and a negative generation are caller bugs.
    for (const LocalMfaProof bad :
         {LocalMfaProof{3, 0}, LocalMfaProof{0, 0}, LocalMfaProof{-1, 5}}) {
        CHECK(mgr->create_local_session("alice", Role::admin, "", bad).empty());
    }
    CHECK(count_sessions(pool, "alice") == 0);

    auto token = mgr->create_local_session("alice", Role::admin, "");
    REQUIRE_FALSE(token.empty());
    for (const LocalMfaProof bad :
         {LocalMfaProof{3, 0}, LocalMfaProof{0, 0}, LocalMfaProof{-1, 5}}) {
        CHECK(mgr->stamp_session_mfa_proof(token, bad) ==
              AuthManager::MfaStampOutcome::kInvalidProof);
        CHECK_FALSE(mgr->mark_session_mfa_verified(token, bad));
    }
    CHECK(durable_row(store, token).mfa_verified_ms == 0);
}

TEST_CASE("AuthManager+SessionStore: stamping a carried proof stores it; a future one stores none",
          "[auth][session_store][pg][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    auto mgr = make_mgr(store);
    mgr->set_metrics_registry(&metrics);

    auto token = mgr->create_local_session("alice", Role::admin, "");
    REQUIRE_FALSE(token.empty());
    const auto g0 = store.read_generation();
    REQUIRE(g0.has_value());

    // Bound stamp: stored as given, sequence advanced, write generation bumped.
    const std::int64_t verified = pg_now_ms(pool) - 5'000;
    CHECK(mgr->stamp_session_mfa_proof(token, {9, verified}) ==
          AuthManager::MfaStampOutcome::kStamped);
    auto row = durable_row(store, token);
    CHECK(row.mfa_verified_ms == verified);
    CHECK(row.mfa_factor_gen == 9);
    CHECK(row.mfa_bind_seq == 2); // create wrote 1, the stamp advanced it
    const auto g1 = store.read_generation();
    REQUIRE(g1.has_value());
    CHECK(*g1 > *g0);
    auto cached = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(cached.has_value());
    CHECK(cached->steady_mfa_verified.time_since_epoch().count() != 0);

    // A later stamp with an instant ahead of the DB clock: refused, and the previous proof
    // is NOT kept as if it were current (the store wrote no proof and no binding).
    const auto refused = mgr->stamp_session_mfa_proof(token, {9, pg_now_ms(pool) + 60'000});
    CHECK(refused == AuthManager::MfaStampOutcome::kFutureDated);
    CHECK_FALSE(mgr->mark_session_mfa_verified(token, {9, pg_now_ms(pool) + 60'000}));
    row = durable_row(store, token);
    CHECK(row.mfa_verified_ms == 0);
    CHECK(row.mfa_factor_gen == 0);
    auto after = mgr->validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK(after->steady_mfa_verified.time_since_epoch().count() == 0);
    CHECK(counter_value(metrics, "yuzu_auth_mfa_verification_future_dated_total") == 2.0);

    // No such session.
    CHECK(mgr->stamp_session_mfa_proof("no-such-session-token", {9, verified}) ==
          AuthManager::MfaStampOutcome::kNoSession);
}

TEST_CASE("AuthManager+SessionStore: once the rebind guard is gone the stored binding is "
          "untrustworthy, the raw row read is not refused",
          "[auth][session_store][pg][mfa_binding]") {
    YUZU_REQUIRE_PG_DB_TPL(db, authsess_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    auto mgr = make_mgr(store);
    mgr->set_metrics_registry(&metrics);

    auto token = mgr->create_local_session("alice", Role::admin, "",
                                           LocalMfaProof{4, pg_now_ms(pool) - 1'000});
    REQUIRE_FALSE(token.empty());
    CHECK(mgr->read_durable_mfa_proof(token, "alice").source == DurableMfaProof::Source::kRow);
    CHECK(mgr->stored_binding_trustworthy());

    // The binding cannot be trusted once the guard is observed to be off. The raw read still
    // returns the row (an SSO approver reads it and no binding applies to it); a local binding
    // decision asks `stored_binding_trustworthy`, which refuses and counts the degrade once.
    store.set_binding_validation_memo_for_test(std::chrono::milliseconds{0});
    exec_sql(pool, "ALTER TABLE session_store.sessions DISABLE TRIGGER sessions_mfa_rebind_guard");
    const auto durable = mgr->read_durable_mfa_proof(token, "alice");
    CHECK(durable.source == DurableMfaProof::Source::kRow);
    CHECK_FALSE(store.rebind_guard_ok());
    const double before =
        counter_value(metrics, "yuzu_auth_session_store_degrade_total", {{"op", "rebind_guard"}});
    CHECK_FALSE(mgr->stored_binding_trustworthy());
    CHECK(counter_value(metrics, "yuzu_auth_session_store_degrade_total",
                        {{"op", "rebind_guard"}}) == before + 1.0);
}

TEST_CASE("AuthManager legacy path: a carried proof is stored, a future one refused",
          "[auth][session][mfa_binding]") {
    AuthManager mgr; // no stores: this host's clock is the authority
    const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();

    auto token = mgr.create_local_session("alice", Role::user, "", LocalMfaProof{3, wall - 30'000});
    REQUIRE_FALSE(token.empty());
    auto s = mgr.validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    const auto age = std::chrono::steady_clock::now() - s->steady_mfa_verified;
    CHECK(age >= std::chrono::seconds(29));
    CHECK(age < std::chrono::seconds(60));

    AuthManager::MintDenial why = AuthManager::MintDenial::kNone;
    CHECK(mgr.create_local_session("bob", Role::user, "", LocalMfaProof{3, wall + 3'600'000}, &why)
              .empty());
    CHECK(why == AuthManager::MintDenial::kVerificationFutureDated);

    auto bare = mgr.create_local_session("carol", Role::user, "");
    REQUIRE_FALSE(bare.empty());
    CHECK(mgr.stamp_session_mfa_proof(bare, {3, wall + 3'600'000}) ==
          AuthManager::MfaStampOutcome::kFutureDated);
    CHECK(mgr.stamp_session_mfa_proof(bare, {3, wall - 10'000}) ==
          AuthManager::MfaStampOutcome::kStamped);
    auto stamped = mgr.validate_session(bare, SessionTouch::kSlide);
    REQUIRE(stamped.has_value());
    CHECK(stamped->steady_mfa_verified.time_since_epoch().count() != 0);
}
