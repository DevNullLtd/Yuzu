/**
 * test_session_account_active.cpp -- the durable session cache is coherent across
 * a cache invalidation, and a session whose account is not active is rejected
 * (#7223).
 *
 * "Replica" below means a second AuthManager over the same SessionStore (one
 * process, one database); it is the stand-in for a second core replica. Behind
 * YUZU_TEST_ENABLE_PG (server suite only): skipped when the DSN is unset, and a
 * skipped PG case is not a pass.
 *
 * Account gate cases: a session built from a durable row is served only while its
 * LOCAL account is active (`AuthDB::user_exists`, active-only). A deactivation whose
 * session wipe failed (`SessionWipeFaultAfterDeactivation`, repaired afterwards so the
 * durable row survives and only the gate can refuse it) is the fixture throughout.
 *
 * Cache epoch cases: a validation that straddles the generation
 * poll's cache clear must not put its session back into the cache. The tests
 * hold ONE validation open at the pre-cache hook
 * (`AuthManager::set_validate_pre_cache_hook_for_test`), run the invalidation on
 * the other thread, and then let the held validation finish. No sleeps: the poll
 * is forced with `expire_session_generation_poll_for_test`.
 */

#include <yuzu/server/auth.hpp>

#include <yuzu/server/server.hpp> // Config (for the route-level harness)

#include "auth_routes.hpp"
#include "oidc_principal.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "rbac_store.hpp"
#include "session_store.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp"
#include "test_principal_lock_gate.hpp" // SessionWipeFaultAfterDeactivation, SqlFault
#include "test_route_sink.hpp"
#include "totp.hpp"

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using yuzu::server::auth::SessionTouch;

using yuzu::server::SessionStore;
using yuzu::server::auth::AuthManager;
using yuzu::server::auth::RemoveUserOutcome;
using yuzu::server::auth::Role;
using yuzu::server::pg::PgPool;

namespace {

// Setup constructs the store (runs the migration), then closes all conns.
yuzu::test::PgTestTemplate sessacct_tpl{"sessacct", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    SessionStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("sessacct template: store failed to migrate");
}};

// A store-backed AuthManager with no AuthDB: just the session store, which is
// all the cache-epoch cases need.
std::unique_ptr<AuthManager> make_mgr(SessionStore& store) {
    auto mgr = std::make_unique<AuthManager>();
    mgr->set_session_store(&store);
    return mgr;
}

// Holds exactly one validation (the one whose thread sets `in_held_thread`) open at
// the pre-cache hook until released. Every other validation, including the test's
// own, passes straight through.
class HeldValidation {
public:
    // Installs the hook on `mgr`. The holder must outlive every validation on `mgr`.
    void install(AuthManager& mgr) {
        mgr_ = &mgr;
        mgr.set_validate_pre_cache_hook_for_test([this] {
            if (!in_held_thread())
                return;
            std::unique_lock lk(mu_);
            reached_ = true;
            cv_.notify_all();
            cv_.wait(lk, [this] { return released_; });
        });
    }

    // Runs `fn` on a new thread that is the held one; returns once it is parked at the
    // hook. `fn`'s result is read with join().
    void start(std::function<std::optional<yuzu::server::auth::Session>()> fn) {
        worker_ = std::thread([this, fn = std::move(fn)] {
            in_held_thread() = true;
            result_ = fn();
        });
        std::unique_lock lk(mu_);
        // Bounded: a validation that never reaches the hook must fail the test, not hang it. The
        // destructor still releases and joins the worker on the way out of the failed test.
        if (!cv_.wait_for(lk, std::chrono::seconds(10), [this] { return reached_; }))
            FAIL("the held validation never reached the pre-cache hook within 10 s");
    }

    // Lets the held validation finish and returns its result.
    std::optional<yuzu::server::auth::Session> release_and_join() {
        {
            std::lock_guard lk(mu_);
            released_ = true;
        }
        cv_.notify_all();
        worker_.join();
        return result_;
    }

    ~HeldValidation() {
        // A failed REQUIRE must not leave the worker parked, or a joinable thread would
        // terminate the process.
        if (worker_.joinable())
            (void)release_and_join();
        // Then clear the manager's hook so the lambda's captured `this` cannot dangle if the
        // manager outlives this holder. Not before the join: the held worker is executing inside
        // that std::function, and reassigning it under a running call is undefined behaviour.
        if (mgr_)
            mgr_->set_validate_pre_cache_hook_for_test(nullptr);
    }

private:
    static bool& in_held_thread() {
        thread_local bool v = false;
        return v;
    }

    AuthManager* mgr_ = nullptr;
    std::mutex mu_;
    std::condition_variable cv_;
    bool reached_ = false;
    bool released_ = false;
    std::thread worker_;
    std::optional<yuzu::server::auth::Session> result_;
};

// Forces the next validate on `mgr` to poll the durable generation, then validates
// `token` once (the validate runs the poll and, if the generation moved, the clear).
std::optional<yuzu::server::auth::Session> poll_and_validate(AuthManager& mgr,
                                                             const std::string& token) {
    mgr.expire_session_generation_poll_for_test();
    return mgr.validate_session(token, SessionTouch::kSlide);
}

// Arms `suppress_session_generation_poll_for_test` for real. The seam is voided while the
// manager has never completed a poll (`session_gen_valid_` false): the first validate then polls
// regardless and re-stamps the refresh clock, so a stall of a second or more would let a real
// poll mask the defect a barrier test hunts. One throwaway validate (of a session no test
// asserts on) completes that first poll; the suppression is applied after it.
void warm_generation_view_then_suppress_poll(AuthManager& mgr) {
    const auto warmup = mgr.create_local_session_for_test("poll_warmup", Role::user, false);
    REQUIRE_FALSE(warmup.empty());
    REQUIRE(mgr.validate_session(warmup, SessionTouch::kSlide).has_value());
    mgr.suppress_session_generation_poll_for_test();
}

// Fixture SQL: delete a session's durable row WITHOUT the store's generation bump, so a
// later validate can tell a cached entry (served) from an uncached one (cold read, absent).
void delete_durable_row_silently(PgPool& pool, const std::string& token) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    yuzu::server::pg::exec_params(
        lease.get(), "DELETE FROM session_store.sessions WHERE token_hash = $1",
        std::vector<std::string>{AuthManager::sha256_hex(token)});
}

} // namespace

TEST_CASE("session cache epoch: a sign-out on another replica is not undone by a warm validation "
          "in flight (T-R4)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto a = make_mgr(store);
    auto b = make_mgr(store);

    const auto token = a->create_local_session_for_test("alice", Role::admin, true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b->validate_session(token, SessionTouch::kSlide).has_value()); // B's cache is now warm

    HeldValidation held;
    held.install(*b);
    held.start([&] { return b->validate_session(token, SessionTouch::kSlide); }); // warm hit, parked before the insert

    REQUIRE(a->invalidate_session(token)); // the sign-out: durable delete + generation bump
    // B polls, sees the new generation and clears its cache; the held validation began
    // before that clear.
    CHECK_FALSE(poll_and_validate(*b, token).has_value());

    // The held validation was concurrent with the invalidation, so it is served ...
    const auto late = held.release_and_join();
    CHECK(late.has_value());

    // ... but must not have put the session back: it stays refused across further polls
    // that see an UNCHANGED generation (nothing else clears the cache).
    for (int i = 0; i < 3; ++i)
        CHECK_FALSE(poll_and_validate(*b, token).has_value());
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("session cache epoch: a sign-out and the poll on the SAME replica are not undone by a "
          "warm validation in flight (T-R1, sign-out form)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto b = make_mgr(store);

    const auto token = b->create_local_session_for_test("alice", Role::admin, true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b->validate_session(token, SessionTouch::kSlide).has_value()); // warm

    HeldValidation held;
    held.install(*b);
    held.start([&] { return b->validate_session(token, SessionTouch::kSlide); });

    // The replica does not write its own cached generation on a local mutation: it sees
    // its own bump through the next poll, which is the clear under test.
    REQUIRE(b->invalidate_session(token));
    CHECK_FALSE(poll_and_validate(*b, token).has_value());

    CHECK(held.release_and_join().has_value());
    for (int i = 0; i < 3; ++i)
        CHECK_FALSE(poll_and_validate(*b, token).has_value());
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("session cache epoch: a cold validation in flight does not re-cache a signed-out "
          "session (T-R2, sign-out form)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto a = make_mgr(store);
    auto b = make_mgr(store);

    const auto token = a->create_local_session_for_test("alice", Role::admin, true);
    REQUIRE_FALSE(token.empty());
    // Anchor B's generation view on something other than the token so its cache is cold for
    // this session (the validation below builds the candidate from the store row).
    const auto other = a->create_local_session_for_test("bob", Role::user, false);
    REQUIRE(b->validate_session(other, SessionTouch::kSlide).has_value());

    HeldValidation held;
    held.install(*b);
    held.start([&] { return b->validate_session(token, SessionTouch::kSlide); }); // cold: candidate from the row

    REQUIRE(a->invalidate_session(token));
    CHECK_FALSE(poll_and_validate(*b, token).has_value());

    CHECK(held.release_and_join().has_value());
    for (int i = 0; i < 3; ++i)
        CHECK_FALSE(poll_and_validate(*b, token).has_value());
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("session cache epoch: a mismatch returns the session to that caller and leaves the "
          "cache without the key (T-E1)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto a = make_mgr(store);
    auto b = make_mgr(store);

    const auto token = a->create_local_session_for_test("alice", Role::admin, true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b->validate_session(token, SessionTouch::kSlide).has_value()); // warm

    HeldValidation held;
    held.install(*b);
    held.start([&] { return b->validate_session(token, SessionTouch::kSlide); });

    // Any generation change clears B's whole cache (an unrelated sign-in is enough).
    const auto other = a->create_local_session_for_test("bob", Role::user, false);
    REQUIRE_FALSE(other.empty());
    REQUIRE(poll_and_validate(*b, other).has_value()); // the clear ran here

    const auto served = held.release_and_join();
    REQUIRE(served.has_value()); // the one caller is still served ...
    CHECK(served->username == "alice");

    // ... and the cache holds no entry for it: with the durable row removed behind the
    // cache's back (no generation bump), a cached entry would still be served and an
    // uncached one reads the row, finds it absent and refuses.
    delete_durable_row_silently(pool, token);
    CHECK_FALSE(b->validate_session(token, SessionTouch::kSlide).has_value());
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Account gate (#7223)
// ═════════════════════════════════════════════════════════════════════════════════════════════

namespace {

constexpr const char* kInactiveCounter = "yuzu_auth_session_account_inactive_total";

// AuthDB + RbacStore + SessionStore on ONE pool (the production composition) and any number of
// AuthManagers over them: each extra manager is another replica with its own validate cache.
struct AcctFx {
    yuzu::test::AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template};
    yuzu::server::RbacStore rbac;
    SessionStore sessions;
    yuzu::MetricsRegistry metrics;
    std::vector<std::unique_ptr<AuthManager>> mgrs;

    AcctFx() : rbac(db.pool()), sessions(db.pool()) {
        REQUIRE(rbac.is_open());
        REQUIRE(sessions.is_open());
    }
    ~AcctFx() {
        for (auto& m : mgrs) {
            m->set_metrics_registry(nullptr);
            m->set_rbac_store(nullptr);
            m->set_session_store(nullptr);
            m->set_auth_db(nullptr);
        }
    }
    AcctFx(const AcctFx&) = delete;
    AcctFx& operator=(const AcctFx&) = delete;

    // A new replica. `with_auth_db = false` is the store-wired, AuthDB-less test wiring.
    AuthManager& add(bool with_auth_db = true) {
        auto m = std::make_unique<AuthManager>();
        if (with_auth_db)
            m->set_auth_db(db.get());
        m->set_session_store(&sessions);
        m->set_metrics_registry(&metrics);
        if (with_auth_db)
            m->set_rbac_store(&rbac);
        mgrs.push_back(std::move(m));
        return *mgrs.back();
    }

    void seed(const std::string& name, Role role) {
        REQUIRE(db->upsert_user(name, "hash", "salt", role).has_value());
    }
    // One administrator so deactivating any other account is never a last-admin refusal.
    void seed_world(const std::string& user) {
        seed("acct_admin", Role::admin);
        seed(user, Role::user);
    }

    int durable_sessions_of(const std::string& user) {
        auto lease = db.pool().acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT 1 FROM session_store.sessions WHERE username = $1",
            std::vector<std::string>{user});
        return PQntuples(r.get());
    }
    void exec_sql(const std::string& sql) {
        auto lease = db.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    }
    double counter(const char* name) { return metrics.counter(name).value(); }
    double degrade(const char* op) {
        return metrics.counter("yuzu_auth_session_store_degrade_total", {{"op", op}}).value();
    }

    // Deactivate `user` through `by` while the durable session wipe is made to fail, then repair
    // the fault: the account is inactive, its durable session row SURVIVES, and every replica's
    // cache is still unaware. Only the generation bump and the account gate can refuse it now.
    void deactivate_leaving_session(AuthManager& by, const std::string& user) {
        yuzu::test::SessionWipeFaultAfterDeactivation fault{db.pool()};
        fault.arm();
        REQUIRE(by.remove_user_checked(user) == RemoveUserOutcome::RemovedSessionWipeFailed);
        fault.repair();
        REQUIRE(durable_sessions_of(user) == 1);
    }
};

// The same 3 unchanged-generation polls the cache-epoch cases use: nothing else clears the cache,
// so a session that was wrongly (re)cached would be served here.
void check_stays_refused(AuthManager& m, const std::string& token) {
    for (int i = 0; i < 3; ++i)
        CHECK_FALSE(poll_and_validate(m, token).has_value());
    CHECK_FALSE(m.validate_session(token, SessionTouch::kSlide).has_value());
}

} // namespace

TEST_CASE("account gate: a warm replica refuses the session of a deactivated account after a "
          "faulted wipe (T1)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm on both replicas

    f.deactivate_leaving_session(a, "alice");

    // B has not polled yet and would still serve its warm entry; after ONE poll (the generation
    // moved with the deactivation) it is refused, and stays refused.
    CHECK_FALSE(poll_and_validate(b, token).has_value());
    check_stays_refused(b, token);
    check_stays_refused(a, token);
    CHECK(f.counter(kInactiveCounter) >= 1.0);
}

TEST_CASE("account gate: a cold replica refuses the session of a deactivated account (T2)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    f.deactivate_leaving_session(a, "alice");

    auto& c = f.add(); // never saw the session: the cache is cold, the row is read from the store
    const double before = f.counter(kInactiveCounter);
    CHECK_FALSE(c.validate_session(token, SessionTouch::kSlide).has_value());
    CHECK(f.counter(kInactiveCounter) == before + 1.0);
    CHECK(f.durable_sessions_of("alice") == 1); // refused, not deleted: the gate did it
    check_stays_refused(c, token);
}

TEST_CASE("account gate: an unreadable account store refuses, counts, and recovers without an "
          "unrelated mutation (T4 + T-R5)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    auto& b = f.add(); // cold for this token

    const double inactive0 = f.counter(kInactiveCounter);
    const double degrade0 = f.degrade("account_state");
    {
        yuzu::test::SqlFault users_gone{f.db.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                        "ALTER TABLE auth.users_gone RENAME TO users"};
        users_gone.arm();
        bool unreadable = false;
        CHECK_FALSE(b.validate_session(token, SessionTouch::kSlide, &unreadable).has_value());
        CHECK(unreadable); // the refusal says it could not read, not that the session is gone
        CHECK(f.degrade("account_state") == degrade0 + 1.0);
        CHECK(f.counter(kInactiveCounter) == inactive0); // unreadable is not "inactive"
        CHECK(f.durable_sessions_of("alice") == 1);
        users_gone.repair();
    }
    // Nothing was cached by the refusal and the generation did not move, so the same cookie
    // validates again as soon as the store is readable: no unrelated mutation is needed.
    bool unreadable = true;
    CHECK(b.validate_session(token, SessionTouch::kSlide, &unreadable).has_value());
    CHECK_FALSE(unreadable); // the flag is reset on a readable store
    CHECK(f.counter(kInactiveCounter) == inactive0);
}

TEST_CASE("account gate: a peek reports an unreadable account store as unreadable, and an "
          "inactive account as a definite refusal",
          "[auth][session_store][account_active][pg][stream_recheck]") {
    using yuzu::server::auth::SessionTouch;
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    auto& b = f.add(); // cold for this token

    bool unreadable = false;
    {
        yuzu::test::SqlFault users_gone{f.db.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                        "ALTER TABLE auth.users_gone RENAME TO users"};
        users_gone.arm();
        CHECK_FALSE(b.validate_session(token, SessionTouch::kNone, &unreadable).has_value());
        CHECK(unreadable);
        users_gone.repair();
    }
    f.deactivate_leaving_session(a, "alice");
    unreadable = false;
    CHECK_FALSE(f.add().validate_session(token, SessionTouch::kNone, &unreadable).has_value());
    CHECK_FALSE(unreadable);
}

TEST_CASE("account gate: an active account is unaffected warm, cold and across a generation "
          "change (T5)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    for (auto& m : f.mgrs)
        m->set_session_inactivity(std::chrono::seconds(600));
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());

    CHECK(a.validate_session(token, SessionTouch::kSlide).has_value()); // warm on the minting replica
    CHECK(b.validate_session(token, SessionTouch::kSlide).has_value()); // cold read, gated, active
    auto& c = f.add();
    CHECK(c.validate_session(token, SessionTouch::kSlide).has_value());

    // Any generation change (another sign-in) clears every cache; the next read is cold again.
    REQUIRE_FALSE(a.create_local_session_for_test("alice", Role::user, false).empty());
    for (auto* m : {&a, &b, &c})
        CHECK(poll_and_validate(*m, token).has_value());

    // The MFA proof and the idle window are untouched by the gate.
    // (Stamped through the proof-carrying call (#6079) with the account's current factor
    // generation and a database instant. alice is not enrolled, so that generation is 0 and
    // this is the unbound proof shape: what the case pins is that the account gate leaves a
    // stored proof alone, not the binding, which a bound stamp would need an enrolled account
    // to exercise.)
    const auto mfa_status = f.db->mfa_status("alice");
    REQUIRE(mfa_status.has_value());
    // Not yet stamped: the cached anchor is absent.
    const auto before_stamp = a.validate_session(token, SessionTouch::kSlide);
    REQUIRE(before_stamp.has_value());
    CHECK(before_stamp->steady_mfa_verified.time_since_epoch().count() == 0);
    REQUIRE(a.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = mfa_status->factor_gen,
                                           .verified_ms = mfa_status->db_now_ms}));
    auto& d = f.add();
    const auto seen = d.validate_session(token, SessionTouch::kSlide);
    REQUIRE(seen.has_value());
    CHECK(seen->steady_mfa_verified.time_since_epoch().count() != 0);

    CHECK(f.counter(kInactiveCounter) == 0.0);
    CHECK(f.degrade("account_state") == 0.0);
}

TEST_CASE("account gate: a warm validation in flight across a deactivation is not re-cached "
          "(T-R1, deactivation form)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); });

    f.deactivate_leaving_session(a, "alice");
    CHECK_FALSE(poll_and_validate(b, token).has_value()); // the poll clears B's cache

    CHECK(held.release_and_join().has_value()); // concurrent with the invalidation: served once
    check_stays_refused(b, token);
}

TEST_CASE("account gate: a cold validation in flight across a deactivation is not re-cached "
          "(T-R2, deactivation form)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    // Anchor B's generation view on something else so its cache is cold for this session.
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value());

    HeldValidation held;
    held.install(b);
    // Cold: the candidate is built from the row and passes the gate (the account is active
    // now), then parks before the cache insert.
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); });

    f.deactivate_leaving_session(a, "alice");
    CHECK_FALSE(poll_and_validate(b, token).has_value());

    CHECK(held.release_and_join().has_value());
    check_stays_refused(b, token);
}

TEST_CASE("account gate: an idle re-read that crosses a deactivation is refused on the next "
          "request (T-R3)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    b.set_session_inactivity(std::chrono::seconds(600));
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm

    // The cached entry looks idle, so the next validation re-reads the durable row (a second,
    // store-derived session, which passes the same account gate as the cold read), then parks.
    b.idle_session_for_test(token, std::chrono::minutes(11));
    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); });

    f.deactivate_leaving_session(a, "alice");
    CHECK_FALSE(poll_and_validate(b, token).has_value());

    CHECK(held.release_and_join().has_value());
    check_stays_refused(b, token);
}

TEST_CASE("account gate: the idle re-read is gated, so a warm session of an inactive account is "
          "refused once it looks idle (T-R3, gate form)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    b.set_session_inactivity(std::chrono::seconds(600));
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm and not idle

    // Direct SQL moves no generation, so no poll can clear B's cache whatever the timing: the
    // only path that reads the row again is the idle re-read below.
    f.exec_sql("UPDATE auth.users SET is_active = false WHERE username = 'alice'");
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // still served from the warm cache
    const double before = f.counter(kInactiveCounter);

    b.idle_session_for_test(token, std::chrono::minutes(11)); // the cached copy now looks idle
    CHECK_FALSE(b.validate_session(token, SessionTouch::kSlide).has_value());
    // The counter moving proves the refusal came from the gate on the idle re-read (the row
    // itself is fresh and not idle, so without the gate the session is served).
    CHECK(f.counter(kInactiveCounter) == before + 1.0);
    check_stays_refused(b, token);
}

TEST_CASE("account gate: a deleted account row is refused on a COLD read (T8); a warm cache is "
          "outside the guarantee for direct SQL",
          "[auth][session_store][account_active][pg]") {
    // Direct SQL against auth.users bumps no generation, so a replica whose cache is warm keeps
    // serving the session until the next generation change. That is a documented limit, not
    // asserted here; the cold read is what the gate guarantees.
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    f.exec_sql("DELETE FROM auth.users WHERE username = 'alice'");

    auto& c = f.add();
    CHECK_FALSE(c.validate_session(token, SessionTouch::kSlide).has_value());
    CHECK(f.counter(kInactiveCounter) == 1.0);
}

TEST_CASE("account gate: federated sessions are not gated on an account row (T9)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    const std::string iss = "https://idp.example";

    // OIDC with no auth.users row for the stable principal: validates cold on another replica.
    const auto oidc = a.create_oidc_session("Fed One", "one@example.com", "sub-one", iss);
    REQUIRE_FALSE(oidc.empty());
    auto& b = f.add();
    CHECK(b.validate_session(oidc, SessionTouch::kSlide).has_value());

    // OIDC with a provisioned row. A regression pin, not a second behaviour: federated
    // sessions are never gated on an `auth.users` row, so provisioning one changes nothing.
    const auto oidc2 = a.create_oidc_session("Fed Two", "two@example.com", "sub-two", iss);
    REQUIRE_FALSE(oidc2.empty());
    REQUIRE(a.provision_sso_identity(yuzu::server::oidc::oidc_principal_id(iss, "sub-two"), iss,
                                     "sub-two", "Fed Two", "") ==
            yuzu::server::auth::SsoProvisionOutcome::kOk);
    auto& c = f.add();
    CHECK(c.validate_session(oidc2, SessionTouch::kSlide).has_value());

    // SAML never provisions a row.
    const auto saml = a.create_saml_session("saml.user@example.com", "https://sp.example");
    REQUIRE_FALSE(saml.empty());
    auto& d = f.add();
    CHECK(d.validate_session(saml, SessionTouch::kSlide).has_value());

    CHECK(f.counter(kInactiveCounter) == 0.0);
}

TEST_CASE("account gate: a store-wired process with no AuthDB still validates a local session "
          "cold (T10)",
          "[auth][session_store][account_active][pg]") {
    // Test wiring only: production wires both stores. The skip is pinned here so it cannot
    // silently become a refusal (or silently widen).
    AcctFx f;
    auto& a = f.add(/*with_auth_db=*/false);
    auto& b = f.add(/*with_auth_db=*/false);
    const auto token = a.create_local_session_for_test("nobody-in-auth-users", Role::user, false);
    REQUIRE_FALSE(token.empty());
    CHECK(b.validate_session(token, SessionTouch::kSlide).has_value());
    CHECK(f.counter(kInactiveCounter) == 0.0);
}

TEST_CASE("account gate: the old cookie answers 401 through the auth routes (T14)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    yuzu::server::Config cfg{};
    cfg.https_enabled = false;
    std::shared_mutex oidc_mu;
    std::unique_ptr<yuzu::server::oidc::OidcProvider> oidc_provider;
    // `routes` before `sink`: the handlers the sink captures hold `routes`' `this`.
    yuzu::server::AuthRoutes routes(cfg, b, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                    oidc_mu, oidc_provider);
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink);

    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    const std::unordered_map<std::string, std::string> hdrs{{"Cookie", "yuzu_session=" + token}};
    // /api/v1/elevate/revoke resolves the cookie session first and answers 401 without one.
    auto ok = sink.dispatch("POST", "/api/v1/elevate/revoke", "", "application/json", hdrs);
    REQUIRE(ok);
    CHECK(ok->status == 200); // warms B's cache too

    f.deactivate_leaving_session(a, "alice");
    b.expire_session_generation_poll_for_test();
    auto denied = sink.dispatch("POST", "/api/v1/elevate/revoke", "", "application/json", hdrs);
    REQUIRE(denied);
    CHECK(denied->status == 401);
}

TEST_CASE("account gate: a replica that cannot read the generation distrusts its cache after the "
          "stale-serve bound and then refuses (T-R7)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm, generation view fresh

    f.deactivate_leaving_session(a, "alice"); // the bump is committed; B has not polled

    yuzu::test::SqlFault meta_gone{
        f.db.pool(), "ALTER TABLE session_store.session_meta RENAME TO session_meta_gone",
        "ALTER TABLE session_store.session_meta_gone RENAME TO session_meta"};
    meta_gone.arm();

    // Generation reads fail, session and account reads are healthy. The stale-serve bound is
    // kSessionGenStaleServeBoundMs = 30000 (a private constant in auth.cpp, deliberately not
    // exposed): 20 s of aging is inside it and 20 s + 11 s = 31 s is past it. If that constant
    // changes, these two ages must be re-derived. Inside the bound the warm entry is still
    // served (the documented bound) ...
    const double inactive0 = f.counter(kInactiveCounter);
    const double validate_degrade0 = f.degrade("validate");
    b.expire_session_generation_poll_for_test();
    CHECK(b.validate_session(token, SessionTouch::kSlide).has_value());
    b.age_session_generation_refresh_for_test(std::chrono::seconds(20));
    b.expire_session_generation_poll_for_test();
    CHECK(b.validate_session(token, SessionTouch::kSlide).has_value());
    // ... and past it the cache is distrusted, the row is read cold, and the gate refuses.
    b.age_session_generation_refresh_for_test(std::chrono::seconds(11));
    b.expire_session_generation_poll_for_test();
    CHECK_FALSE(b.validate_session(token, SessionTouch::kSlide).has_value());
    // The refusal is the account gate's (the inactive counter moved), not a degraded session
    // read (that counter did not).
    CHECK(f.counter(kInactiveCounter) == inactive0 + 1.0);
    CHECK(f.degrade("validate") == validate_degrade0);
    meta_gone.repair();
}

TEST_CASE("account gate: the auth source is a closed three-way; oidc and saml pass without an "
          "account read (T-3way)",
          "[auth][session_store][account_active][pg]") {
    constexpr const char* kUnknownCounter = "yuzu_auth_session_unknown_source_total";
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");

    // The table CHECK only forbids engine_token on a human row, so any other source value can
    // be stored; the gate must refuse every one that is not local, oidc or saml.
    for (const char* source : {"api_token", ""}) {
        const auto token = a.create_local_session_for_test("alice", Role::user, false);
        REQUIRE_FALSE(token.empty());
        {
            auto lease = f.db.pool().acquire();
            REQUIRE(lease);
            yuzu::server::pg::exec_params(
                lease.get(),
                "UPDATE session_store.sessions SET auth_source = $1 WHERE "
                "token_hash = $2",
                std::vector<std::string>{source, AuthManager::sha256_hex(token)});
        }
        auto& cold = f.add();
        const double before = f.counter(kUnknownCounter);
        const double inactive = f.counter(kInactiveCounter);
        CHECK_FALSE(cold.validate_session(token, SessionTouch::kSlide).has_value());
        CHECK(f.counter(kUnknownCounter) == before + 1.0);
        CHECK(f.counter(kInactiveCounter) == inactive); // not an account verdict
        check_stays_refused(cold, token);
    }

    // The unknown-source refusal does not depend on an AuthDB being wired.
    {
        const auto token = a.create_local_session_for_test("alice", Role::user, false);
        REQUIRE_FALSE(token.empty());
        f.exec_sql("UPDATE session_store.sessions SET auth_source = 'api_token' WHERE username = "
                   "'alice' AND token_hash = '" +
                   AuthManager::sha256_hex(token) + "'");
        auto& no_db = f.add(/*with_auth_db=*/false);
        const double before = f.counter(kUnknownCounter);
        CHECK_FALSE(no_db.validate_session(token, SessionTouch::kSlide).has_value());
        CHECK(f.counter(kUnknownCounter) == before + 1.0);
    }

    // oidc and saml rows pass with NO account read: the account store is made unreadable, and
    // neither the degrade counter nor the refusal counters move.
    const std::string iss = "https://idp.example";
    const auto oidc = a.create_oidc_session("Fed One", "one@example.com", "sub-one", iss);
    const auto saml = a.create_saml_session("saml.user@example.com", "https://sp.example");
    REQUIRE_FALSE(oidc.empty());
    REQUIRE_FALSE(saml.empty());
    auto& c = f.add();
    const double degrade0 = f.degrade("account_state");
    const double unknown0 = f.counter(kUnknownCounter);
    const double inactive0 = f.counter(kInactiveCounter);
    {
        yuzu::test::SqlFault users_gone{f.db.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                        "ALTER TABLE auth.users_gone RENAME TO users"};
        users_gone.arm();
        CHECK(c.validate_session(oidc, SessionTouch::kSlide).has_value());
        CHECK(c.validate_session(saml, SessionTouch::kSlide).has_value());
        users_gone.repair();
    }
    CHECK(f.degrade("account_state") == degrade0);
    CHECK(f.counter(kUnknownCounter) == unknown0);
    CHECK(f.counter(kInactiveCounter) == inactive0);
}

TEST_CASE("account gate: a refusal while the cache is distrusted erases the cached entry, so it "
          "does not flip back to a grant when trust returns (CH-3 pin)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // B's cache is warm

    // Direct SQL: the account is inactive but no generation moved, so nothing clears B's cache.
    f.exec_sql("UPDATE auth.users SET is_active = false WHERE username = 'alice'");

    // B can no longer read the generation, and its view ages past the stale-serve bound: the
    // warm entry is distrusted, the row is read cold, and the gate refuses.
    {
        yuzu::test::SqlFault meta_gone{
            f.db.pool(), "ALTER TABLE session_store.session_meta RENAME TO session_meta_gone",
            "ALTER TABLE session_store.session_meta_gone RENAME TO session_meta"};
        meta_gone.arm();
        b.age_session_generation_refresh_for_test(std::chrono::seconds(31));
        b.expire_session_generation_poll_for_test();
        CHECK_FALSE(b.validate_session(token, SessionTouch::kSlide).has_value());
        meta_gone.repair();
    }

    // Trust returns: a successful poll that reads an UNCHANGED generation (no clear). The
    // refusal must have erased the cached entry, or it would be served again here.
    CHECK_FALSE(poll_and_validate(b, token).has_value());
    check_stays_refused(b, token);
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Reactivation (#7223): sessions that exist when an account is reactivated are removed first
// ═════════════════════════════════════════════════════════════════════════════════════════════

TEST_CASE("reactivation removes the sessions that existed, and a later sign-in works (T6)",
          "[auth][session_store][account_active][reactivation][pg]") {
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto old_token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(old_token.empty());
    REQUIRE(b.validate_session(old_token, SessionTouch::kSlide).has_value()); // warm on both replicas
    REQUIRE(a.validate_session(old_token, SessionTouch::kSlide).has_value());

    f.deactivate_leaving_session(a, "alice"); // inactive, durable row survives

    // Without the wipe the surviving row would pass the account gate again from here on.
    REQUIRE(a.reactivate_user("alice"));
    CHECK(f.durable_sessions_of("alice") == 0);
    CHECK_FALSE(poll_and_validate(b, old_token).has_value());
    check_stays_refused(b, old_token);
    check_stays_refused(a, old_token);
    auto& c = f.add();
    CHECK_FALSE(c.validate_session(old_token, SessionTouch::kSlide).has_value());

    // A sign-in that completes after the reactivation is a new sign-in (a login whose first factor
    // was verified before the deactivation is a pre-existing residual; see reactivate_user).
    const auto fresh = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(fresh.empty());
    CHECK(b.validate_session(fresh, SessionTouch::kSlide).has_value());
    CHECK(c.validate_session(fresh, SessionTouch::kSlide).has_value());
}

TEST_CASE("reactivation of an ENROLLED account: a bound MFA proof does not survive a faulted wipe "
          "(T6b, #6079)",
          "[auth][session_store][account_active][reactivation][mfa_binding][pg]") {
    // The composition the two features meet at: dev's account gate and wipe-first reactivation
    // (#7223) against this PR's factor-generation binding. Every other case here uses an
    // un-enrolled account, whose sessions carry no bound proof.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");

    // Enrol alice, so a session minted with a verified factor carries a BOUND proof.
    {
        auto init = f.db->mfa_init_enrollment("alice", "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        auto bytes = yuzu::server::mfa::base32_decode(init->secret_base32);
        REQUIRE(bytes.has_value());
        const std::string raw(reinterpret_cast<const char*>(bytes->data()), bytes->size());
        const auto code = yuzu::server::mfa::generate(
            raw, yuzu::server::mfa::current_counter(std::chrono::system_clock::now()));
        REQUIRE(f.db->mfa_verify_enrollment("alice", code, std::nullopt).has_value());
    }
    const auto enrolled = f.db->mfa_status("alice");
    REQUIRE(enrolled.has_value());
    REQUIRE(enrolled->enrolled);
    const auto bound_gen = enrolled->factor_gen;
    REQUIRE(bound_gen > 0);

    const auto old_token = a.create_local_session_for_test("alice", Role::user, true);
    REQUIRE_FALSE(old_token.empty());
    REQUIRE(a.validate_session(old_token, SessionTouch::kSlide).has_value());
    REQUIRE(b.validate_session(old_token, SessionTouch::kSlide).has_value()); // warm on both replicas
    const auto stored = a.read_durable_mfa_proof(old_token, "alice");
    REQUIRE(stored.source == yuzu::server::auth::DurableMfaProof::Source::kRow);
    CHECK(stored.mfa_verified_ms != 0);
    CHECK(stored.mfa_factor_gen == bound_gen); // the stored proof is bound to the live factor

    // Deactivate with the durable wipe faulted: the account is inactive, the row (and with it
    // the bound proof) survives, and only the account gate can refuse the session now.
    f.deactivate_leaving_session(a, "alice");
    CHECK_FALSE(poll_and_validate(b, old_token).has_value());
    check_stays_refused(b, old_token);
    check_stays_refused(a, old_token);
    auto& cold = f.add();
    CHECK_FALSE(cold.validate_session(old_token, SessionTouch::kSlide).has_value());

    // Reactivation removes the row, and the account comes back UN-enrolled at a NEW factor
    // generation: a deactivation clears the factor, and the generation trigger redraws on every
    // change of the enrolment. (That a bound proof surviving on a row would be refused by
    // generation equality is pinned by the step-up gate cases, not by this one: the wipe
    // deletes the row first.)
    REQUIRE(a.reactivate_user("alice"));
    CHECK(f.durable_sessions_of("alice") == 0);
    const auto after = f.db->mfa_status("alice");
    REQUIRE(after.has_value());
    CHECK_FALSE(after->enrolled);
    CHECK(after->factor_gen != bound_gen);
    CHECK(a.read_durable_mfa_proof(old_token, "alice").source ==
          yuzu::server::auth::DurableMfaProof::Source::kAbsent);
    check_stays_refused(a, old_token); // the reactivating replica itself
    check_stays_refused(b, old_token);
    check_stays_refused(cold, old_token);

    // A sign-in after the reactivation inherits no proof (a proof-less mint stays proof-less;
    // the surviving-row case is the assertions above).
    const auto fresh = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(fresh.empty());
    const auto fresh_seen = b.validate_session(fresh, SessionTouch::kSlide);
    REQUIRE(fresh_seen.has_value());
    CHECK(fresh_seen->steady_mfa_verified.time_since_epoch().count() == 0);
    CHECK(a.read_durable_mfa_proof(fresh, "alice").mfa_verified_ms == 0);
}

TEST_CASE("reactivation is refused when the session wipe does not persist (T7)",
          "[auth][session_store][account_active][reactivation][pg]") {
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    REQUIRE_FALSE(a.create_local_session_for_test("alice", Role::user, false).empty());
    REQUIRE(a.remove_user_checked("alice") == RemoveUserOutcome::Removed);

    const auto active = [&] {
        auto lease = f.db.pool().acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(), "SELECT 1 FROM auth.users WHERE username = 'alice' AND is_active",
            std::vector<std::string>{});
        return PQntuples(r.get()) == 1;
    };
    REQUIRE_FALSE(active());
    {
        yuzu::test::SessionWipeFault wipe_fault{f.db.pool()};
        wipe_fault.arm();
        CHECK_FALSE(a.reactivate_user("alice")); // the SCIM callers answer 500 on false
        wipe_fault.repair();
    }
    CHECK_FALSE(active()); // the account stays inactive
    CHECK(a.reactivate_user("alice")); // repaired: the retry succeeds
    CHECK(active());
}

TEST_CASE("reactivation with a validation in flight: that session is not served afterwards, and "
          "a sign-in completed after reactivation is accepted (T-R8)",
          "[auth][session_store][account_active][reactivation][cache_epoch][pg]") {
    // The "new sign-in" ruling, tested as a decision: a sign-in that finishes after the
    // reactivation is a new sign-in (reactivation keeps the password, so the caller holds a valid
    // credential at that moment). Only sessions that EXISTED at reactivation are removed. A login
    // whose first factor was verified before the deactivation is a pre-existing residual (see the
    // comment in reactivate_user).
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); });

    f.deactivate_leaving_session(a, "alice");
    CHECK_FALSE(poll_and_validate(b, token).has_value());
    REQUIRE(a.reactivate_user("alice"));
    // B observes the reactivation's own generation change (its session wipe) BEFORE the held
    // validation finishes. Without this poll the checks below would observe that change
    // themselves, clear the cache, and hide a held validation that re-cached its session.
    CHECK_FALSE(poll_and_validate(b, token).has_value());

    CHECK(held.release_and_join().has_value()); // concurrent with the invalidation: served once
    check_stays_refused(b, token);              // never again, though the account is active

    const auto after = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(after.empty());
    CHECK(b.validate_session(after, SessionTouch::kSlide).has_value());
}

TEST_CASE("reactivating an account that is already active still removes its sessions (T-R10)",
          "[auth][session_store][account_active][reactivation][pg]") {
    // Ruled behaviour: the wipe runs first and unconditionally, so reactivation never depends on
    // knowing whether the account was inactive. A live session of an active account is a casualty.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value());
    REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // warm on both replicas
    REQUIRE(f.durable_sessions_of("alice") == 1);

    // The account is active throughout; whatever the call answers, the wipe has run.
    (void)a.reactivate_user("alice");
    CHECK(f.durable_sessions_of("alice") == 0);
    CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
    CHECK_FALSE(poll_and_validate(b, token).has_value());
}

TEST_CASE("a failed deactivation bump through remove_user_checked evicts the target's local "
          "sessions while the account stays active (T-R11)",
          "[auth][session_store][account_active][pg]") {
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value()); // warm on A

    {
        // The session generation table moved aside: the deactivation's bump (and so the whole
        // deactivation transaction) fails; the write is indeterminate to the caller.
        yuzu::test::SqlFault meta_gone{
            f.db.pool(), "ALTER TABLE session_store.session_meta RENAME TO session_meta_gone",
            "ALTER TABLE session_store.session_meta_gone RENAME TO session_meta"};
        meta_gone.arm();
        CHECK(a.remove_user_checked("alice") == RemoveUserOutcome::StoreFailure);
        meta_gone.repair();
    }
    // The account was never deactivated ...
    CHECK(f.db->user_exists("alice").value_or(false));
    // ... but the local cache no longer holds its session: with the durable row removed behind
    // the cache's back (no generation bump) a cached entry would still be served.
    delete_durable_row_silently(f.db.pool(), token);
    CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("cache epoch: a revoke on the SAME replica drops a validation held across it, with no "
          "poll in between (T-R9)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    // The generation poll is not what protects this: the revoking replica sees its own bump only
    // on its next poll, so without an epoch bump at the targeted erase the held validation would
    // put its session back and a cache hit would serve it. No poll runs between the release and
    // the final validate (the poll interval is 1 s and the steps below take milliseconds).
    // On a very slow runner a 1 s poll can fire between the release and the final validate; it
    // clears the cache and would mask a regression here (a false pass), but it can never cause a
    // failure.
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    f.seed("bob", Role::user);

    // Sign-out form: invalidate_session erases the key.
    {
        const auto token = a.create_local_session_for_test("alice", Role::user, false);
        REQUIRE_FALSE(token.empty());
        REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value()); // warm on A
        HeldValidation held;
        held.install(a);
        held.start([&] { return a.validate_session(token, SessionTouch::kSlide); });

        REQUIRE(a.invalidate_session(token));
        CHECK(held.release_and_join().has_value()); // concurrent with the revoke: served once
        CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value()); // not re-cached
    }

    // Account-removal form: remove_user_checked erases every session of the account.
    {
        const auto token = a.create_local_session_for_test("bob", Role::user, false);
        REQUIRE_FALSE(token.empty());
        REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value()); // warm on A
        HeldValidation held;
        held.install(a);
        held.start([&] { return a.validate_session(token, SessionTouch::kSlide); });

        REQUIRE(a.remove_user_checked("bob") == RemoveUserOutcome::Removed);
        CHECK(held.release_and_join().has_value());
        CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
    }
}

TEST_CASE("cache epoch: a cold validation held across an MFA proof STAMP on the same replica is "
          "served but not cached (#8010)",
          "[auth][session_store][account_active][cache_epoch][mfa_binding][pg]") {
    // The stamp edits a cached entry's proof in place and erases nothing, so only the epoch
    // bump in that critical section keeps a validation that read the pre-stamp row from putting
    // its proof-less copy back. The entry is ABSENT from B's cache at the stamp (the validation
    // is cold), which also pins that the bump does not depend on an entry being present. No poll
    // runs between the release and the final validate; on a very slow runner a 1 s poll could
    // clear the cache and mask a regression (a false pass), never cause a failure.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    // Anchor B's generation view on something else so its cache is cold for this session.
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value());

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); }); // cold: reads the row, no proof yet

    const auto st = f.db->mfa_status("alice");
    REQUIRE(st.has_value());
    REQUIRE(b.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = st->factor_gen,
                                           .verified_ms = st->db_now_ms}));

    const auto served = held.release_and_join();
    REQUIRE(served.has_value()); // concurrent with the stamp: served once, with the old state
    CHECK(served->steady_mfa_verified.time_since_epoch().count() == 0);

    // Not cached: the next read goes back to the store and sees the stamped proof. A cached
    // pre-stamp copy would still show no proof here.
    const auto after = b.validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK(after->steady_mfa_verified.time_since_epoch().count() != 0);
}

TEST_CASE("cache epoch: a cold validation held across an MFA proof CLEAR on the same replica is "
          "served but not cached (#8010)",
          "[auth][session_store][account_active][cache_epoch][mfa_binding][pg]") {
    // The clear is the post-stamp factor recheck withdrawing a proof it just stamped: a proof
    // carried with a generation that is not the account's current one is stamped, found stale
    // and cleared. The held validation read the row while the proof was still stored, so its
    // copy carries the proof the clear then removed; without the epoch bump it would be cached
    // and restore that proof anchor on this replica. Same slow-runner note as the STAMP case.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value()); // B's cache is cold for `token`

    const auto st = f.db->mfa_status("alice");
    REQUIRE(st.has_value());
    // Give the row a proof (alice is not enrolled, so generation 0 is current and this stamp
    // holds), via A so that B's cache stays cold for the session.
    REQUIRE(a.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = st->factor_gen,
                                           .verified_ms = st->db_now_ms}));

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); }); // cold: reads the row WITH the proof

    // Stamp a proof bound to a generation that is not the account's: the recheck clears it.
    REQUIRE_FALSE(b.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = st->factor_gen + 1,
                                           .verified_ms = st->db_now_ms}));

    const auto served = held.release_and_join();
    REQUIRE(served.has_value()); // concurrent with the clear: served once, with the old state
    CHECK(served->steady_mfa_verified.time_since_epoch().count() != 0);

    // Not cached: the next read goes back to the store and finds no proof. A cached pre-clear
    // copy would still carry the anchor.
    const auto after = b.validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK(after->steady_mfa_verified.time_since_epoch().count() == 0);
}

TEST_CASE("cache epoch: a cold validation held across a FUTURE-DATED stamp refusal on the same "
          "replica is served but not cached (#8010)",
          "[auth][session_store][account_active][cache_epoch][mfa_binding][pg]") {
    // The store clears the stored proof when the carried instant is later than its own clock,
    // and `drop_cached_mfa_proof` then edits the cached entry in place (or finds none). Neither
    // erases the key, so only the epoch bump inside `drop_cached_mfa_proof` keeps a validation
    // that read the row while it still carried the proof from caching that proof back. Same
    // slow-runner note as the STAMP case.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value()); // B's cache is cold for `token`

    const auto st = f.db->mfa_status("alice");
    REQUIRE(st.has_value());
    // Give the row a proof via A so that B's cache stays cold for the session.
    REQUIRE(a.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = st->factor_gen,
                                           .verified_ms = st->db_now_ms}));

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); }); // cold: reads the row WITH the proof

    // An instant an hour ahead of the database clock: the store keeps no proof and no binding,
    // and the stamp is refused.
    REQUIRE_FALSE(b.mark_session_mfa_verified(
        token, yuzu::server::LocalMfaProof{.factor_gen = st->factor_gen,
                                           .verified_ms = st->db_now_ms + 3'600'000}));

    const auto served = held.release_and_join();
    REQUIRE(served.has_value()); // concurrent with the refusal: served once, with the old state
    CHECK(served->steady_mfa_verified.time_since_epoch().count() != 0);

    // Not cached: the next read goes back to the store and finds the proof gone. A cached
    // pre-refusal copy would still carry the anchor.
    const auto after = b.validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK(after->steady_mfa_verified.time_since_epoch().count() == 0);
}

TEST_CASE("cache epoch: a cold validation held across an elevation REVOKE on the same replica is "
          "served but not cached (#8010)",
          "[auth][session_store][account_active][cache_epoch][elevation][pg]") {
    // `revoke_elevation` edits a cached entry's elevation fields in place and erases nothing, so
    // only an epoch bump in that critical section keeps a validation that read the elevated row
    // from putting its elevated copy back. The entry is ABSENT from B's cache at the revoke (the
    // validation is cold), which also pins that the bump does not depend on an entry being
    // present. No poll runs between the release and the final validate; on a very slow runner a
    // 1 s poll could clear the cache and mask a regression (a false pass), never cause a failure.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value()); // B's cache is cold for `token`
    // Elevate via A so that B's cache stays cold for the session.
    REQUIRE(a.elevate_session(token, std::chrono::seconds(600)).has_value());

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); }); // cold: reads the ELEVATED row

    const auto revoked = b.revoke_elevation(token);
    REQUIRE(revoked.has_value());
    CHECK(*revoked); // it was a real step-down, not a no-op

    const auto served = held.release_and_join();
    REQUIRE(served.has_value()); // concurrent with the revoke: served once, with the old state
    CHECK(yuzu::server::auth::is_elevated(*served));

    // Not cached: the next read goes back to the store and finds no elevation. A cached
    // pre-revoke copy would still be elevated here.
    const auto after = b.validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*after));
}

TEST_CASE("cache epoch: a cold validation held across revoke_user_elevations on the same replica "
          "is served but not cached (#8010)",
          "[auth][session_store][account_active][cache_epoch][elevation][pg]") {
    // The per-account form of the case above: the revoke walks the cached entries (none matches,
    // the validation is cold) and the durable clear is authoritative; only the epoch bump stops
    // the held validation's elevated copy from being cached afterwards.
    AcctFx f;
    auto& a = f.add();
    auto& b = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());
    const auto other = a.create_local_session_for_test("acct_admin", Role::admin, false);
    REQUIRE(b.validate_session(other, SessionTouch::kSlide).has_value()); // B's cache is cold for `token`
    REQUIRE(a.elevate_session(token, std::chrono::seconds(600)).has_value());

    HeldValidation held;
    held.install(b);
    held.start([&] { return b.validate_session(token, SessionTouch::kSlide); }); // cold: reads the ELEVATED row

    const auto cleared = b.revoke_user_elevations("alice");
    REQUIRE(cleared.has_value());
    CHECK(*cleared == 1);

    const auto served = held.release_and_join();
    REQUIRE(served.has_value());
    CHECK(yuzu::server::auth::is_elevated(*served));

    const auto after = b.validate_session(token, SessionTouch::kSlide);
    REQUIRE(after.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*after));
}

namespace {

// Clears the between-erase-and-wipe hook on scope exit, so a throwing REQUIRE cannot leave a
// lambda (which captures locals of the test) installed on the manager.
class GapHookGuard {
public:
    GapHookGuard(AuthManager& mgr, std::function<void()> hook) : mgr_(mgr) {
        mgr_.set_between_local_erase_and_wipe_hook_for_test(std::move(hook));
    }
    ~GapHookGuard() { mgr_.set_between_local_erase_and_wipe_hook_for_test(nullptr); }
    GapHookGuard(const GapHookGuard&) = delete;
    GapHookGuard& operator=(const GapHookGuard&) = delete;

private:
    AuthManager& mgr_;
};

} // namespace

TEST_CASE("cache epoch: a validation inside the gap between a role change's local erase and its "
          "durable wipe does not leave the pre-change session cached (T-R12)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    // The validation runs after the local erase and before the wipe, so it reads the still
    // present row, passes the account gate (the account is active) and, without the second drop
    // after the wipe, would leave the pre-change session cached. No poll runs afterwards.
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());

    bool gap_validation_served = false;
    GapHookGuard hook(a, [&] { gap_validation_served = a.validate_session(token, SessionTouch::kSlide).has_value(); });
    REQUIRE(a.update_role_checked("alice", Role::admin) ==
            yuzu::server::auth::UpdateRoleOutcome::Updated);

    // The gap validation was served. That alone does not prove it cached anything; the mutation
    // that removes the post-wipe drop is what proves the straddle (this test then fails).
    REQUIRE(gap_validation_served);
    CHECK(f.durable_sessions_of("alice") == 0);
    CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("cache epoch: a validation inside the gap between a reactivation's local erase and its "
          "durable wipe does not leave the pre-change session cached (T-R13)",
          "[auth][session_store][account_active][cache_epoch][reactivation][pg]") {
    // The already-active shape (T-R10): the account passes the gate inside the gap, so the
    // gap validation is served. Reactivation then wipes, and the cache must not keep the session.
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    const auto token = a.create_local_session_for_test("alice", Role::user, false);
    REQUIRE_FALSE(token.empty());

    bool gap_validation_served = false;
    GapHookGuard hook(a, [&] { gap_validation_served = a.validate_session(token, SessionTouch::kSlide).has_value(); });
    REQUIRE(a.reactivate_user("alice"));

    REQUIRE(gap_validation_served);
    CHECK(f.durable_sessions_of("alice") == 0);
    CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("cache epoch: the same role-change gap with no AuthDB (config-file user map, durable "
          "sessions) does not leave the pre-change session cached (T-R12b)",
          "[auth][session_store][account_active][cache_epoch][pg]") {
    // The legacy branch of update_role_checked: users_ is the truth, the account gate is skipped
    // (no AuthDB), and the session store is still wired. Same gap, same expectation.
    AcctFx f;
    auto& a = f.add(/*with_auth_db=*/false);
    REQUIRE(a.upsert_user("cfguser", "a-sufficiently-long-password-1", Role::user));
    const auto token = a.create_local_session_for_test("cfguser", Role::user, false);
    REQUIRE_FALSE(token.empty());

    bool gap_validation_served = false;
    GapHookGuard hook(a, [&] { gap_validation_served = a.validate_session(token, SessionTouch::kSlide).has_value(); });
    REQUIRE(a.update_role_checked("cfguser", Role::admin) ==
            yuzu::server::auth::UpdateRoleOutcome::Updated);

    REQUIRE(gap_validation_served);
    CHECK(f.durable_sessions_of("cfguser") == 0);
    CHECK_FALSE(a.validate_session(token, SessionTouch::kSlide).has_value());
}

TEST_CASE("update_role_checked answers UpdatedSessionWipeFailed when the durable wipe does not "
          "persist, and the role IS changed (T-R14)",
          "[auth][session_store][account_active][pg]") {
    // Outcome only: after a failed wipe the surviving row is the existing "role stale after a
    // failed wipe" case, so the cache contents are deliberately not asserted here.
    AcctFx f;
    auto& a = f.add();
    f.seed_world("alice");
    REQUIRE_FALSE(a.create_local_session_for_test("alice", Role::user, false).empty());

    yuzu::test::SessionWipeFault wipe_fault{f.db.pool()};
    wipe_fault.arm();
    CHECK(a.update_role_checked("alice", Role::admin) ==
          yuzu::server::auth::UpdateRoleOutcome::UpdatedSessionWipeFailed);
    wipe_fault.repair();

    const auto role = f.db->get_user("alice");
    REQUIRE(role.has_value());
    CHECK(role->role == Role::admin); // the role IS changed
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Administrator unassign ends the target's live JIT elevation
//
// The RbacStore clears the durable elevations in the unassign transaction; the callback wired
// below (exactly as server.cpp wires it) drops THIS replica's cached sessions. AcctFx shares one
// RbacStore, so the callback reaches manager A only: manager B models the OTHER replica, which
// converges on its next generation poll.
// ═════════════════════════════════════════════════════════════════════════════════════════════

namespace {

struct UnassignWorld {
    AcctFx f;
    AuthManager& a;
    AuthManager& b;
    std::string token;

    // `x` holds the Administrator grant AND a second counted Administrator exists, so the
    // last-Administrator guard passes. `x` has an elevated session warm on BOTH replicas.
    explicit UnassignWorld(bool wire_callback = true) : a(f.add()), b(f.add()) {
        f.seed("s10c_other", Role::user);
        f.seed("s10c_x", Role::user);
        REQUIRE(f.rbac.assign_role({"user", "s10c_other", "Administrator"}).has_value());
        REQUIRE(f.rbac.assign_role({"user", "s10c_x", "Administrator"}).has_value());
        token = a.create_local_session_for_test("s10c_x", Role::user, false);
        REQUIRE_FALSE(token.empty());
        REQUIRE(a.elevate_session(token, std::chrono::seconds(300)).has_value());
        REQUIRE(a.validate_session(token, SessionTouch::kSlide).has_value());
        REQUIRE(b.validate_session(token, SessionTouch::kSlide).has_value()); // cold read: warms B with the elevation
        if (wire_callback)
            REQUIRE(f.rbac.set_local_session_drop(
                [&mgr = a](const std::string& u) { mgr.drop_local_sessions_of_user(u); }));
        REQUIRE(elevated(a));
        REQUIRE(elevated(b));
    }

    bool elevated(AuthManager& m) const {
        const auto s = m.validate_session(token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        return yuzu::server::auth::is_elevated(*s) &&
               yuzu::server::auth::effective_role(*s) == Role::admin;
    }
};

} // namespace

TEST_CASE("unassign Administrator: the unassigning replica drops the elevation on its NEXT "
          "request, the other replica after one poll (S10-C1)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    UnassignWorld w;
    // No real poll may run before the staleness assertions: A's drop must come from the callback
    // alone and B's staleness must not depend on how fast this runner is.
    w.a.suppress_session_generation_poll_for_test();
    w.b.suppress_session_generation_poll_for_test();

    const auto res = w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator");
    REQUIRE(res.has_value());
    CHECK(res->removed);
    CHECK(res->elevations_cleared == 1);

    // A: the callback evicted the cached copy, so the very next validate re-reads the cleared row.
    {
        const auto s = w.a.validate_session(w.token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
        CHECK(yuzu::server::auth::effective_role(*s) != Role::admin);
    }
    // B: nothing told it, so its warm entry is still elevated until the generation poll runs.
    CHECK(w.elevated(w.b));
    {
        const auto s = poll_and_validate(w.b, w.token);
        REQUIRE(s.has_value());
        CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
        CHECK(yuzu::server::auth::effective_role(*s) != Role::admin);
    }
    // The clear emits no `role.elevation.expired` signal: the lapse reaper finds nothing to reap
    // on either replica (a sentinel window is "already reaped or revoked").
    CHECK_FALSE(w.a.reap_expired_elevation(w.token).has_value());
    CHECK_FALSE(w.b.reap_expired_elevation(w.token).has_value());
}

TEST_CASE("unassign Administrator: without the callback only the generation poll converges "
          "(the wiring is what makes the unassigning replica immediate) (S10-C2)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    UnassignWorld w(/*wire_callback=*/false);
    w.a.suppress_session_generation_poll_for_test(); // staleness must not race a real poll
    REQUIRE(w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator").has_value());

    CHECK(w.elevated(w.a)); // stale warm cache: the baseline the callback exists to remove
    const auto s = poll_and_validate(w.a, w.token);
    REQUIRE(s.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
}

TEST_CASE("unassign of a non-Administrator role leaves both replicas elevated (S10-C3)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    UnassignWorld w;
    REQUIRE(w.f.rbac.assign_role({"user", "s10c_x", "Viewer"}).has_value());

    const auto res = w.f.rbac.unassign_role_detailed("user", "s10c_x", "Viewer");
    REQUIRE(res.has_value());
    CHECK(res->removed);
    CHECK(res->elevations_cleared == 0);

    CHECK(w.elevated(w.a));
    CHECK(w.elevated(w.b));
    const auto sb = poll_and_validate(w.b, w.token);
    REQUIRE(sb.has_value());
    CHECK(yuzu::server::auth::is_elevated(*sb));
}

TEST_CASE("unassign Administrator: a last-Administrator refusal does not invoke the callback and "
          "leaves the elevation alone (S10-C4)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    UnassignWorld w(/*wire_callback=*/false);
    int calls = 0;
    REQUIRE(w.f.rbac.set_local_session_drop([&](const std::string& u) {
        ++calls;
        w.a.drop_local_sessions_of_user(u);
    }));
    // Remove the second counted Administrator first, so s10c_x is the last one.
    REQUIRE(w.f.rbac.unassign_role_detailed("user", "s10c_other", "Administrator").has_value());
    // That removal was a successful user Administrator unassign of ANOTHER user: one callback.
    REQUIRE(calls == 1);

    const auto res = w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator");
    CHECK_FALSE(res.has_value());
    CHECK(calls == 1); // the refusal ran no callback
    CHECK(w.elevated(w.a));
    CHECK(w.elevated(w.b));
    const auto sb = poll_and_validate(w.b, w.token);
    REQUIRE(sb.has_value());
    CHECK(yuzu::server::auth::is_elevated(*sb)); // nothing was cleared durably either
}

TEST_CASE("unassign Administrator: a real AuthRoutes admin gate admits the elevated user before "
          "and refuses on the next request after (S10-C5)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    UnassignWorld w;
    yuzu::server::Config cfg{};
    cfg.https_enabled = false;
    std::shared_mutex oidc_mu;
    std::unique_ptr<yuzu::server::oidc::OidcProvider> oidc_provider;
    // The route runs on A, the replica the callback reaches. `routes` before `sink`.
    yuzu::server::AuthRoutes routes(cfg, w.a, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                                    oidc_mu, oidc_provider);
    yuzu::server::test::TestRouteSink sink;
    routes.register_routes(sink);
    const std::unordered_map<std::string, std::string> hdrs{
        {"Cookie", "yuzu_session=" + w.token}};
    // The inline admin gate (effective_role) runs before the step-up stage, so an elevated user
    // gets PAST it (whatever the later stage answers) and a non-elevated one gets the 403 body.
    const auto call = [&] {
        return sink.dispatch("POST", "/api/v1/users/nobody_s10c/elevation-eligibility",
                             R"({"eligible":true})", "application/json", hdrs);
    };
    {
        const auto before = call();
        REQUIRE(before);
        CHECK(before->body.find("admin role required") == std::string::npos);
        CHECK(before->status != 401);
    }

    w.a.suppress_session_generation_poll_for_test(); // only the callback may drop A
    REQUIRE(w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator").has_value());

    const auto after = call();
    REQUIRE(after);
    CHECK(after->status == 403);
    CHECK(after->body.find("admin role required") != std::string::npos);
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// A writer that stalls across an Administrator unassign cannot resurrect the elevation
//
// `elevate_session` and `stamp_session_mfa_proof` used to re-derive their durable RETURNING row
// into an existing cache entry. A writer that committed and then stalled could therefore put its
// pre-revocation elevation back into an entry a validator had just repopulated from the cleared
// row. Both now drop the cached entry instead, so the next validate re-reads durable state.
//
// ORDERING, stated once for every case below: the writer's durable write commits FIRST (the
// elevation is live in the row), then the unassign commits and clears that row's elevation, so
// the FINAL durable state is unelevated and the cache must agree with it.
// ═════════════════════════════════════════════════════════════════════════════════════════════

namespace {

// Parks the thread that calls a writer in `set_post_durable_write_hook_for_test` until released.
// Only the thread that arms `parks_this_thread` parks; every other caller passes straight through.
class ParkedWriter {
public:
    void install(AuthManager& mgr, std::string_view op) {
        mgr_ = &mgr;
        mgr.set_post_durable_write_hook_for_test([this, op = std::string(op)](std::string_view o) {
            if (o != op || !parks_this_thread())
                return;
            std::unique_lock lk(mu_);
            reached_ = true;
            cv_.notify_all();
            // Bounded: a test that never releases must not hang the suite.
            cv_.wait_for(lk, std::chrono::seconds(30), [this] { return released_; });
        });
    }

    // Runs `fn` on a thread that is the parked one; returns once it is parked in the hook.
    void start(std::function<void()> fn) {
        worker_ = std::thread([this, fn = std::move(fn)] {
            parks_this_thread() = true;
            fn();
        });
        std::unique_lock lk(mu_);
        if (!cv_.wait_for(lk, std::chrono::seconds(10), [this] { return reached_; }))
            FAIL("the writer never reached the post-durable-write hook within 10 s");
    }

    void release_and_join() {
        {
            std::lock_guard lk(mu_);
            released_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable())
            worker_.join();
    }

    ~ParkedWriter() {
        release_and_join(); // a failed REQUIRE must not leave a joinable thread behind
        if (mgr_)
            mgr_->set_post_durable_write_hook_for_test(nullptr); // only after the join
    }

private:
    static bool& parks_this_thread() {
        thread_local bool v = false;
        return v;
    }

    AuthManager* mgr_ = nullptr;
    std::mutex mu_;
    std::condition_variable cv_;
    bool reached_ = false;
    bool released_ = false;
    std::thread worker_;
};

std::int64_t wall_ms_minus(std::chrono::milliseconds back) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
               .count() -
           back.count();
}

} // namespace

TEST_CASE("an elevation write that stalls across an Administrator unassign does not resurrect the "
          "elevation in the repopulated cache (S10-D1)",
          "[auth][session_store][account_active][cache_epoch][pg][unassign_elevation]") {
    UnassignWorld w;
    // Declared BEFORE `parked`: the worker writes into it by reference and ~ParkedWriter joins
    // the worker, so it must outlive `parked` on every unwind path (a failed REQUIRE included).
    std::optional<std::chrono::system_clock::time_point> until;
    ParkedWriter parked;
    parked.install(w.a, "elevate");
    w.a.suppress_session_generation_poll_for_test(); // a real poll would mask a resurrection
    parked.start([&] { until = w.a.elevate_session(w.token, std::chrono::seconds(300)); });

    // The writer's durable grant has committed and it is parked before touching the cache. Now the
    // unassign clears the durable elevation and the callback drops A's entry (epoch advances).
    const auto res = w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator");
    REQUIRE(res.has_value());
    CHECK(res->elevations_cleared == 1);
    // A validator repopulates A's cache from the cleared row.
    {
        const auto s = w.a.validate_session(w.token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        REQUIRE_FALSE(yuzu::server::auth::is_elevated(*s));
    }

    parked.release_and_join();
    REQUIRE(until.has_value()); // the writer's own return value is untouched by the fix

    // The stale writer data must not have been re-derived into the fresh entry.
    const auto s = w.a.validate_session(w.token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
    CHECK(yuzu::server::auth::effective_role(*s) != Role::admin);
    // A poll converges either way; the immediate checks above are the discriminating ones.
    const auto polled = poll_and_validate(w.a, w.token);
    REQUIRE(polled.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*polled));
}

TEST_CASE("an MFA stamp that stalls across an Administrator unassign does not resurrect the "
          "elevation in the repopulated cache, and the proof is read from durable state (S10-D2)",
          "[auth][session_store][account_active][cache_epoch][pg][unassign_elevation]") {
    UnassignWorld w;
    // Declared BEFORE `parked`: see S10-D1 (the worker's by-reference write target must outlive
    // the join in ~ParkedWriter).
    auto outcome = AuthManager::MfaStampOutcome::kStoreError;
    ParkedWriter parked;
    parked.install(w.a, "mfa_stamp");
    w.a.suppress_session_generation_poll_for_test(); // a real poll would mask a resurrection
    parked.start([&] {
        outcome = w.a.stamp_session_mfa_proof(
            w.token, yuzu::server::LocalMfaProof{0, wall_ms_minus(std::chrono::seconds(5))});
    });

    REQUIRE(w.f.rbac.unassign_role_detailed("user", "s10c_x", "Administrator").has_value());
    {
        const auto s = w.a.validate_session(w.token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        REQUIRE_FALSE(yuzu::server::auth::is_elevated(*s));
    }

    parked.release_and_join();
    CHECK(outcome == AuthManager::MfaStampOutcome::kStamped);

    const auto s = w.a.validate_session(w.token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
    CHECK(yuzu::server::auth::effective_role(*s) != Role::admin);
    // The stamp's own effect is intact: the (durable) proof is on the served session.
    CHECK(s->mfa_verified_at != std::chrono::system_clock::time_point{});
}

TEST_CASE("elevate_session and the MFA stamp still show on the next validate, which re-reads "
          "durable state (S10-D3)",
          "[auth][session_store][account_active][pg][unassign_elevation]") {
    AcctFx f;
    auto& a = f.add();
    f.seed("s10d_y", Role::user);
    const auto token = a.create_local_session_for_test("s10d_y", Role::user, false);
    REQUIRE_FALSE(token.empty());
    {
        const auto s = a.validate_session(token, SessionTouch::kSlide); // warm the cache with the plain session
        REQUIRE(s.has_value());
        REQUIRE_FALSE(yuzu::server::auth::is_elevated(*s));
        REQUIRE(s->mfa_verified_at == std::chrono::system_clock::time_point{});
    }

    REQUIRE(a.stamp_session_mfa_proof(token, yuzu::server::LocalMfaProof{
                                                 0, wall_ms_minus(std::chrono::seconds(5))}) ==
            AuthManager::MfaStampOutcome::kStamped);
    {
        const auto s = a.validate_session(token, SessionTouch::kSlide);
        REQUIRE(s.has_value());
        CHECK(s->mfa_verified_at != std::chrono::system_clock::time_point{});
        CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
    }

    const auto until = a.elevate_session(token, std::chrono::seconds(300));
    REQUIRE(until.has_value());
    CHECK(*until > std::chrono::system_clock::now());
    const auto s = a.validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK(yuzu::server::auth::is_elevated(*s));
    CHECK(yuzu::server::auth::effective_role(*s) == Role::admin);
    CHECK(s->mfa_verified_at != std::chrono::system_clock::time_point{}); // the stamp survived
}

TEST_CASE("revoke_elevation drops the cached session, so a validation that read the elevated row "
          "before the clear cannot re-cache an elevated copy",
          "[auth][session_store][account_active][cache_epoch][pg][unassign_elevation]") {
    // elevate_session leaves the cache cold, so revoke_elevation finds no entry to zero. A
    // validator that read the still-elevated durable row and is parked before its cache insert
    // inserts only while the cache epoch is unchanged; zeroing in place never advances it, so
    // the elevated copy would be served from the cache until the next generation poll.
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto a = make_mgr(store);

    const auto token = a->create_local_session_for_test("alice", Role::user, true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a->elevate_session(token, std::chrono::seconds(300)).has_value()); // cache is cold
    warm_generation_view_then_suppress_poll(*a); // a real poll would mask the resurrection

    HeldValidation held;
    held.install(*a);
    // The cold validation reads the elevated durable row, then parks before the cache insert.
    held.start([&] { return a->validate_session(token, SessionTouch::kSlide); });

    const auto rev = a->revoke_elevation(token); // durable clear, then returns
    REQUIRE(rev.has_value());
    CHECK(*rev);

    // The held validation is concurrent with the revoke, so what it returns is not asserted.
    (void)held.release_and_join();

    const auto s = a->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
    CHECK(yuzu::server::auth::effective_role(*s) == Role::user);
}

TEST_CASE("revoke_user_elevations drops the user's cached sessions, so a validation in flight "
          "cannot re-cache an elevated copy (cold read and cache hit)",
          "[auth][session_store][account_active][cache_epoch][pg][unassign_elevation]") {
    // The eligibility revoke clears every durable elevation of a user, then the local cache. A
    // validator that copied an elevated session before the clear and is parked before its cache
    // insert writes that copy back whenever the cache epoch is unchanged: a cold validator
    // inserts what it read, and a cache HIT writes its copy back too. Zeroing the cached entries
    // in place never advances the epoch, so the elevated copy would be served until the next
    // generation poll. The poll is suppressed (after a warm-up, see the helper), so only the
    // epoch can protect the cache.
    YUZU_REQUIRE_PG_DB_TPL(db, sessacct_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    SessionStore store{pool};
    REQUIRE(store.is_open());
    auto a = make_mgr(store);

    const auto token = a->create_local_session_for_test("alice", Role::user, true);
    REQUIRE_FALSE(token.empty());
    REQUIRE(a->elevate_session(token, std::chrono::seconds(300)).has_value()); // cache is cold
    warm_generation_view_then_suppress_poll(*a);

    SECTION("a cold validator that read the elevated row") {
        // Nothing is cached for the token: the held validation reads the durable row itself.
    }
    SECTION("a validator that copied a cached HIT") {
        const auto warm = a->validate_session(token, SessionTouch::kSlide); // cold read: caches the elevated copy
        REQUIRE(warm.has_value());
        REQUIRE(yuzu::server::auth::is_elevated(*warm));
    }

    HeldValidation held;
    held.install(*a);
    held.start([&] { return a->validate_session(token, SessionTouch::kSlide); });

    const auto cleared = a->revoke_user_elevations("alice");
    REQUIRE(cleared.has_value());
    CHECK(*cleared == 1);

    // The held validation is concurrent with the revoke, so what it returns is not asserted.
    (void)held.release_and_join();

    const auto s = a->validate_session(token, SessionTouch::kSlide);
    REQUIRE(s.has_value());
    CHECK_FALSE(yuzu::server::auth::is_elevated(*s));
    CHECK(yuzu::server::auth::effective_role(*s) == Role::user);
}
