/**
 * test_rbac_assignment_chaos.cpp - Gate 5 chaos regressions for the SSO-principal role assignment
 * surface (DELETE .../assignments, PUT /api/v1/rbac/enforcement) and the last-Administrator guard
 * (`kAuthenticatableAdminGrantsFrom`: an Administrator grant on a principal with an ACTIVE
 * `auth.users` row).
 *
 * Every fault here is a direct SQL toggle on `auth.users.is_active` or an extra seeded row; no IdP
 * is involved. The concurrent cases drive REAL REST requests from two threads released together
 * by a spin barrier, each naming its OWN caller through the harness's `X-Yuzu-Test-Caller`
 * header. Catch2 assertions run on the main thread only: workers store their responses.
 *
 * Tests tagged [residual] pin CURRENT, documented behaviour of a structural limit (dead-but-active
 * SSO administrators are counted survivors; a grant outlives its identity row; an SSO-only
 * fleet cannot switch enforcement off). They are named so that a later structural fix flips them
 * on purpose, together with docs/user-manual/rbac.md.
 *
 * PG-gated through RbacRoleHarness: skips when YUZU_TEST_POSTGRES_DSN is unset.
 */

#include "pg/pg_exec.hpp"
#include "rbac_store.hpp"
#include "web_utils.hpp" // audit_token

#include "test_rbac_admin_surface_harness.hpp" // AuditRecord, RbacStoreOnAuthPool, RbacRoleHarness

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;
namespace auth = yuzu::server::auth;
namespace pg = yuzu::server::pg;

namespace {

const std::string kDOidc = "oidc:https://idp.example.test/realm#chaos-d";
const std::string kD1Oidc = "oidc:https://idp.example.test/realm#chaos-d1";
const std::string kD2Oidc = "oidc:https://idp.example.test/realm#chaos-d2";
const std::string kSSaml = "saml:https://idp.example.test/entity#chaos-s@example.test";
const std::string kLocalA = "chaos_a";
const std::string kLocalB = "chaos_b";

constexpr auto kNoSessionStore = SessionGenerationMode::kNoSessionStore;

// Joins its thread on scope exit so a failing REQUIRE never leaves a joinable thread behind
// (std::terminate). std::jthread is not available on every supported toolchain.
class ScopedJoin {
public:
    explicit ScopedJoin(std::thread t) : t_(std::move(t)) {}
    ScopedJoin(const ScopedJoin&) = delete;
    ScopedJoin& operator=(const ScopedJoin&) = delete;
    ~ScopedJoin() {
        if (t_.joinable())
            t_.join();
    }
    void join() {
        if (t_.joinable())
            t_.join();
    }

private:
    std::thread t_;
};

/// Runs `f0` and `f1` on two threads released together by a spin barrier, and returns when both
/// have finished. `f1_delay` holds `f1` back after the release, so a caller can sweep where
/// the second action lands inside the first. The functions must not touch Catch2 assertions.
void race(const std::function<void()>& f0, const std::function<void()>& f1,
          std::chrono::microseconds f1_delay = std::chrono::microseconds{0}) {
    // `go` is released by this thread once both workers exist, so a failed second thread
    // construction releases the first (it then runs and is joined) instead of leaving it spinning.
    std::atomic<bool> go{false};
    const auto body = [&go](const std::function<void()>& f, std::chrono::microseconds delay) {
        while (!go.load())
            std::this_thread::yield();
        if (delay.count() > 0)
            std::this_thread::sleep_for(delay);
        f();
    };
    ScopedJoin t0{std::thread([&] { body(f0, std::chrono::microseconds{0}); })};
    ScopedJoin t1{[&] {
        try {
            return std::thread([&] { body(f1, f1_delay); });
        } catch (...) {
            go.store(true);
            throw;
        }
    }()};
    go.store(true);
    t0.join();
    t1.join();
}

/// DELETE the Administrator grant of `target` as the named `caller`. A plain username uses the
/// path form, an SSO id the `?principal_id=` query form (as the routes require).
std::unique_ptr<httplib::Response> unassign_as(RbacRoleHarness& h, const std::string& caller,
                                               const std::string& target,
                                               const std::string& role = "Administrator") {
    const std::unordered_map<std::string, std::string> headers{{"X-Yuzu-Test-Caller", caller}};
    const bool plain = target.find(':') == std::string::npos;
    const std::string path =
        plain ? "/api/v1/rbac/roles/" + role + "/assignments/" + target
              : "/api/v1/rbac/roles/" + role + "/assignments?principal_id=" +
                    RbacRoleHarness::percent_encode(target);
    return h.sink.dispatch("DELETE", path, {}, "application/json", headers);
}

/// Direct SQL toggle of `auth.users.is_active`: the fault injection. Returns false on failure
/// (callable from a worker thread; the caller asserts).
bool raw_set_active(RbacRoleHarness& h, const std::string& username, bool active) {
    auto lease = h.auth_db.pool().acquire();
    if (!lease)
        return false;
    auto r = pg::exec_params(lease.get(), "UPDATE auth.users SET is_active = $1 WHERE username = $2",
                             std::vector<std::string>{active ? "t" : "f", username});
    return r.ok();
}

/// The population the last-Administrator guard counts, read with an independent query: every
/// Administrator grant on a principal with an ACTIVE `auth.users` row. -1 on a query failure.
int counted_admins(RbacRoleHarness& h) {
    auto lease = h.auth_db.pool().acquire();
    if (!lease)
        return -1;
    auto r = pg::exec_params(lease.get(),
                             "SELECT count(*) FROM rbac_store.principal_roles pr "
                             "JOIN auth.users u ON u.username = pr.principal_id "
                             "WHERE pr.role_name = 'Administrator' AND pr.principal_type = 'user' "
                             "AND u.is_active",
                             std::vector<std::string>{});
    if (!r.ok() || PQntuples(r.get()) != 1)
        return -1;
    return std::atoi(PQgetvalue(r.get(), 0, 0));
}

bool holds_admin(RbacRoleHarness& h, const std::string& principal) {
    for (const auto& pr : h.rbac->get_principal_roles("user", principal))
        if (pr.role_name == "Administrator")
            return true;
    return false;
}

void grant_admin(RbacRoleHarness& h, const std::string& principal) {
    REQUIRE(h.rbac->assign_role({"user", principal, "Administrator"}).has_value());
}

/// Creates (or, on a later iteration, finds) the active local account `name` and grants it
/// Administrator. `upsert_user` refuses an existing name, so a repeat only re-activates the row.
void seed_local_admin(RbacRoleHarness& h, const std::string& name) {
    (void)h.auth_db->upsert_user(name, "hash", "salt", auth::Role::user);
    REQUIRE(raw_set_active(h, name, true));
    grant_admin(h, name);
}

/// Rows `rbac.role.unassigned` / success that removed a grant, from the audit log.
int removal_rows(const RbacRoleHarness& h) {
    return static_cast<int>(std::count_if(h.audit_log.begin(), h.audit_log.end(), [](const auto& a) {
        return a.action == "rbac.role.unassigned" && a.result == "success" &&
               a.detail.find("removed=true") != std::string::npos;
    }));
}

const AuditRecord* find_audit(const RbacRoleHarness& h, const std::string& action,
                              const std::string& result) {
    for (const auto& a : h.audit_log)
        if (a.action == action && a.result == result)
            return &a;
    return nullptr;
}

std::vector<std::tuple<std::string, std::string, std::string>> grant_snapshot(RbacRoleHarness& h) {
    auto all = h.rbac->list_all_principal_roles_checked();
    REQUIRE(all.has_value());
    std::vector<std::tuple<std::string, std::string, std::string>> out;
    for (const auto& r : *all)
        out.emplace_back(r.principal_type, r.principal_id, r.role_name);
    std::sort(out.begin(), out.end());
    return out;
}

constexpr int kIterations = 5;
constexpr int kSweepIterations = 40;

/// The two statuses of a mutual-removal race, as `<status of A removing B, status of B removing A>`.
struct MutualRace {
    std::unique_ptr<httplib::Response> a_removes_b;
    std::unique_ptr<httplib::Response> b_removes_a;
};

MutualRace race_mutual_removal(RbacRoleHarness& h) {
    MutualRace m;
    race([&] { m.a_removes_b = unassign_as(h, kLocalA, kLocalB); },
         [&] { m.b_removes_a = unassign_as(h, kLocalB, kLocalA); });
    return m;
}

/// Number of other sessions in THIS database blocked on a heavyweight lock. -1 on a query failure.
/// Runs on `conn`, which must not be one of the waiting sessions. The only lock the test holds is
/// the Administrator grant row's, and the only statements that wait on it are the guard's lock
/// queries (the second one queues on the first's tuple lock), so two waiters means both removals
/// are inside the guard. The sessions' query text and state are NOT used: pg_stat_activity reads a
/// backend's fields non-atomically, so a waiter can briefly show its previous statement.
int guard_waiters(PGconn* conn) {
    // The poll runs on the lock holder's connection, INSIDE its open transaction, and Postgres
    // reads pg_stat_activity once per transaction and serves that snapshot to every later read in
    // it. Without discarding it, a first poll that ran before either worker reached the lock
    // (common on a loaded host) answered 0 for the whole 5 s window: neither park was seen, both
    // workers hit their lock_timeout, and the race read as lost.
    if (!pg::exec_params(conn, "SELECT pg_stat_clear_snapshot()", std::vector<std::string>{}).ok())
        return -1;
    auto r = pg::exec_params(conn,
                             "SELECT count(*) FROM pg_stat_activity "
                             "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                             "AND wait_event_type = 'Lock'",
                             std::vector<std::string>{});
    if (!r.ok() || PQntuples(r.get()) != 1)
        return -1;
    return std::atoi(PQgetvalue(r.get(), 0, 0));
}

/// The deterministic mutual-removal race. The test connection takes the row lock on `kLocalA`'s
/// Administrator grant, which is the first row the guard's ordered lock query reaches, so BOTH
/// removals pass the caller gate (a plain read, never blocked by a row lock) and then park inside
/// the guard. Only when `parked` reports both waiting is the lock released, so the loser is decided
/// by the guard and never by the caller gate. A guard that took no such lock would never park, and
/// `parked` would stay false: the test fails instead of passing by luck. Every wait is bounded
/// (the guard's own lock_timeout is 2000 ms per waiter, counted from its arrival at the lock).
struct ParkedRace {
    MutualRace m;
    bool locked = false; ///< the test connection took the row lock
    bool parked = false; ///< both removals were seen waiting inside the guard
};

ParkedRace race_mutual_removal_parked(RbacRoleHarness& h) {
    ParkedRace out;
    // Warm the request path with both callers at once (an unassign of a role nobody holds removes
    // nothing). A cold pool opens its second connection slowly enough to eat the bounded park
    // window below on the first race of a test.
    race([&] { (void)unassign_as(h, kLocalA, kLocalA, "Viewer"); },
         [&] { (void)unassign_as(h, kLocalB, kLocalA, "Viewer"); });
    // A DEDICATED connection, not a pool lease: the harness pool holds four connections and the
    // two removals need theirs, so a leased holder starves the second request until the bounded
    // wait runs out.
    pg::PgConn holder{PQconnectdb(h.auth_db.dsn().c_str())};
    if (!holder || PQstatus(holder.get()) != CONNECTION_OK)
        return out;
    PGconn* c = holder.get();
    const auto begin = pg::exec_params(c, "BEGIN", std::vector<std::string>{});
    if (!begin.ok())
        return out;
    const auto lock = pg::exec_params(
        c,
        "SELECT 1 FROM rbac_store.principal_roles WHERE principal_type = 'user' AND "
        "principal_id = $1 AND role_name = 'Administrator' FOR UPDATE",
        std::vector<std::string>{kLocalA});
    out.locked = lock.ok() && PQntuples(lock.get()) == 1;
    // Workers store their responses only (no assertions off the main thread).
    ScopedJoin t0{std::thread([&] { out.m.a_removes_b = unassign_as(h, kLocalA, kLocalB); })};
    ScopedJoin t1{[&] {
        try {
            return std::thread([&] { out.m.b_removes_a = unassign_as(h, kLocalB, kLocalA); });
        } catch (...) {
            // Release the lock so the first worker can finish and be joined, then rethrow.
            (void)pg::exec_params(c, "ROLLBACK", std::vector<std::string>{});
            throw;
        }
    }()};
    // The lock is released on EVERY exit from the poll, including an exception, so a worker is
    // never left parked behind a lock this thread still holds.
    try {
        if (out.locked) {
            // The guard's 2 s lock_timeout starts per waiter when it ARRIVES at the lock, not when
            // this test starts polling, so the 5 s bound covers a slow poll start, not a second
            // worker that arrives more than 2 s after the first (the first would time out and
            // `parked` would stay false, a visible CHECK failure). The poll stops at the first
            // sample that sees both parked, so the extra time is paid only by a run that fails.
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            while (std::chrono::steady_clock::now() < deadline) {
                // At least two: a stray lock waiter elsewhere in the database must not make a
                // genuine park read as a miss. The 409 assertions still prove the guard decided.
                if (guard_waiters(c) >= 2) {
                    out.parked = true;
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{5});
            }
        }
    } catch (...) {
        (void)pg::exec_params(c, "ROLLBACK", std::vector<std::string>{});
        throw;
    }
    (void)pg::exec_params(c, "ROLLBACK", std::vector<std::string>{});
    t0.join();
    t1.join();
    return out;
}

/// What the deterministic race must show, asserted on the main thread: both removals were inside
/// the guard together, exactly one committed, and the other was refused BY THE GUARD (409), never
/// by the caller gate (403) or a fault.
void check_guard_decided_the_race(RbacRoleHarness& h, const ParkedRace& pr) {
    REQUIRE(pr.locked);
    CHECK(pr.parked);
    REQUIRE(pr.m.a_removes_b);
    REQUIRE(pr.m.b_removes_a);
    const int sa = pr.m.a_removes_b->status;
    const int sb = pr.m.b_removes_a->status;
    CHECK(((sa == 200) + (sb == 200)) == 1);
    const auto& loser = sa == 200 ? *pr.m.b_removes_a : *pr.m.a_removes_b;
    CHECK(loser.status == 409);
    CHECK(loser.body.find("zero administrators") != std::string::npos);
    CHECK(holds_admin(h, kLocalA) != holds_admin(h, kLocalB));
    CHECK(counted_admins(h) == 1);
    CHECK(removal_rows(h) == 1);
    CHECK(find_audit(h, "rbac.role.unassigned", "denied") != nullptr);
}

} // namespace

// CH-1(a): two local administrators remove each other at the same instant and no SSO
// administrator exists. Exactly one removal commits; the other is refused (by the last-
// Administrator guard once the first commits, or by the caller gate when the first already took
// the caller's own grant). The fleet never reaches zero.
TEST_CASE("rbac assignment chaos CH-1a: two local administrators removing each other concurrently, no SSO "
          "administrator: exactly one removal commits, the other is refused, never a 5xx",
          "[pg][rest][rbac][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);

        auto m = race_mutual_removal(h);
        REQUIRE(m.a_removes_b);
        REQUIRE(m.b_removes_a);
        const int sa = m.a_removes_b->status;
        const int sb = m.b_removes_a->status;
        CHECK(sa < 500);
        CHECK(sb < 500);
        CHECK(((sa == 200) + (sb == 200)) == 1);
        const auto& loser = sa == 200 ? *m.b_removes_a : *m.a_removes_b;
        CHECK((loser.status == 409 || loser.status == 403));
        if (loser.status == 409)
            CHECK(loser.body.find("zero administrators") != std::string::npos);

        CHECK(holds_admin(h, kLocalA) != holds_admin(h, kLocalB));
        CHECK(counted_admins(h) == 1);
        CHECK(removal_rows(h) == 1);
    }
}

// CH-1(a), deterministic form. The race above can be decided by the caller gate (the loser's own
// grant is already gone, 403), so which interleaving ran is left to timing. Here both removals are
// held inside the guard until both are waiting, so the only thing that can refuse the loser is the
// last-Administrator guard (409), and a guard without its row lock never parks them at all.
TEST_CASE("rbac assignment chaos CH-1a (parked): both mutual removals wait inside the guard "
          "together, then "
          "exactly one commits and the other is refused by the guard with 409",
          "[pg][rest][rbac][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);
        check_guard_decided_the_race(h, race_mutual_removal_parked(h));
    }
}

// CH-1(b), deterministic form: an ACTIVE provisioned SSO administrator D is the caller and
// removes both local administrators at the same instant. D is a counted survivor in every
// interleaving, so both removals commit.
TEST_CASE("rbac assignment chaos CH-1b [residual]: with an active SSO administrator D present, both local "
          "administrators can be removed concurrently, leaving D alone (D is counted whatever its "
          "IdP state)",
          "[pg][rest][rbac][a2][chaos][residual]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_sso_caller_admin(kDOidc);
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);

        std::unique_ptr<httplib::Response> ra, rb;
        race([&] { ra = unassign_as(h, kDOidc, kLocalA); },
             [&] { rb = unassign_as(h, kDOidc, kLocalB); });
        REQUIRE(ra);
        REQUIRE(rb);
        CHECK(ra->status == 200);
        CHECK(rb->status == 200);
        CHECK_FALSE(holds_admin(h, kLocalA));
        CHECK_FALSE(holds_admin(h, kLocalB));
        CHECK(holds_admin(h, kDOidc));
        CHECK(counted_admins(h) == 1);
        CHECK(removal_rows(h) == 2);
    }
}

// CH-1(b), mutual-kill form: A and B each remove the other with D present. Whether both
// commit depends on whether the second caller's own gate still sees its grant, so the
// assertion is the invariant that cannot vary: D is never refused as a survivor (no 409), no
// 5xx or deadlock, and every 200 has exactly one removal audit row and one fewer grant.
TEST_CASE("rbac assignment chaos CH-1b [residual]: local administrators removing each other with an active SSO "
          "administrator present are never refused by the guard and never 5xx",
          "[pg][rest][rbac][a2][chaos][residual]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    REQUIRE(h.seed_sso_row(kDOidc));
    grant_admin(h, kDOidc);
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);

        auto m = race_mutual_removal(h);
        REQUIRE(m.a_removes_b);
        REQUIRE(m.b_removes_a);
        for (const auto* r : {m.a_removes_b.get(), m.b_removes_a.get()})
            CHECK((r->status == 200 || r->status == 403)); // never 409 (D counts), never 5xx
        const int ok = (m.a_removes_b->status == 200) + (m.b_removes_a->status == 200);
        CHECK(removal_rows(h) == ok);
        CHECK((holds_admin(h, kLocalA) + holds_admin(h, kLocalB)) == 2 - ok);
        CHECK(holds_admin(h, kDOidc));
        CHECK(counted_admins(h) == 3 - ok);
    }
}

// CH-1(c): D's row was deactivated (a deprovisioned account). D is no longer counted, so the
// race behaves exactly like CH-1(a): exactly one removal commits.
TEST_CASE("rbac assignment chaos CH-1c: with the SSO administrator's row inactive the mutual removal race behaves "
          "as with no SSO administrator at all",
          "[pg][rest][rbac][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    REQUIRE(h.seed_sso_row(kDOidc));
    grant_admin(h, kDOidc);
    REQUIRE(raw_set_active(h, kDOidc, false));
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);

        auto m = race_mutual_removal(h);
        REQUIRE(m.a_removes_b);
        REQUIRE(m.b_removes_a);
        const int sa = m.a_removes_b->status;
        const int sb = m.b_removes_a->status;
        CHECK(sa < 500);
        CHECK(sb < 500);
        CHECK(((sa == 200) + (sb == 200)) == 1);
        const auto& loser = sa == 200 ? *m.b_removes_a : *m.a_removes_b;
        CHECK((loser.status == 409 || loser.status == 403));
        CHECK(holds_admin(h, kLocalA) != holds_admin(h, kLocalB));
        CHECK(holds_admin(h, kDOidc)); // the inactive grant is neither removed nor counted
        CHECK(counted_admins(h) == 1);
        CHECK(removal_rows(h) == 1);
    }
}

// CH-1(c), deterministic form: as CH-1(a) (parked), with an inactive third SSO administrator row
// present. The inactive grant is not counted and is not locked, so the guard decides exactly as it
// does with no SSO administrator.
TEST_CASE(
    "rbac assignment chaos CH-1c (parked): with the SSO administrator's row inactive both mutual "
    "removals wait inside the guard together and the guard refuses exactly one",
    "[pg][rest][rbac][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    REQUIRE(h.seed_sso_row(kDOidc));
    grant_admin(h, kDOidc);
    REQUIRE(raw_set_active(h, kDOidc, false));
    for (int i = 0; i < kIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);
        check_guard_decided_the_race(h, race_mutual_removal_parked(h));
        CHECK(holds_admin(h, kDOidc)); // the inactive grant is neither removed nor counted
    }
}

// CH-6, guarded path: the surviving administrator L is deactivated through the product's guarded
// soft delete while L, as the caller, removes the other administrator A. The deactivation guard
// and the unassign guard lock the same grant rows in the same order, so in either order the
// counted population never reaches zero and nothing deadlocks. (L is a LOCAL account: the
// guarded soft delete validates a local username and so cannot name an SSO id, which is why
// the SSO variant below has to use raw SQL.)
TEST_CASE("rbac assignment chaos CH-6: the surviving administrator deactivated (guarded soft delete) racing its "
          "own removal of the other administrator never leaves zero counted administrators, no "
          "deadlock, no 5xx",
          "[pg][rest][rbac][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    REQUIRE(h.rbac->set_rbac_enabled(true).has_value());
    // The deactivation is much faster than the REST unassign, so it is held back by a growing
    // delay (0 to 4 ms) to land at every point of the unassign, not only before it.
    for (int i = 0; i < kSweepIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        seed_local_admin(h, kLocalA);
        seed_local_admin(h, kLocalB);

        std::unique_ptr<httplib::Response> unassign;
        AccountDeactivationResult deact;
        race([&] { unassign = unassign_as(h, kLocalB, kLocalA); },
             [&] { deact = h.rbac->deactivate_account(kLocalB, kNoSessionStore); },
             std::chrono::microseconds{i * 100});
        REQUIRE(unassign);
        CHECK((unassign->status == 200 || unassign->status == 403 || unassign->status == 409));
        CHECK((deact.kind == AccountDeactivationResult::Kind::kDeactivated ||
               deact.kind == AccountDeactivationResult::Kind::kLastAdministratorRefused));
        CHECK(deact.err.empty());
        CHECK(counted_admins(h) >= 1);
        if (deact.kind == AccountDeactivationResult::Kind::kDeactivated)
            CHECK(holds_admin(h, kLocalA)); // B is gone, so A must have survived the unassign
    }
}

// CH-6, raw SQL: the same race with a bare `UPDATE auth.users SET is_active = FALSE`, which no
// product path performs and which takes no lock the unassign guard waits on. The unassign
// guard documents that it never locks `auth.users` (rbac_admin_authority_owner.cpp, #4966), so
// this variant asserts only what must hold regardless of the interleaving: every answer is a
// closed one (no 5xx, no deadlock, no lock timeout), and a refused unassign removed nothing.
TEST_CASE("rbac assignment chaos CH-6 [residual]: a raw deactivation of D racing D's removal of the last local "
          "administrator never 5xx or deadlocks; a refused removal changes nothing",
          "[pg][rest][rbac][a2][chaos][residual]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_sso_caller_admin(kDOidc);
    // The bare UPDATE is far faster than the unassign, so it is held back by a growing delay
    // (0 to 4 ms) to land at every point of the unassign, not only before its caller gate.
    for (int i = 0; i < kSweepIterations; ++i) {
        INFO("iteration " << i);
        h.audit_log.clear();
        REQUIRE(raw_set_active(h, kDOidc, true));
        seed_local_admin(h, kLocalA);

        std::unique_ptr<httplib::Response> unassign;
        bool toggled = false;
        race([&] { unassign = unassign_as(h, kDOidc, kLocalA); },
             [&] { toggled = raw_set_active(h, kDOidc, false); },
             std::chrono::microseconds{i * 100});
        REQUIRE(unassign);
        REQUIRE(toggled);
        CHECK((unassign->status == 200 || unassign->status == 403 || unassign->status == 409));
        if (unassign->status != 200)
            CHECK(holds_admin(h, kLocalA));
    }
    // Zero counted administrators is reachable here only because the toggle bypasses every guard,
    // and a toggle landing AFTER the unassign commits is indistinguishable from one landing
    // inside it, so zero counted administrators is neither asserted nor forbidden here.
    SUCCEED();
}

// CH-5: with RBAC OFF, Administrator is pre-staged on four principals; enabling enforcement
// activates exactly the counted ones.
TEST_CASE("rbac assignment chaos CH-5: enabling enforcement counts only grants on an active row, rewrites no "
          "grant, and audits the transition",
          "[pg][rest][rbac][a1][a2][chaos]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_caller_admin(/*rbac_on=*/false); // session_user "admin": local role admin, RBAC off
    grant_admin(h, h.session_user);          // the caller's own grant, the enable survivor test

    REQUIRE(h.seed_sso_row(kD1Oidc)); // active
    REQUIRE(h.seed_sso_row(kD2Oidc));
    REQUIRE(raw_set_active(h, kD2Oidc, false)); // deprovisioned: inactive row
    // kSSaml never has a row.
    for (const auto& id : {kD1Oidc, kD2Oidc, kSSaml}) {
        auto res = h.assign_rest(
            "Administrator", nlohmann::json{{"principal_type", "user"}, {"principal_id", id}}.dump());
        REQUIRE(res);
        INFO(id << " -> " << res->body);
        CHECK(res->status == 201);
    }
    REQUIRE_FALSE(h.rbac->is_rbac_enabled());
    const auto before = grant_snapshot(h);
    REQUIRE(before.size() == 4);
    h.audit_log.clear();

    auto flip = h.set_enforcement_rest(true);
    REQUIRE(flip);
    INFO(flip->body);
    REQUIRE(flip->status == 200);
    const auto body = nlohmann::json::parse(flip->body);
    CHECK(body["data"]["changed"] == true);
    CHECK(body["data"]["previous_enabled"] == false);
    CHECK(body["data"]["enabled"] == true);
    // The caller and the ACTIVE oidc row: never the inactive row, never the SAML id.
    CHECK(body["data"]["post_transition_administrators"] == 2);
    CHECK(counted_admins(h) == 2);
    CHECK(h.rbac->is_rbac_enabled());

    CHECK(grant_snapshot(h) == before); // no grant rewritten

    const auto* row = find_audit(h, "rbac.enforcement_changed", "success");
    REQUIRE(row != nullptr);
    CHECK(row->target_id == "rbac_enabled");
    CHECK(row->detail.find("enabled=true") != std::string::npos);
    CHECK(row->detail.find("previous=false") != std::string::npos);
    CHECK(row->detail.find("changed=true") != std::string::npos);
    CHECK(row->detail.find("post_transition_administrators=2") != std::string::npos);
}

TEST_CASE("rbac assignment chaos CH-5 negative: enabling enforcement is refused, never silently applied, when the "
          "caller is not a counted survivor, even though other counted administrators exist",
          "[pg][rest][rbac][a1][a2][chaos]") {
    SECTION("the caller's own account was deactivated first") {
        RbacRoleHarness h;
        h.use_real_sessions();
        h.make_caller_admin(/*rbac_on=*/false);
        grant_admin(h, h.session_user);
        REQUIRE(h.seed_sso_row(kD1Oidc));
        grant_admin(h, kD1Oidc);
        REQUIRE(raw_set_active(h, h.session_user, false));
        const auto before = grant_snapshot(h);
        h.audit_log.clear();

        auto flip = h.set_enforcement_rest(true);
        REQUIRE(flip);
        INFO(flip->body);
        CHECK(flip->status == 403); // the outer gate: no active local administrator account
        CHECK_FALSE(h.rbac->is_rbac_enabled());
        CHECK(grant_snapshot(h) == before);
        CHECK(find_audit(h, "rbac.enforcement_changed", "success") == nullptr);
        CHECK(find_audit(h, "rbac.enforcement_changed", "denied") != nullptr);
    }
    SECTION("a local administrator with no grant of its own, beside a counted SSO administrator") {
        RbacRoleHarness h;
        h.use_real_sessions();
        h.make_caller_admin(/*rbac_on=*/false); // local role admin, deliberately NO grant
        REQUIRE(h.seed_sso_row(kD1Oidc));
        grant_admin(h, kD1Oidc);
        h.audit_log.clear();

        auto flip = h.set_enforcement_rest(true);
        REQUIRE(flip);
        INFO(flip->body);
        CHECK(flip->status == 409);
        const auto body = nlohmann::json::parse(flip->body);
        CHECK(body["error"]["message"].get<std::string>() ==
              "refused: enabling RBAC enforcement would leave the caller with no fleet-wide "
              "Administrator grant; assign yourself Administrator first");
        CHECK_FALSE(h.rbac->is_rbac_enabled());
        const auto* row = find_audit(h, "rbac.enforcement_changed", "denied");
        REQUIRE(row != nullptr);
        CHECK(row->detail.rfind("guard: refused: enabling RBAC enforcement", 0) == 0);
        CHECK(find_audit(h, "rbac.enforcement_changed", "success") == nullptr);
    }
}

// CH-2: after the local administrators are gone, the only administrator is an SSO one. Its
// source-regime authority is fine, but the DISABLE destination check needs an active LOCAL
// account holding the admin role, which D is not. The refusal is the documented closed 409.
TEST_CASE("rbac assignment chaos CH-2 [residual]: with only an SSO administrator left, switching enforcement off is "
          "refused 409 (destination survivor), not a 5xx",
          "[pg][rest][rbac][a1][a2][chaos][residual]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_sso_caller_admin(kDOidc);
    seed_local_admin(h, kLocalA);
    seed_local_admin(h, kLocalB);

    // The CH-1(b) end state, reached sequentially: D removes both local administrators.
    for (const auto& who : {kLocalA, kLocalB}) {
        auto res = h.unassign_rest("Administrator", who);
        REQUIRE(res);
        REQUIRE(res->status == 200);
    }
    REQUIRE(counted_admins(h) == 1);
    REQUIRE(h.rbac->is_rbac_enabled());
    h.audit_log.clear();

    auto off = h.set_enforcement_rest(false);
    REQUIRE(off);
    INFO(off->body);
    CHECK(off->status == 409);
    const auto body = nlohmann::json::parse(off->body);
    CHECK(body["error"]["message"].get<std::string>() ==
          "refused: disabling RBAC enforcement would leave the caller without the local admin "
          "role that is the only durable administrator authority while enforcement is off");
    CHECK(body["error"]["remediation"].get<std::string>().find(
              "only a local account holding the admin role can disable enforcement") !=
          std::string::npos);
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(h.rbac->is_rbac_enabled()); // still on
    const auto* row = find_audit(h, "rbac.enforcement_changed", "denied");
    REQUIRE(row != nullptr);
    CHECK(row->target_id == "rbac_enabled");
    CHECK(row->detail.rfind("guard: refused: disabling RBAC enforcement", 0) == 0);
    CHECK(find_audit(h, "rbac.enforcement_changed", "success") == nullptr);
}

// CH-3: a grant is keyed on the principal id, not on the account row. It survives the row going
// inactive (listed, uncounted) and counts again the moment a row with the same id is active,
// without any new assignment.
TEST_CASE("rbac assignment chaos CH-3 [residual]: an Administrator grant outlives its identity row, is uncounted "
          "while the row is inactive, and counts again on reactivation with no new assignment",
          "[pg][rest][rbac][a2][chaos][residual]") {
    RbacRoleHarness h;
    h.use_real_sessions();
    h.make_caller_admin(/*rbac_on=*/false); // caller "admin": local role admin, no grant needed
    seed_local_admin(h, kLocalA);           // the other counted administrator
    REQUIRE(h.seed_sso_row(kDOidc));
    {
        auto res = h.assign_rest(
            "Administrator",
            nlohmann::json{{"principal_type", "user"}, {"principal_id", kDOidc}}.dump());
        REQUIRE(res);
        REQUIRE(res->status == 201);
    }
    REQUIRE(counted_admins(h) == 2);

    REQUIRE(raw_set_active(h, kDOidc, false)); // deprovisioned: the identity row goes inactive

    // Still listed by the grant-table read.
    {
        auto list = h.list_assignments_rest();
        REQUIRE(list);
        REQUIRE(list->status == 200);
        const auto j = nlohmann::json::parse(list->body);
        bool listed = false;
        for (const auto& e : j["data"])
            if (e["principal_id"] == kDOidc && e["role_name"] == "Administrator")
                listed = true;
        CHECK(listed);
    }
    // Not counted: removing the other administrator is now refused as the last one.
    CHECK(counted_admins(h) == 1);
    {
        auto refused = h.unassign_rest("Administrator", kLocalA);
        REQUIRE(refused);
        CHECK(refused->status == 409);
        CHECK(refused->body.find("zero administrators") != std::string::npos);
        CHECK(holds_admin(h, kLocalA));
    }

    // The row is reactivated by direct SQL (no sign-in or product path does it): counted again, with NO new assignment.
    h.audit_log.clear();
    REQUIRE(raw_set_active(h, kDOidc, true));
    CHECK(counted_admins(h) == 2);
    CHECK(h.rbac->get_principal_roles("user", kDOidc).size() == 1);
    {
        auto ok = h.unassign_rest("Administrator", kLocalA);
        REQUIRE(ok);
        CHECK(ok->status == 200);
        CHECK_FALSE(holds_admin(h, kLocalA));
        CHECK(holds_admin(h, kDOidc));
    }
    CHECK(find_audit(h, "rbac.role.assigned", "success") == nullptr); // nothing re-assigned
}
