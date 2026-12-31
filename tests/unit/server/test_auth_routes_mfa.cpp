/**
 * test_auth_routes_mfa.cpp — Route-level coverage for the MFA login flow
 * added by PR1 of the TOTP MFA ladder (SOC 2 CC6.6).
 *
 * Closes the quality-engineer Gate 3 SHOULD-FIX that PR1 deferred. The
 * internal governance pipeline missed Hermes Agent's CRITICAL finding
 * (`/login/mfa` was unreachable behind the pre-routing auth gate at
 * `server.cpp:2393`) because the review never exercised the wire path
 * end-to-end. Hermes hit it within 30 seconds of live `curl` probing.
 * This file is the regression net for that class of bug — every
 * MFA-related handler is dispatched through a real `TestRouteSink` so a
 * future contributor narrowing the exemption list or breaking the
 * pending-token contract trips a test instead of shipping.
 *
 * Pattern: same as `test_settings_routes_users.cpp` — register AuthRoutes
 * against an in-process TestRouteSink, dispatch synthesized requests,
 * assert on response status / cookie / body and on the audit chain via
 * the real AuditStore.
 *
 * Why in-process and not a real `httplib::Server`: the prior fixture
 * pattern spun up a listening server behind a `std::thread` acceptor,
 * which crashes under TSan with no TSan report (#438).
 */

#include "rbac_store.hpp"
#include "auth_routes.hpp"
#include "pbkdf2_budget.hpp"
#include "password_policy.hpp" // kMaxPasswordBytes
#include "client_key_http.hpp" // admit_rate_limit (#8307)
#include "device_cookie.hpp"
#include "test_pbkdf2_budget_fill.hpp"
#include "test_joining_thread.hpp"
#include "../../../server/core/src/auth_db_sql_helpers.hpp"

#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "test_analytics_pg_helper.hpp" // AnalyticsEventStorePg — ADR-0049 PG port
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg — PR 4.1 PG port
#include "audit_store.hpp"
#include "credential_change_owner.hpp"
#include "mfa_factor_state.hpp" // judge_local_mfa_binding: is the stored proof bound (#6079)
#include "session_store.hpp"
#include "pg/pg_pool.hpp"
#include "test_approver_route_fixture.hpp" // the real approval routes behind the real approver gate
#include "test_route_sink.hpp"
#include "../test_log_capture.hpp" // F20: LogCapture / stray_control_bytes
#include "../../../server/core/src/totp.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_forced_csprng_failure.hpp"
#include "test_pg_fault_triggers.hpp"
#include "source_scan.hpp"
#include "../../../server/core/src/mfa_entropy_signal.hpp"
#include "pg/pg_raii.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/server.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <future>
#include <map>
#include <fstream>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

using yuzu::server::auth::SessionTouch;

namespace fs = std::filesystem;
using namespace yuzu::server;

namespace {

// AuditStore migrated to Postgres (ADR-0006) — the harness below clones this
// pre-migrated template instead of opening a SQLite path. Self-contained
// (mirrors yuzu::test::AuthDbPg, already embedded in the harness): SKIPs the
// enclosing TEST_CASE when YUZU_TEST_POSTGRES_DSN is unset (via auth_db's own
// ctor, constructed first), FAILs when set but broken.
yuzu::test::PgTestTemplate auth_routes_mfa_audit_tpl{"mfaaudit", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::AuditStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("mfaaudit template: store failed to migrate");
}};

/// RAII temp-dir guard. Must be the first member so the directory is
/// cleaned up even when a later REQUIRE in the harness constructor
/// throws.
struct TmpDirGuard {
    fs::path path;
    explicit TmpDirGuard(fs::path p) : path(std::move(p)) { fs::create_directories(path); }
    ~TmpDirGuard() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TmpDirGuard(const TmpDirGuard&) = delete;
    TmpDirGuard& operator=(const TmpDirGuard&) = delete;
};

/// Harness that wires AuthRoutes against an in-process TestRouteSink,
/// seeds an admin and a regular user, and exposes Get/Post helpers.
///
/// `auth_mgr` has AuthDB attached so the MFA accessors (`mfa_status`,
/// `mfa_init_enrollment`, `mfa_verify_login_code`, etc.) work. AuthDB
/// is constructed with `cleanup_interval_secs=0` to skip the background
/// reaper jthread (per PR #1199's macOS-arm64 SIGSEGV fix).
// The source a request with no peer address resolves to, so a strike placed here is one the
// route sees from the test sink.
inline const std::string kTestSource{yuzu::server::client_key::kUnattributed};

inline auto pw_reserve(yuzu::server::AuthDB& db, const std::string& user, int threshold, int window) {
    return db.reserve_password_attempt(user, kTestSource, {threshold, 100, window});
}
// Either tier holds a password lock.
inline bool pw_locked(yuzu::server::AuthDB& db, const std::string& user) {
    auto st = db.lockout_status(user);
    return st && (st->locked || !st->locked_sources.empty());
}
inline auto pw_refund(yuzu::server::AuthDB& db, const std::string& user, int count, int threshold) {
    return db.refund_password_attempt(user, kTestSource, count, {threshold, 100, 900});
}

struct AuthRoutesHarness {
    TmpDirGuard tmp;
    Config cfg{};
    yuzu::test::AuthDbPg auth_db;
    // #4966: the last-Administrator guard AuthManager::remove_user/update_role now require (fail
    // closed without it), built on the same pool: the production composition.
    std::unique_ptr<yuzu::server::RbacStore> rbac_guard;
    // The durable session store on the same pool: the production shape, and what the #6079 proof
    // binding needs (the carried generation and instant are stored and read back through it).
    // Declared before auth_mgr, which borrows it.
    std::unique_ptr<SessionStore> sessions;
    // #6995: the registry the MFA counters land in. Declared BEFORE auth_mgr, which holds a raw
    // pointer to it, so it is destroyed after.
    yuzu::MetricsRegistry metrics;
    // Declared AFTER auth_db and rbac_guard on purpose: it borrows both, so it must be destroyed
    // first (members are destroyed in reverse order of declaration).
    auth::AuthManager auth_mgr{};
    // ApiTokenStore ported to Postgres (PR 4.1) — SKIPs the current TEST_CASE
    // when YUZU_TEST_POSTGRES_DSN is unset, FAILs when set but broken.
    // api_tokens removed (PR 4.1 review #3): this fixture never calls a token
    // store method, and AuthRoutes null-guards the pointer, so it gets nullptr
    // below — embedding the PG fixture only made every case skip without a DSN.
    // AuditStore ported to Postgres (ADR-0006): a template-cloned ephemeral
    // database + pool, mirroring auth_db's own self-contained skip/fail
    // posture above (auth_db constructs first, so an unset DSN never reaches
    // this member at all).
    std::optional<yuzu::test::PostgresTestDb> audit_db;
    std::optional<yuzu::server::pg::PgPool> audit_pool;
    std::unique_ptr<AuditStore> audit_store;
    // AnalyticsEventStore ported to Postgres (ADR-0049) — own ephemeral
    // clone, matching audit_store's pattern above.
    yuzu::test::AnalyticsEventStorePg analytics_store;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider; // empty
    std::unique_ptr<AuthRoutes> auth_routes;

    yuzu::server::test::TestRouteSink sink;

    AuthRoutesHarness() : tmp(yuzu::test::unique_temp_path("auth-routes-mfa-")) {
        cfg.auth_config_path = tmp.path / "auth.cfg";
        // The pending-token TTL is left at its production default. A tight one used to live
        // here so the expiry case could avoid sleeping minutes, but it applied to EVERY case:
        // each one spends real time between "/login" (which mints the token) and the follow-up
        // POST on Postgres round trips and PBKDF2, and on a sanitizer leg that outlasted the
        // 2 s TTL, so the token was reaped and the follow-up got a 401 "pending token invalid or
        // expired" instead of the outcome under test (#5538, the "mfa.enroll.race" case's 401 vs
        // 409). The one case that tests expiry shortens it itself.
        cfg.https_enabled = false; // no Secure cookie suffix

        auth_mgr.load_config(cfg.auth_config_path);
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("admin", "adminpassword1", auth::Role::admin));
        REQUIRE(auth_mgr.upsert_user("alice", "alicepassword1", auth::Role::user));
        // Mirror users into AuthDB so verify_password's "still active in
        // AuthDB" check succeeds (auth.cpp:443).
        auto salt = auth::AuthManager::random_bytes(16);
        auto salt_hex = auth::AuthManager::bytes_to_hex(salt);
        REQUIRE(auth_db
                    ->upsert_user("admin", auth::AuthManager::pbkdf2_sha256("adminpassword1", salt,
                                                                             100'000),
                                  salt_hex, auth::Role::admin)
                    .has_value());
        salt = auth::AuthManager::random_bytes(16);
        salt_hex = auth::AuthManager::bytes_to_hex(salt);
        REQUIRE(auth_db
                    ->upsert_user("alice", auth::AuthManager::pbkdf2_sha256("alicepassword1", salt,
                                                                             100'000),
                                  salt_hex, auth::Role::user)
                    .has_value());

        // Connect AuthDB to AuthManager so mfa_status / verify_password
        // / create_local_session can find each other.
        auth_mgr.set_auth_db(auth_db.get());
        rbac_guard = std::make_unique<yuzu::server::RbacStore>(auth_db.pool());
        REQUIRE(rbac_guard->is_open());
        auth_mgr.set_rbac_store(rbac_guard.get());
        sessions = std::make_unique<SessionStore>(auth_db.pool());
        REQUIRE(sessions->is_open());
        auth_mgr.set_session_store(sessions.get());
        // A second active admin: cases that demote/remove an admin test the write path, not the
        // last-Administrator refusal (that has its own cases).
        REQUIRE(auth_db->upsert_user("spare_admin", "hash", "salt", auth::Role::admin).has_value());

        // Force AuthManager's in-memory users_ to use the DB-side salt
        // by re-loading "admin"/"alice" through upsert_user (which
        // stores its own salt). We rebuild AuthManager's view with
        // PBKDF2-matching salts so `verify_password` succeeds end-to-end.
        // (This is a quirk of the dual-store layout: AuthManager keeps
        // the in-memory users_ map for verify; AuthDB is the persisted
        // mirror used by mfa_* and the post-soft-delete is_active gate.)
        // The simplest fix is to use the same password through
        // AuthManager and AuthDB.
        // No-op here — auth_mgr.upsert_user already hashed with its own
        // salt and wrote the in-memory entry. AuthDB's row is for the
        // is_active check only.

        audit_db.emplace(auth_routes_mfa_audit_tpl);
        INFO("[AuthRoutesHarness] audit db status (blank == ok): " << audit_db->error());
        REQUIRE(audit_db->available());
        audit_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = audit_db->dsn(), .size = 4});
        audit_store = std::make_unique<AuditStore>(*audit_pool);

        auth_routes = std::make_unique<AuthRoutes>(
            cfg, auth_mgr,
            /*rbac_store=*/nullptr, /*api_token_store=*/nullptr, audit_store.get(),
            /*mgmt_group_store=*/nullptr, /*tag_store=*/nullptr, analytics_store.get(), oidc_mu,
            oidc_provider);
        auth_routes->register_routes(sink);
    }

    /// Compute a TOTP code for the given base32 secret at a counter
    /// `offset` steps from now. Default `offset=1` puts the code one
    /// step in the future, safely past the `mfa_last_counter` floor
    /// that mfa_verify_enrollment wrote during enroll_mfa() — without
    /// this, enrollment-verify and the immediately-following /login/mfa
    /// land in the same 30 s window and the login code is rejected as
    /// replay. verify_window accepts ±1 step skew so counter+1 still
    /// lands within the acceptance window for both N=E and N=E+1.
    std::string totp_at(const std::string& secret_b32, int offset = 1) {
        auto bytes = mfa::base32_decode(secret_b32);
        REQUIRE(bytes.has_value());
        std::string raw(reinterpret_cast<const char*>(bytes->data()), bytes->size());
        auto counter = mfa::current_counter(std::chrono::system_clock::now()) + offset;
        return mfa::generate(raw, counter);
    }

    /// Enroll `username` (defaults to admin) in MFA. Returns the base32
    /// secret so the test can compute fresh TOTP codes against it.
    std::string enroll_mfa(const std::string& username = "admin") {
        auto init = auth_db->mfa_init_enrollment(username, "Yuzu", std::nullopt);
        REQUIRE(init.has_value());
        auto code = totp_at(init->secret_base32, 0);
        REQUIRE(auth_db->mfa_verify_enrollment(username, code, std::nullopt).has_value());
        return init->secret_base32;
    }

    /// #5342 Gate 8: an administrative password reset through the ONE writer
    /// (`CredentialChangeOwner`), built on the AuthDB's own pool with that
    /// pool's session_store + audit_store schemas (the production one-pool
    /// shape; this harness's own audit_store lives on a separate database).
    void admin_reset(const std::string& username, const std::string& new_password) {
        SessionStore ss{auth_db.pool()};
        REQUIRE(ss.is_open());
        AuditStore as{auth_db.pool()};
        REQUIRE(as.is_open());
        CredentialChangeOwner owner{auth_db.pool(), &as};
        auth_mgr.set_credential_change_owner(&owner);
        CredentialChangeRequest r;
        r.kind = CredentialChangeRequest::Kind::kAdminReset;
        r.username = username;
        const auto salt = auth::AuthManager::random_bytes(16);
        r.new_salt_hex = auth::AuthManager::bytes_to_hex(salt);
        r.new_hash_hex = auth::AuthManager::pbkdf2_sha256(new_password, salt, 100'000);
        r.audit_template.principal = "root";
        r.audit_template.target_type = "User";
        r.audit_template.target_id = username;
        const auto outcome = auth_mgr.commit_password_change(r);
        auth_mgr.set_credential_change_owner(nullptr);
        REQUIRE(outcome.result == CredentialChangeResult::kOk);
    }

    /// Count audit rows that match action + principal.
    int count_audits(const std::string& action, const std::string& principal = {}) {
        AuditQuery q;
        q.action = action;
        if (!principal.empty())
            q.principal = principal;
        auto res = audit_store->query(q);
        REQUIRE(res.has_value());
        return static_cast<int>(res->size());
    }
};

/// Build a form-encoded body from `key=value` pairs.
std::string form(std::initializer_list<std::pair<std::string, std::string>> kv) {
    std::string out;
    bool first = true;
    for (const auto& [k, v] : kv) {
        if (!first)
            out += "&";
        first = false;
        out += k + "=" + v;
    }
    return out;
}

/// Corrupt `username`'s stored `mfa_totp_secret` envelope in place with
/// garbage bytes that cannot possibly decrypt (wrong length + no valid GCM
/// tag) — simulates tamper / a wrong-KEK-version blob without needing a
/// second KEK. Mirrors test_auth_db_pg.cpp's `corrupt_secret`. Used to
/// prove the Section 3 architect-BLOCK fix (SecretUnavailable -> 503/deny,
/// never a fall-through to a password-only or MFA-satisfied session) through
/// the auth_routes HTTP layer, not just the store layer.
void corrupt_secret(const std::string& dsn, const std::string& username) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    const char* values[] = {username.c_str()};
    yuzu::server::pg::PgResult res{PQexecParams(
        conn.get(),
        "UPDATE auth.users SET mfa_totp_secret = decode('deadbeefcafebabe0011223344','hex') "
        "WHERE username = $1",
        1, nullptr, values, nullptr, nullptr, 0)};
    REQUIRE(res.ok());
}

} // namespace

/// `auth.users.mfa_enrolled_at` as epoch milliseconds, read from the column (0 = not enrolled).
static std::int64_t enrolled_ms(yuzu::test::AuthDbPg& auth_db, const std::string& user) {
    auto lease = auth_db.pool().acquire();
    REQUIRE(lease);
    auto r = yuzu::server::pg::exec_params(
        lease.get(),
        "SELECT COALESCE((extract(epoch from mfa_enrolled_at)*1000)::bigint, 0) "
        "FROM auth.users WHERE username = $1",
        std::vector<std::string>{user});
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(r.get()) == 1);
    return std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10);
}

TEST_CASE("POST /login no-MFA success returns 200 + session cookie + auth.login audit",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto res = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body == R"({"status":"ok"})");
    auto cookie = res->get_header_value("Set-Cookie");
    CHECK(cookie.find("yuzu_session=") != std::string::npos);
    CHECK(h.count_audits("auth.login", "admin") >= 1);
    // 202 path was NOT taken — no mfa.login.required row.
    CHECK(h.count_audits("mfa.login.required", "admin") == 0);
}

TEST_CASE("POST /login bad password returns 401 + auth.login_failed audit",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto res = h.sink.Post("/login", form({{"username", "admin"}, {"password", "wrong"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(res->body.find(R"("code":401)") != std::string::npos);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("auth.login_failed") >= 1);
}

TEST_CASE("POST /login MFA-enrolled returns 202 + mfa_pending_token, no cookie",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    auto res = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(res->body.find(R"("status":"mfa_required")") != std::string::npos);
    CHECK(res->body.find(R"("mfa_pending_token")") != std::string::npos);
    CHECK(nlohmann::json::parse(res->body).at("expires_in").get<int>() ==
          h.cfg.mfa_login_pending_secs);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("mfa.login.required", "admin") >= 1);
    // Crucially, auth.login is NOT emitted yet — only the .required
    // verb. The terminal auth.login lands on the /login/mfa success
    // path.
    CHECK(h.count_audits("auth.login", "admin") == 0);
}

// ── Section 6: architect-BLOCK fail-closed proof, through auth_routes ──────
//
// ★ SECURITY: an ENROLLED user whose MFA secret is unreadable/undecryptable
// (SecretUnavailable) must NEVER fall through to a password-only session —
// the store-layer contract (test_auth_db_pg.cpp) proves `mfa_status`/
// `mfa_verify_login_code` surface `SecretUnavailable` distinctly; THIS test
// proves the auth_routes consumer honours it end-to-end: /login returns
// 503 (not 200, not 202-then-bypass) and mints NO session cookie.
TEST_CASE("POST /login for an ENROLLED user with an unreadable MFA secret fails CLOSED "
         "(503, no session) — architect-BLOCK proof",
         "[pg][mfa][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    corrupt_secret(h.auth_db.dsn(), "admin");

    auto res = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    // Fail-closed 503 — NEVER 200 (password-only session) and NEVER a 202
    // MFA challenge that could be sidestepped; no session cookie either way.
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(res->body.find(R"("code":503)") != std::string::npos);
    // #2396: the fail-closed 503 now carries an honest, machine-readable
    // backoff hint — a Retry-After header AND a retry_after_ms body field — so
    // a client/LB backs off instead of hammering a degraded store. (The
    // reason-labelled yuzu_auth_read_degrade_total counter is exercised at the
    // store layer + server metric wiring; since #6995 this harness does wire a
    // MetricsRegistry, and the enrolment-path counters are asserted at the end of
    // this file.)
    CHECK(res->get_header_value("Retry-After") == "2");
    CHECK(res->body.find(R"("retry_after_ms":2000)") != std::string::npos);
    // No session was minted on ANY path — the terminal auth.login row never
    // fires for this login attempt.
    CHECK(h.count_audits("auth.login", "admin") == 0);
    // A distinct, honest audit row records the store failure (never
    // conflated with "not enrolled" or "wrong password").
    CHECK(h.count_audits("mfa.status.unavailable", "admin") >= 1);
}

// ── is_store_unavailable / WriteFailed proof (governance hardening round) ──
//
// ★ SECURITY: fix #1's `is_store_unavailable` (auth_db.hpp) folds
// `AuthDBError::WriteFailed` into the same store-outage predicate as
// `SecretUnavailable`/`QueryFailed` — `mfa_verify_login_code`'s own
// replay-protection write (persisting `mfa_last_counter`) surfaces a PG
// write failure as `WriteFailed`, not `SecretUnavailable`/`QueryFailed`.
// Before the fix that outage fell through to a uniform 401 "wrong code" —
// burning one of the account's limited MFA attempts against a transient
// outage — instead of the intended fail-closed 503.
//
// Fault injection: a BEFORE UPDATE trigger on auth.users that always raises,
// so the UPDATE mfa_verify_login_code issues fails deterministically while
// the SELECT `load_mfa_row` issues beforehand is completely unaffected (pool
// exhaustion was rejected here — the read and write leases are sequential,
// not concurrent, on one request thread, so starving the pool can't target
// the write without also starving the read and getting a spurious 401 from
// an entirely different, untested code path). The TOTP code presented is
// the GENUINE current code (would otherwise verify successfully), so a 401
// here can only be explained by the outage being mishandled as "wrong
// code" — this test locks in that it is NOT.
TEST_CASE("POST /login/mfa returns 503 (not 401) when the mfa_last_counter write fails",
         "[pg][mfa][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    auto secret_b32 = h.enroll_mfa("admin");

    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto pending_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending_end = body.find('"', pending_start);
    auto pending = body.substr(pending_start, pending_end - pending_start);
    REQUIRE(pending.size() == 64);

    auto code = h.totp_at(secret_b32);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult fn{PQexec(
            conn.get(),
            "CREATE OR REPLACE FUNCTION test_block_users_update() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'test-induced write failure'; END; $$ LANGUAGE plpgsql")};
        REQUIRE(fn.ok());
        yuzu::server::pg::PgResult trg{PQexec(
            conn.get(), "CREATE TRIGGER test_block_users_update_trg BEFORE UPDATE ON auth.users "
                       "FOR EACH ROW EXECUTE FUNCTION test_block_users_update()")};
        REQUIRE(trg.ok());
    }

    auto step2 = h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");

    REQUIRE(step2);
    CHECK(step2->status == 503); // NOT 401 "wrong code" — locks in fix #1
    CHECK(step2->get_header_value("Set-Cookie").empty());
    CHECK(step2->body.find(R"("code":503)") != std::string::npos);
    // No session was minted and no attempt was burned as "wrong code" —
    // the terminal auth.login/mfa.login.verified rows never fire.
    CHECK(h.count_audits("auth.login", "admin") == 0);
    CHECK(h.count_audits("mfa.login.verified", "admin") == 0);
}

TEST_CASE("POST /login/mfa with valid TOTP mints session and emits dual audit (mfa.login.verified "
          "+ auth.login)",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto secret_b32 = h.enroll_mfa("admin");
    // First leg: /login → 202 + pending token
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto pending_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending_end = body.find('"', pending_start);
    auto pending = body.substr(pending_start, pending_end - pending_start);
    REQUIRE(pending.size() == 64);

    auto code = h.totp_at(secret_b32);
    auto step2 = h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 200);
    CHECK(step2->get_header_value("Set-Cookie").find("yuzu_session=") != std::string::npos);
    // Dual audit emission per the Gate 4 architect S2 fix.
    CHECK(h.count_audits("mfa.login.verified", "admin") >= 1);
    CHECK(h.count_audits("auth.login", "admin") >= 1);
}

// #4107 Gate 8 (security-guardian + authdb): the AuthManager-level tests for
// post_mint_role_recheck (test_auth.cpp) only exercise authenticate() and a
// direct create_local_session() call with a hand-supplied stale role - not
// the actual fixed code, the 3 token.empty() deny blocks in auth_routes.cpp.
// This drives the real gap through the real wire path with NO test hook:
// the pending entry's role is captured by verify_password() at step 1 and
// held unread until create_local_session() at step 2, a genuine two-request
// window (unlike plain /login's single-request authenticate()/verify_
// password() call, which has no such gap to reproduce without a hook) - a
// real demote landing in that window is exactly the #4107 scenario.
TEST_CASE("POST /login/mfa denies the mint (401, no cookie, honest audit) when the account "
          "is demoted between the pending /login and the TOTP verify - the real wire-path "
          "reproduction of the #4107 route-layer gap (Gate 8 coverage, no test hook needed)",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto secret_b32 = h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto pending_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending_end = body.find('"', pending_start);
    auto pending = body.substr(pending_start, pending_end - pending_start);
    REQUIRE(pending.size() == 64);
    auto code = h.totp_at(secret_b32);

    // The pending entry captured role=admin at step 1. Demote strictly
    // between the two requests - update_role() writes AuthDB durably
    // before this call returns (auth.cpp), so create_local_session()'s
    // post_mint_role_recheck is guaranteed to observe "user", not "admin".
    REQUIRE(h.auth_mgr.update_role("admin", auth::Role::user));

    auto step2 = h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    // The TOTP code itself was genuinely correct and consumed - proves the
    // fix (auth_routes.cpp's token.empty() check) denies the MINT, not the
    // code verification; the false "auth.login ok" this used to produce is
    // gone, replaced by an honest failure row that doesn't overclaim which
    // of create_local_session's two internal causes fired.
    CHECK(h.count_audits("mfa.login.verified", "admin") >= 1);
    CHECK(h.count_audits("auth.login", "admin") >= 1); // the new failure row, never a false "ok"
    AuditQuery q;
    q.action = "auth.login";
    q.principal = "admin";
    auto res = h.audit_store->query(q);
    REQUIRE(res.has_value());
    bool found_failure_row = false;
    for (const auto& row : *res) {
        // cpp-expert Gate 8 NICE: the count_audits check above only proves a
        // row exists, not that it isn't a false "ok" sitting alongside a
        // failure row - assert directly on every row's result here instead.
        CHECK(row.result != "ok");
        if (row.result == "failure") {
            found_failure_row = true;
            CHECK(row.detail.find("session_mint_failed") != std::string::npos);
            CHECK(row.detail.find("post_mint_recheck=true") == std::string::npos);
        }
    }
    CHECK(found_failure_row);
}

TEST_CASE("POST /login/mfa with valid recovery code emits mfa.recovery_code.used + auth.login",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    // Pull a freshly minted recovery code by regenerating (init's reveal
    // is consumed inside enroll_mfa via mfa_verify_enrollment which
    // returned them, but we discarded the return — regenerate gives a
    // clean batch we own).
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());
    REQUIRE_FALSE(codes->empty());
    auto recovery = codes->front();

    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    auto step2 =
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", recovery}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 200);
    CHECK(step2->get_header_value("Set-Cookie").find("yuzu_session=") != std::string::npos);
    CHECK(h.count_audits("mfa.recovery_code.used", "admin") >= 1);
    CHECK(h.count_audits("auth.login", "admin") >= 1);
    // The recovery-code branch must NOT also emit mfa.login.verified —
    // that verb belongs to the TOTP branch (otherwise the count of
    // "TOTP logins" is double-attributed).
    CHECK(h.count_audits("mfa.login.verified", "admin") == 0);
}

// security-guardian Gate 8 SHOULD (1b4d041ff review): the audit-row-
// suppression regression this fix round closed (Finding 3 - a burned
// recovery code's TRUE audit row was silently dropped alongside the old
// false "auth.login ok") lived specifically in this recovery-code branch,
// but the route-level test added for that fix round only exercised the
// TOTP arm. This covers the recovery-code arm directly: the code is a
// genuine one-time credential, irreversibly consumed in AuthDB regardless
// of the later mint outcome, so its audit row must survive a denied mint.
TEST_CASE("POST /login/mfa recovery-code path still audits mfa.recovery_code.used "
          "(a burned one-time credential) even when the mint is denied by a "
          "demote landing before the verify completes",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());
    REQUIRE_FALSE(codes->empty());
    auto recovery = codes->front();

    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    REQUIRE(h.auth_mgr.update_role("admin", auth::Role::user));

    auto step2 =
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", recovery}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    // The recovery code was genuinely consumed - its TRUE audit row must
    // survive the denied mint, unlike before this fix round. Exact count
    // (security-guardian Gate 8 NICE) - nothing else in this fixture emits
    // this action, so == 1 also catches a future duplicate-emission bug.
    CHECK(h.count_audits("mfa.recovery_code.used", "admin") == 1);
    AuditQuery rq;
    rq.action = "auth.login";
    rq.principal = "admin";
    auto rres = h.audit_store->query(rq);
    REQUIRE(rres.has_value());
    bool found_failure_row = false;
    for (const auto& row : *rres) {
        CHECK(row.result != "ok");
        if (row.result == "failure")
            found_failure_row = true;
    }
    CHECK(found_failure_row);
}

TEST_CASE("POST /login/mfa with invalid pending token returns 401 + audit",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto res = h.sink.Post(
        "/login/mfa",
        form({{"mfa_pending_token", std::string(64, 'a')}, {"code", "123456"}}),
        "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 401);
    // Field-level, not exact-body: the A4 envelope (#1552 sweep) now stamps
    // a fresh per-request `correlation_id`, so the anti-enumeration
    // `message`/`code` pair stays uniform while the body as a whole
    // legitimately varies request to request.
    auto body = nlohmann::json::parse(res->body);
    CHECK(body["error"]["code"] == 401);
    CHECK(body["error"]["message"] == "Invalid verification code");
    CHECK(body["error"].contains("correlation_id"));
    CHECK(h.count_audits("mfa.login.failed") >= 1);
}

TEST_CASE("POST /login/mfa attempts cap erases pending after 5 failures",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    // First 5 attempts return 401 but the token survives (attempts
    // counter increments).
    for (int i = 0; i < 5; ++i) {
        auto r = h.sink.Post("/login/mfa",
                             form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    // 6th attempt: same token, would have been valid TOTP — but the
    // entry is gone after the 5th failure, so it returns the "pending
    // invalid" branch (same 401 body, indistinguishable on the wire).
    auto r6 = h.sink.Post("/login/mfa",
                          form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(r6);
    CHECK(r6->status == 401);
    // Audit detail distinguishes attempts-exhausted from per-attempt
    // failures.
    AuditQuery q;
    q.action = "mfa.login.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw_exhausted = false;
    for (const auto& r : *rows) {
        if (r.detail.find("attempts exhausted") != std::string::npos) {
            saw_exhausted = true;
            break;
        }
    }
    CHECK(saw_exhausted);
}

TEST_CASE("POST /login/mfa strict shape gate routes non-6-digit to recovery path",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());

    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    // "12345A" is 6 chars but contains a non-digit → routed to recovery.
    // No matching recovery code → 401, detail says "recovery code
    // rejected" (NOT "totp code rejected").
    auto r = h.sink.Post("/login/mfa",
                         form({{"mfa_pending_token", pending}, {"code", "12345A"}}),
                         "application/x-www-form-urlencoded");
    REQUIRE(r);
    CHECK(r->status == 401);

    AuditQuery q;
    q.action = "mfa.login.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw_recovery = false;
    for (const auto& r : *rows) {
        if (r.detail.find("recovery") != std::string::npos) {
            saw_recovery = true;
            break;
        }
    }
    CHECK(saw_recovery);
}

TEST_CASE("POST /login/mfa pending token expires after TTL", "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_login_pending_secs = 2; // read at /login time, so set before the token is minted
    h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    // Move the pending challenge's deadline 3000 ms into the past (past the 2 s TTL set
    // at the top of this case) instead of sleeping. reap_mfa_pending_locked fires on
    // the next access via /login/mfa.
    h.auth_routes->expire_mfa_pending_for_test(pending, std::chrono::milliseconds(3000));

    auto r = h.sink.Post("/login/mfa",
                         form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                         "application/x-www-form-urlencoded");
    REQUIRE(r);
    CHECK(r->status == 401);
    AuditQuery q;
    q.action = "mfa.login.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw_expired = false;
    for (const auto& r : *rows) {
        if (r.detail.find("expired") != std::string::npos) {
            saw_expired = true;
            break;
        }
    }
    CHECK(saw_expired);
}

// ── /login/mfa/stepup tests (PR2) ─────────────────────────────────────────

namespace {

/// Helper: full PR1 login dance (password → 202 → TOTP → 200) and return
/// the session cookie value so step-up tests can authenticate. Drives the
/// real routes end-to-end so any future change that breaks the cookie
/// shape or the dual-audit trips a test in `[mfa][stepup]` as well as
/// `[mfa][routes][auth_routes]`.
std::string login_with_mfa(AuthRoutesHarness& h, const std::string& username,
                           const std::string& password, const std::string& secret_b32) {
    auto step1 =
        h.sink.Post("/login", form({{"username", username}, {"password", password}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1);
    REQUIRE(step1->status == 202);
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    auto code = h.totp_at(secret_b32, 1);
    auto step2 = h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    REQUIRE(step2->status == 200);
    auto cookie_hdr = step2->get_header_value("Set-Cookie");
    auto eq = cookie_hdr.find("yuzu_session=");
    REQUIRE(eq != std::string::npos);
    auto sc = cookie_hdr.find(';', eq);
    return cookie_hdr.substr(eq, sc == std::string::npos ? cookie_hdr.size() - eq : sc - eq);
}

} // namespace

TEST_CASE(
    "POST /login/mfa/stepup with valid fresh TOTP succeeds and emits mfa.step_up.passed",
    "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);

    // verify_window is ±1 step (PR1) and login_with_mfa consumed counter+1,
    // so the next code we could verify in this 30 s window is counter+2 —
    // which is OUT of window. Without sleeping 30 s, the only way to test
    // a TOTP-path step-up success deterministically is to disable + re-
    // enroll, which resets `mfa_last_counter` to 0. The session cookie
    // remains valid because the session row is keyed by token, not by the
    // user's MFA state.
    REQUIRE(h.auth_db->mfa_disable("admin").has_value());
    auto fresh_secret = h.enroll_mfa("admin");
    auto stepup_code = h.totp_at(fresh_secret, 1);

    auto res = h.sink.dispatch("POST", "/login/mfa/stepup",
                               form({{"code", stepup_code}}),
                               "application/x-www-form-urlencoded",
                               {{"Cookie", cookie}});
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find(R"("status":"ok")") != std::string::npos);
    CHECK(h.count_audits("mfa.step_up.passed", "admin") >= 1);
    CHECK(h.count_audits("mfa.step_up.failed") == 0);
}

TEST_CASE(
    "POST /login/mfa/stepup with a recovery code succeeds and emits mfa.step_up.passed",
    "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());
    REQUIRE_FALSE(codes->empty());
    auto recovery = codes->front();

    auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);

    auto res = h.sink.dispatch("POST", "/login/mfa/stepup",
                               form({{"code", recovery}}),
                               "application/x-www-form-urlencoded",
                               {{"Cookie", cookie}});
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.count_audits("mfa.step_up.passed", "admin") >= 1);
    // Recovery codes are single-use — second attempt must fail.
    auto res2 = h.sink.dispatch("POST", "/login/mfa/stepup",
                                form({{"code", recovery}}),
                                "application/x-www-form-urlencoded",
                                {{"Cookie", cookie}});
    REQUIRE(res2);
    CHECK(res2->status == 401);
    CHECK(h.count_audits("mfa.step_up.failed", "admin") >= 1);
}

TEST_CASE("POST /login/mfa/stepup without a session returns 401 (require_auth gate)",
          "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    h.enroll_mfa("admin");
    auto res = h.sink.Post("/login/mfa/stepup", form({{"code", "123456"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 401);
    // No session → no principal → no mfa.step_up audit at all.
    CHECK(h.count_audits("mfa.step_up.passed") == 0);
    CHECK(h.count_audits("mfa.step_up.failed") == 0);
}

TEST_CASE("POST /login/mfa/stepup with empty code body returns 400 + audit",
          "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);

    auto res = h.sink.dispatch("POST", "/login/mfa/stepup", "",
                               "application/x-www-form-urlencoded",
                               {{"Cookie", cookie}});
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(h.count_audits("mfa.step_up.failed", "admin") >= 1);
}

TEST_CASE("POST /login/mfa/stepup with wrong TOTP returns 401 + mfa.step_up.failed",
          "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);

    auto res = h.sink.dispatch("POST", "/login/mfa/stepup",
                               form({{"code", "000000"}}),
                               "application/x-www-form-urlencoded",
                               {{"Cookie", cookie}});
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(res->body.find("MFA step-up failed") != std::string::npos);

    AuditQuery q;
    q.action = "mfa.step_up.failed";
    q.principal = "admin";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE_FALSE(rows->empty());
    bool saw_totp_reject = false;
    for (const auto& r : *rows) {
        if (r.detail.find("totp code rejected") != std::string::npos) {
            saw_totp_reject = true;
            break;
        }
    }
    CHECK(saw_totp_reject);
}

TEST_CASE("POST /login/mfa/stepup from a SAML session returns the 400 'no step-up this release' "
          "text and audits mfa.step_up.failed",
          "[pg][mfa][stepup][routes]") {
    AuthRoutesHarness h;
    // A SAML session has no local `users` row and no MFA attestation in this release, so the
    // route refuses it with its OWN 400 text (not the chokepoint's 403 wording) before any code
    // is looked at. Pinned because the operator-facing remedy ("re-authenticating does not
    // help") is the whole point of the message.
    const auto token = h.auth_mgr.create_saml_session("saml.user@example.com",
                                                      "https://idp.example.com/metadata");
    REQUIRE_FALSE(token.empty());
    const auto session = h.auth_mgr.validate_session(token, SessionTouch::kSlide);
    REQUIRE(session.has_value());
    REQUIRE(session->auth_source == "saml");

    auto res = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", "123456"}}),
                               "application/x-www-form-urlencoded",
                               {{"Cookie", "yuzu_session=" + token}});
    REQUIRE(res);
    CHECK(res->status == 400);
    CHECK(res->body.find("SAML sessions cannot satisfy step-up in this release; "
                         "re-authenticating does not help") != std::string::npos);
    CHECK(h.count_audits("mfa.step_up.passed") == 0);

    AuditQuery q;
    q.action = "mfa.step_up.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].detail.find("saml session cannot local step up (no mfa this release)") !=
          std::string::npos);
    CHECK((*rows)[0].detail.find("(auth_source=saml)") != std::string::npos);
}

// ── /login/mfa/enroll + enforcement bootstrap tests (PR3) ─────────────────

TEST_CASE("POST /login load-sheds with 503 when the pending-token map is at capacity (H-2)",
          "[pg][mfa][routes][auth_routes]") {
    // Hermes H-2 / governance qe-B: the pending-map cap is exercised via the
    // test-only seam (the production 50k is impractical to fill). The login
    // challenge and enrollment issuance sites share byte-identical cap logic
    // (consistency-auditor verified), so the challenge path covers both.
    AuthRoutesHarness h;
    h.auth_routes->set_mfa_pending_cap_for_test(2);
    h.enroll_mfa("admin");
    for (int i = 0; i < 2; ++i) {
        auto r = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 202); // fills the map to the cap
    }
    auto shed = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                            "application/x-www-form-urlencoded");
    REQUIRE(shed);
    CHECK(shed->status == 503);
    CHECK(shed->body.find("too many pending authentications") != std::string::npos);
    CHECK(shed->get_header_value("Set-Cookie").empty());
}

TEST_CASE("POST /login under mfa_enforcement=required: un-enrolled user gets 202 enrollment "
          "challenge, no cookie",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required"; // cfg_ is held by reference
    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(res->body.find(R"("status":"mfa_enrollment_required")") != std::string::npos);
    CHECK(res->body.find(R"("otpauth_uri")") != std::string::npos);
    CHECK(res->body.find(R"("secret_base32")") != std::string::npos);
    // The server-rendered QR SVG rides along in the 202 body (#1232 wiring).
    CHECK(res->body.find(R"("qr_svg":"<svg)") != std::string::npos);
    // No session is minted until the operator confirms the first code.
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("mfa.enroll.required", "alice") >= 1);
    CHECK(h.count_audits("auth.login", "alice") == 0);
}

TEST_CASE("POST /login/mfa/enroll completes enforced enrollment: 200 + cookie + recovery codes",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    h.cfg.auth_lockout_threshold = 5;
    h.sink.peer_addr = "198.51.100.8";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    auto code = h.totp_at(secret, 0);
    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 200);
    CHECK(step2->get_header_value("Set-Cookie").find("yuzu_session=") != std::string::npos);
    {
        // The enrolment's session mint recognises the source.
        yuzu::server::pg::PgConn c{PQconnectdb(h.auth_db.dsn().c_str())};
        yuzu::server::pg::PgResult r{
            PQexec(c.get(), "SELECT source FROM auth.login_source_attempts "
                            "WHERE known_at IS NOT NULL")};
        REQUIRE(r.ok());
        REQUIRE(PQntuples(r.get()) == 1);
        CHECK(std::string(PQgetvalue(r.get(), 0, 0)) == "198.51.100.8");
    }
    auto rbody = nlohmann::json::parse(step2->body);
    CHECK(rbody.at("status") == "ok");
    REQUIRE(rbody.contains("recovery_codes"));
    CHECK(rbody.at("recovery_codes").size() == 10);
    CHECK(h.count_audits("mfa.enroll.verified", "alice") >= 1);
    CHECK(h.count_audits("mfa.recovery_codes.generated", "alice") >= 1);
    CHECK(h.count_audits("auth.login", "alice") >= 1);
    // The user is now genuinely enrolled.
    auto status = h.auth_db->mfa_status("alice");
    REQUIRE(status.has_value());
    CHECK(status->enrolled);
}

// security-guardian Gate 8 SHOULD (1b4d041ff review): same coverage gap as
// the recovery-code test above, for the enrollment-verify branch, where
// Finding 3's regression also lived (mfa.enroll.verified /
// mfa.recovery_codes.generated rows describe a TOTP-secret confirmation and
// a recovery-code generation already durably committed in AuthDB - both
// must survive a denied mint, and the codes' one-time VALUE must still be
// withheld).
TEST_CASE("POST /login/mfa/enroll still audits mfa.enroll.verified + "
          "mfa.recovery_codes.generated (already-committed enrollment) even when the mint "
          "is denied by a demote landing before the verify completes, and withholds the "
          "recovery codes themselves",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    REQUIRE(h.auth_mgr.update_role("alice", auth::Role::admin));
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    REQUIRE(h.auth_mgr.update_role("alice", auth::Role::user));

    auto code = h.totp_at(secret, 0);
    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    // The one-time recovery-codes VALUE reveal stays withheld on deny -
    // only the fact that enrollment/codes were generated is unconditional.
    // Field-level, not exact-body (#1552 sweep): the handler's kFailureBody
    // is now `detail::a4_error`-backed, so the body carries a fresh
    // per-request `correlation_id` the old literal didn't - code/message are
    // still asserted exactly, which is the substantive claim this test
    // makes (see the sibling fix in this file for the same reasoning:
    // "POST /login/mfa with invalid pending token returns 401 + audit").
    auto step2_json = nlohmann::json::parse(step2->body);
    CHECK(step2_json["error"]["code"] == 401);
    CHECK(step2_json["error"]["message"] == "Invalid verification code");
    CHECK(step2_json["error"].contains("correlation_id"));
    // Exact counts (security-guardian Gate 8 NICE) - nothing else in this
    // fixture emits these actions, so == 1 also catches a future
    // duplicate-emission bug.
    CHECK(h.count_audits("mfa.enroll.verified", "alice") == 1);
    CHECK(h.count_audits("mfa.recovery_codes.generated", "alice") == 1);
    AuditQuery eq;
    eq.action = "auth.login";
    eq.principal = "alice";
    auto eres = h.audit_store->query(eq);
    REQUIRE(eres.has_value());
    bool found_failure_row = false;
    for (const auto& row : *eres) {
        CHECK(row.result != "ok");
        if (row.result == "failure")
            found_failure_row = true;
    }
    CHECK(found_failure_row);
    // The account really is enrolled now, regardless of the denied login.
    auto status = h.auth_db->mfa_status("alice");
    REQUIRE(status.has_value());
    CHECK(status->enrolled);
}

TEST_CASE("POST /login/mfa/enroll for an already-enrolled account audits mfa.enroll.race, "
          "not a rejected code (#3777)",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // A concurrent verify can enrol the account between this pending token's
    // mint and its verify — mfa_verify_enrollment then returns
    // MfaAlreadyEnrolled. That benign race must be audited distinctly
    // (CC7.2), never as a rejected code or a store outage, and must not mint a
    // session. Simulate the concurrent winner by enrolling alice out-of-band.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    h.enroll_mfa("alice"); // the concurrent winner enrols the account

    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 0)}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 409); // distinct benign outcome — not 401 "wrong code", not 503
    CHECK(step2->body.find("already enrolled") != std::string::npos);
    CHECK(step2->get_header_value("Set-Cookie").empty()); // no session minted
    // Audited as a race, NOT mislabelled as a rejected-code attempt or an outage.
    CHECK(h.count_audits("mfa.enroll.race", "alice") >= 1);
    CHECK(h.count_audits("mfa.enroll.failed", "alice") == 0);
}

TEST_CASE("POST /login/mfa/enroll answers 409 and audits mfa.enroll.cancelled when a concurrent "
          "disable lands mid-verify, not a 503 store outage (#3808)",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // The REAL race, not a simulation: a committed MFA disable lands between this verify's
    // secret load and its guarded UPDATE (run_enroll_verify_race queues the UPDATE behind a row
    // lock, commits the disable, and releases it). The store grades that
    // MfaEnrollmentCancelled; before #3808 it was WriteFailed, which is_store_unavailable()
    // routed to a false 503 + yuzu_auth_secret_unavailable_total + a kCritical audit.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    const std::string pending = body.at("mfa_pending_token");
    const std::string secret = body.at("secret_base32");
    const std::string code = h.totp_at(secret, 0);
    const auto enroll_body = form({{"mfa_pending_token", pending}, {"code", code}});

    std::unique_ptr<httplib::Response> step2;
    REQUIRE(yuzu::test::run_enroll_verify_race(
        h.auth_db.dsn(), "alice",
        {"UPDATE auth.users SET mfa_totp_secret = NULL, mfa_enrolled_at = NULL WHERE "
         "username = $1"},
        [&] {
            step2 = h.sink.Post("/login/mfa/enroll", enroll_body,
                                "application/x-www-form-urlencoded");
        }));

    REQUIRE(step2);
    CHECK(step2->status == 409);                           // not 503, not 401 "wrong code"
    CHECK(step2->body.find("cancelled") != std::string::npos);
    CHECK(step2->get_header_value("Set-Cookie").empty()); // no session minted
    // Audited as its own benign outcome — not a rejected code, not the already-enrolled race,
    // and not the store-unavailable failure.
    CHECK(h.count_audits("mfa.enroll.cancelled", "alice") >= 1);
    CHECK(h.count_audits("mfa.enroll.failed", "alice") == 0);
    CHECK(h.count_audits("mfa.enroll.race", "alice") == 0);
    // The detail states only the observed fact and NEVER a cause (the stale-provisional sweep,
    // `--mfa-reset` and a KEK rewrap reach this path with no disable); a named "disable" sends
    // an auditor looking for an mfa.disabled row that may not exist.
    {
        AuditQuery q;
        q.action = "mfa.enroll.cancelled";
        q.principal = "alice";
        auto rows = h.audit_store->query(q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].detail == "reason=provisional_secret_changed; nothing enrolled");
        CHECK((*rows)[0].detail.find("disable") == std::string::npos);
    }
    // Nothing was enrolled (the account really is un-enrolled after the disable).
    auto status = h.auth_db->mfa_status("alice");
    REQUIRE(status.has_value());
    CHECK_FALSE(status->enrolled);

    // The pending token was spent: its provisional secret is gone, so a retry cannot reuse it.
    auto retry = h.sink.Post("/login/mfa/enroll", enroll_body, "application/x-www-form-urlencoded");
    REQUIRE(retry);
    CHECK(retry->status == 401);
    CHECK(retry->get_header_value("Set-Cookie").empty());
}

TEST_CASE("POST /login under mfa_enforcement=admin-only: admin enrolls, regular user logs in "
          "normally",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "admin-only";

    // Un-enrolled admin → enrollment challenge, no cookie.
    auto a = h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                         "application/x-www-form-urlencoded");
    REQUIRE(a);
    CHECK(a->status == 202);
    CHECK(a->body.find(R"("status":"mfa_enrollment_required")") != std::string::npos);
    CHECK(a->get_header_value("Set-Cookie").empty());

    // Un-enrolled regular user → normal session, enforcement does not apply.
    auto u = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                         "application/x-www-form-urlencoded");
    REQUIRE(u);
    CHECK(u->status == 200);
    CHECK(u->get_header_value("Set-Cookie").find("yuzu_session=") != std::string::npos);
    CHECK(h.count_audits("mfa.enroll.required", "alice") == 0);
}

TEST_CASE("POST /login under enforcement: already-enrolled user gets the login challenge, not "
          "enrollment",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    h.enroll_mfa("alice");
    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 202);
    CHECK(res->body.find(R"("status":"mfa_required")") != std::string::npos);
    CHECK(res->body.find("mfa_enrollment_required") == std::string::npos);
}

TEST_CASE("enrollment token replayed at /login/mfa is rejected",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto e1 = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(e1->status == 202);
    auto ebody = nlohmann::json::parse(e1->body);
    std::string enroll_token = ebody.at("mfa_pending_token");
    std::string secret = ebody.at("secret_base32");
    auto code = h.totp_at(secret, 0);

    auto bad = h.sink.Post("/login/mfa",
                           form({{"mfa_pending_token", enroll_token}, {"code", code}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(bad);
    CHECK(bad->status == 401);
    AuditQuery q;
    q.action = "mfa.login.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw = false;
    for (const auto& r : *rows) {
        if (r.detail.find("enrollment token used at login-challenge endpoint") !=
            std::string::npos) {
            saw = true;
            break;
        }
    }
    CHECK(saw);
}

TEST_CASE("login-challenge token replayed at /login/mfa/enroll is rejected",
          "[pg][mfa][enroll][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string login_token = body.at("mfa_pending_token");
    auto code = h.totp_at(secret, 1);

    auto bad = h.sink.Post("/login/mfa/enroll",
                           form({{"mfa_pending_token", login_token}, {"code", code}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(bad);
    CHECK(bad->status == 401);
    AuditQuery q;
    q.action = "mfa.enroll.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw = false;
    for (const auto& r : *rows) {
        if (r.detail.find("login-challenge token used at enrollment endpoint") !=
            std::string::npos) {
            saw = true;
            break;
        }
    }
    CHECK(saw);
}

TEST_CASE("POST /login enforced + auth_db unavailable fails CLOSED with 503",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // GOVERNANCE qe-B1 / SOC 2 CC6.6 fail-closed. Under enforcement, if the
    // store that holds TOTP secrets is unavailable, /login must refuse to
    // mint a session (503) rather than silently mint an unprotected one.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    h.auth_mgr.set_auth_db(nullptr); // verify_password still works (in-memory users_)
    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("mfa.enroll.required", "alice") >= 1);
}

TEST_CASE("POST /login/mfa/enroll + auth_db unavailable fails closed with uniform 401",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // qe-B1 + Hermes L-1: the enroll db-null branch fails closed with the
    // uniform 401 body (matching /login/mfa), not a distinct 503 that would
    // leak pending-token validity during a store outage. No session minted.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");

    h.auth_mgr.set_auth_db(nullptr); // store drops out before the confirm
    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", "123456"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("mfa.enroll.failed", "alice") >= 1);
}

TEST_CASE("POST /login/mfa/enroll attempts cap erases pending after 5 failures",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // qe-B2: enrollment-bootstrap brute-force cap parity with /login/mfa.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    for (int i = 0; i < 5; ++i) {
        auto r = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    // 6th attempt with the CORRECT code — entry was erased after the 5th
    // failure, so it still 401s (token gone).
    auto good = h.sink.Post("/login/mfa/enroll",
                            form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 0)}}),
                            "application/x-www-form-urlencoded");
    REQUIRE(good);
    CHECK(good->status == 401);
    AuditQuery q;
    q.action = "mfa.enroll.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw_exhausted = false;
    for (const auto& r : *rows) {
        if (r.detail.find("attempts exhausted") != std::string::npos) {
            saw_exhausted = true;
            break;
        }
    }
    CHECK(saw_exhausted);
}

TEST_CASE("POST /login/mfa/enroll non-6-digit code is rejected as malformed, token survives",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // qe-S1: shape gate. Recovery codes don't exist at enroll time, so a
    // non-6-digit code is "malformed", not routed to recovery.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    auto bad = h.sink.Post("/login/mfa/enroll",
                           form({{"mfa_pending_token", pending}, {"code", "12345"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(bad);
    CHECK(bad->status == 401);
    AuditQuery q;
    q.action = "mfa.enroll.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw_malformed = false;
    for (const auto& r : *rows) {
        if (r.detail.find("malformed") != std::string::npos)
            saw_malformed = true;
    }
    CHECK(saw_malformed);
    // Token survived (attempts < cap) — the correct code now completes.
    auto good = h.sink.Post("/login/mfa/enroll",
                            form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 0)}}),
                            "application/x-www-form-urlencoded");
    REQUIRE(good);
    CHECK(good->status == 200);
}

TEST_CASE("POST /login/mfa/enroll concurrent submit with same token: exactly one wins",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // qe-S2: the enroll endpoint's atomic move-out-on-lookup must mint
    // exactly one session under a same-token race, like /login/mfa.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string code = h.totp_at(body.at("secret_base32"), 0);

    std::atomic<int> successes{0};
    std::atomic<int> failures{0};
    auto worker = [&]() {
        auto r = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
        if (r && r->status == 200)
            ++successes;
        else
            ++failures;
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();
    CHECK(successes.load() == 1);
    CHECK(failures.load() == 1);
}

TEST_CASE("POST /login/mfa concurrent submit with same token: exactly one wins",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto secret_b32 = h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    auto body = step1->body;
    auto p_start = body.find(R"("mfa_pending_token":")") + 21;
    auto pending = body.substr(p_start, body.find('"', p_start) - p_start);

    auto code = h.totp_at(secret_b32);

    // Race two threads through /login/mfa with the same pending token +
    // same code. The atomic erase-on-lookup guarantees exactly one
    // succeeds.
    std::atomic<int> successes{0};
    std::atomic<int> failures{0};
    auto worker = [&]() {
        auto r = h.sink.Post("/login/mfa",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
        if (r && r->status == 200) {
            ++successes;
        } else {
            ++failures;
        }
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();
    CHECK(successes.load() == 1);
    CHECK(failures.load() == 1);
}

// ── POST /login account lockout (SOC 2 CC6.3) ────────────────────────────
//
// The AuthRoutesHarness wires a real AuthDB + cfg; cfg is held by reference
// so a per-test `h.cfg.auth_lockout_threshold` override takes effect. These
// tests assert the HTTP-boundary CC6.3 evidence the AuthDB unit tests can't:
// the generic-401 (no enumeration/lock-state oracle), the applied-audit-once
// invariant, and the success-clears-the-counter path.

TEST_CASE("POST /login: N bad passwords locks the account, applied audit fires once",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;

    // Three bad-password attempts — the third crosses the threshold.
    for (int i = 0; i < 3; ++i) {
        auto r = h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    // Exactly one applied audit row at the crossing — NOT one per failure.
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);

    // A subsequent attempt with the CORRECT password is rejected while locked
    // (the brute-force throttle does not yield to a correct guess mid-lock) and
    // no session is minted.
    auto locked = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                              "application/x-www-form-urlencoded");
    REQUIRE(locked);
    CHECK(locked->status == 401);
    CHECK(locked->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("auth.login", "alice") == 0);
    // Still exactly one applied row — the blocked attempt does not re-audit.
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
}

TEST_CASE("POST /login: a malformed username never forges a log line (F20)",
          "[pg][mfa][routes][auth_routes][lockout][log_injection]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;

    yuzu::test::LogCapture cap{spdlog::level::warn};
    // %0A / %1B / %C2%9B decode to LF, ESC and the C1 CSI: AuthDB refuses the name as
    // InvalidUsername and the failure log used to echo it raw.
    auto r = h.sink.Post("/login",
                         "username=bob%0A%5BWARN%5D%20forged%1B%5B2J%C2%9B31m&password=wrong",
                         "application/x-www-form-urlencoded");
    cap.stop();
    REQUIRE(r);
    CHECK(r->status == 401);
    const std::string text = cap.text();
    INFO(text);
    CHECK(text.find("forged") != std::string::npos); // the line is still emitted, neutralised
    CHECK(yuzu::test::stray_control_bytes(text) == 0);
    CHECK(text.find("\xC2\x9B") == std::string::npos);
}

TEST_CASE("POST /login: each username-bearing log site folds the username (F20)",
          "[pg][mfa][routes][auth_routes][log_injection]") {
    // Each case drives ONE site and asserts that site's own line, so a regression in one cannot hide
    // behind another. %0A %1B %C2%9B decode to LF, ESC and the C1 CSI.
    const std::string evil = "alice%0A%5BERROR%5D%20forged%1B%5B2J%C2%9B31m";
    const auto run = [&](const std::string& body, auto&& setup) {
        AuthRoutesHarness h;
        setup(h);
        yuzu::test::LogCapture cap{spdlog::level::warn};
        auto r = h.sink.Post("/login", body, "application/x-www-form-urlencoded");
        cap.stop();
        REQUIRE(r);
        return cap.text();
    };
    const auto none = [](AuthRoutesHarness&) {};
    const auto lockout = [](AuthRoutesHarness& h) {
        h.cfg.auth_lockout_threshold = 3;
        h.cfg.auth_lockout_window_secs = 900;
    };
    const auto clean = [](const std::string& text, std::string_view line) {
        INFO(text);
        CHECK(text.find(line) != std::string::npos);
        CHECK(yuzu::test::stray_control_bytes(text) == 0);
        CHECK(text.find("\xC2\x9B") == std::string::npos);
    };
    SECTION("auth.cpp: unknown user") {
        clean(run("username=" + evil + "&password=wrong", none), "unknown user");
    }
    SECTION("auth.cpp: bad password for a real account") {
        // Folding must not mangle a clean name: it survives verbatim.
        const auto text = run("username=alice&password=wrong", none);
        CHECK(text.find("bad password for 'alice'") != std::string::npos);
        CHECK(yuzu::test::stray_control_bytes(text) == 0);
    }
    SECTION("auth_routes.cpp: reservation for a malformed name") {
        clean(run("username=" + evil + "&password=wrong", lockout), "reserve_password_attempt");
    }
}

TEST_CASE("POST /login: locked-account 401 body is shape-identical to a bad-password 401 (no oracle)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;

    // A bad-password 401 from a NOT-yet-locked account (attempt 1).
    auto bad = h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(bad);
    CHECK(bad->status == 401);

    // Attempt 2 crosses the threshold → account locked.
    h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                "application/x-www-form-urlencoded");

    // Attempt 3 is blocked by the pre-check (locked) with a correct password.
    auto locked = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                              "application/x-www-form-urlencoded");
    REQUIRE(locked);
    CHECK(locked->status == 401);
    // The whole point: a locked account is indistinguishable from a wrong
    // password — same status AND same code/message shape, no Retry-After,
    // no "locked" word. NOT byte-identical bodies any more: the A4 envelope
    // (#1552 sweep) stamps a fresh per-request `correlation_id` on every
    // response, so `bad` and `locked` legitimately carry DIFFERENT
    // correlation ids — that is itself evidence there is no shared-object
    // artifact, not a new oracle (a correlation id is minted identically on
    // every failure path regardless of WHY it failed).
    auto bad_json = nlohmann::json::parse(bad->body);
    auto locked_json = nlohmann::json::parse(locked->body);
    CHECK(locked_json["error"]["code"] == bad_json["error"]["code"]);
    CHECK(locked_json["error"]["message"] == bad_json["error"]["message"]);
    CHECK(locked_json["error"]["correlation_id"] != bad_json["error"]["correlation_id"]);
    CHECK(locked->body.find("locked") == std::string::npos);
    CHECK(locked->get_header_value("Retry-After").empty());
}

TEST_CASE("POST /login: a successful login clears a non-zero failure counter",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;

    // Two failures — below the threshold, account not locked.
    for (int i = 0; i < 2; ++i) {
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                    "application/x-www-form-urlencoded");
    }
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);

    // Correct password succeeds (alice has no MFA) and clears the counter.
    auto ok = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(ok->get_header_value("Set-Cookie").find("yuzu_session=") != std::string::npos);
    // The reset emits a cleared audit (only because the counter was non-zero).
    CHECK(h.count_audits("auth.lockout.cleared", "alice") == 1);

    // The counter is back to zero — a single fresh failure does not re-lock.
    auto st = h.auth_db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(st->failed_count == 0);
    CHECK_FALSE(st->locked);
}

TEST_CASE("POST /login: lockout disabled (threshold=0) never locks",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 0; // disabled

    for (int i = 0; i < 8; ++i) {
        auto r = h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
    // Correct password still succeeds — never locked.
    auto ok = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("POST /login: concurrent burst for one user cannot exceed the threshold (C1 race close)",
          "[pg][mfa][routes][auth_routes][lockout][concurrency]") {
    // Adversarial C1: without a reservation, a synchronized burst of attempts for ONE username
    // could all pass a stale lockout pre-check and each verify a password before any failure was
    // recorded, so the effective guess budget was the in-flight concurrency, not the threshold.
    // The database reservation (#8215) counts each attempt under the row lock BEFORE it is
    // verified, so at most `threshold` attempts reach verification before the lock arms -
    // failed_count ends EXACTLY at the threshold.
    AuthRoutesHarness h;
    const int threshold = 3;
    h.cfg.auth_lockout_threshold = threshold;
    h.cfg.auth_lockout_window_secs = 900;
    // All 16 threads share ONE remote_addr and the unauthenticated lane holds half the cap: size
    // the PBKDF2 budget so it does not throttle this lockout-race test (it has its own tests).
    h.auth_routes->pbkdf2_budget().set_cap(64);
    h.auth_routes->pbkdf2_budget().set_per_source_cap(64);

    constexpr int kThreads = 16;
    // Per-thread result slots (distinct indices → no synchronization needed;
    // Catch2 assertion macros are NOT thread-safe, so we assert after join on
    // the main thread only).
    std::vector<int> statuses(kThreads, 0);
    std::vector<char> got_cookie(kThreads, 0);
    std::vector<std::thread> ts;
    ts.reserve(kThreads);
    for (int i = 0; i < kThreads; ++i) {
        ts.emplace_back([&h, &statuses, &got_cookie, i] {
            auto r = h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                                 "application/x-www-form-urlencoded");
            if (r) {
                statuses[i] = r->status;
                got_cookie[i] = r->get_header_value("Set-Cookie").empty() ? 0 : 1;
            }
        });
    }
    for (auto& t : ts)
        t.join();

    // Every burst request was rejected (bad password OR locked) — never a
    // session minted for an out-of-budget guess.
    for (int i = 0; i < kThreads; ++i) {
        CHECK(statuses[i] == 401);
        CHECK(got_cookie[i] == 0);
    }

    // The reservation capped the counted (verified) attempts at the threshold and the rest were
    // refused locked: the account is locked with the count EXACTLY at the threshold.
    auto st = h.auth_db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(pw_locked(*h.auth_db, "alice"));
    CHECK(st->failed_count == threshold);

    // The correct password is now rejected — the account is locked.
    auto locked = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                              "application/x-www-form-urlencoded");
    REQUIRE(locked);
    CHECK(locked->status == 401);
    CHECK(locked->get_header_value("Set-Cookie").empty());
}

// ── #5342 Gate 7 (B3): a password that could not be VERIFIED is not a guess ──
//
// Before the fix, verify_password collapsed an AuthDB read failure (and a
// credential change racing the login) into the same nullopt as a wrong
// password, so POST /login answered 401, wrote an auth.login_failed row and
// counted a lockout strike: a store blip could lock a legitimate user out.

namespace {
/// Break ONLY AuthDB::get_user's SELECT (it reads identity_source; the
/// lockout statements do not) — the test_auth_db_pg.cpp fault idiom.
void break_get_user_only(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult res{
        PQexec(conn.get(), "ALTER TABLE auth.users DROP COLUMN identity_source")};
    REQUIRE(res.ok());
}
} // namespace

TEST_CASE("POST /login: an auth-store read failure is 503 + Retry-After, no strike, no "
          "auth.login_failed row (#5342 Gate 7)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3; // cfg_ is held by reference
    h.cfg.auth_lockout_window_secs = 3600;
    // One PRIOR strike: each transient reserves (count 2) and must give back exactly 1, so the
    // account ends at 1, not at 0 (a refund of the whole count or a reset would end at 0).
    REQUIRE(pw_reserve(*h.auth_db, "alice", 3, 3600).has_value());
    break_get_user_only(h.auth_db.dsn());

    for (const char* pw : {"alicepassword1", "not-the-password"}) {
        auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", pw}}),
                               "application/x-www-form-urlencoded");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Retry-After") == "2");
        CHECK(res->get_header_value("Set-Cookie").empty());
        auto j = nlohmann::json::parse(res->body);
        CHECK(j["error"]["retry_after_ms"] == 2000);
    }
    CHECK(h.count_audits("auth.login_failed") == 0);
    auto st = h.auth_db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(st->failed_count == 1);
    CHECK_FALSE(st->locked);
}

TEST_CASE("POST /login: a credential change racing the login is 503, not a counted 401 "
          "(#5342 Gate 7)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 3600;
    REQUIRE(pw_reserve(*h.auth_db, "alice", 3, 3600).has_value()); // a prior strike
    auto salt = auth::AuthManager::random_bytes(16);
    const auto racer =
        auth::AuthManager::pbkdf2_sha256("changed-concurrently-1", salt, 100'000);
    const auto racer_salt = auth::AuthManager::bytes_to_hex(salt);
    bool fired = false;
    h.auth_mgr.set_role_recheck_race_hook_for_test([&] {
        if (fired)
            return;
        fired = true;
        // A committed credential change by another writer (a plain UPDATE on
        // its own connection stands in for the owner's transaction).
        yuzu::server::pg::PgConn c{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult u{PQexec(
            c.get(), ("UPDATE auth.users SET password_hash = '" + racer + "', salt_hex = '" +
                      racer_salt + "' WHERE username = 'alice'")
                         .c_str())};
        REQUIRE(u.ok());
    });
    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    h.auth_mgr.set_role_recheck_race_hook_for_test(nullptr);
    REQUIRE(res);
    CHECK(fired);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("auth.login_failed") == 0);
    CHECK(h.auth_db->lockout_status("alice")->failed_count == 1); // exactly this attempt refunded
}

// ── #5342 Gate 7 (B4): the credential anchor crosses the MFA round trip ─────

TEST_CASE("POST /login/mfa/enroll: an old-password pending token cannot complete after an "
          "admin reset (#5342 Gate 7)",
          "[pg][mfa][enroll][routes][auth_routes]") {
    // mfa_enforcement=required + an un-enrolled user: step 1 proves the OLD
    // password and parks a pending enrollment; an admin resets the password
    // (e.g. the account was reported compromised); the attacker holding the
    // pending token then enrolls their own TOTP. The mint must be denied —
    // the pending entry's anchor is the OLD hash.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");
    std::string secret = body.at("secret_base32");

    h.admin_reset("alice", "reset-by-an-admin-1");

    auto code = h.totp_at(secret, 0);
    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    AuditQuery q;
    q.action = "auth.login";
    q.principal = "alice";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    for (const auto& row : *rows)
        CHECK(row.result != "ok");
    // #5342 Gate 8 (chaos R3 inverted): the attacker's TOTP was NOT enrolled
    // either — before the class fix the enrolment committed and only the
    // session mint was denied, leaving the attacker's second factor on the
    // account. The reset wiped the provisional secret (F1).
    auto st = h.auth_db->mfa_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->enrolled);
    CHECK(h.count_audits("mfa.enroll.verified", "alice") == 0);
}

TEST_CASE("POST /login/mfa/enroll: a valid code cannot enrol once the proven credential changed "
          "(#5342 Gate 8 F2)",
          "[pg][mfa][enroll][routes][auth_routes][password]") {
    // The enrolment is bound to the credential the pending login PROVED. Even
    // with a code that verifies against the provisional secret currently
    // stored (here the account's own post-reset re-enrolment secret), an
    // old-password pending token cannot complete: the guarded UPDATE's
    // password_hash predicate fails → CredentialChanged → generic 401, audited
    // `credential_changed`, the token spent, nothing enrolled, no session.
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    std::string pending = nlohmann::json::parse(step1->body).at("mfa_pending_token");

    h.admin_reset("alice", "reset-by-an-admin-1");
    auto fresh = h.auth_db->mfa_init_enrollment("alice", "Yuzu", std::nullopt); // the new provisional secret
    REQUIRE(fresh.has_value());

    auto step2 = h.sink.Post(
        "/login/mfa/enroll",
        form({{"mfa_pending_token", pending}, {"code", h.totp_at(fresh->secret_base32, 0)}}),
        "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    CHECK(step2->body.find("credential") == std::string::npos); // no oracle on the wire
    CHECK_FALSE(h.auth_db->mfa_status("alice")->enrolled);
    AuditQuery q;
    q.action = "mfa.enroll.failed";
    q.principal = "alice";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw = false;
    for (const auto& row : *rows)
        saw = saw || row.detail == "credential_changed";
    CHECK(saw);
    // The token is spent: a retry is "pending token invalid", not another try.
    auto retry = h.sink.Post(
        "/login/mfa/enroll",
        form({{"mfa_pending_token", pending}, {"code", h.totp_at(fresh->secret_base32, 0)}}),
        "application/x-www-form-urlencoded");
    REQUIRE(retry);
    CHECK(retry->status == 401);
    CHECK(h.count_audits("mfa.enroll.verified", "alice") == 0);
}

TEST_CASE("POST /login/mfa: an old-password login challenge cannot complete after a reset "
          "(#5342 Gate 7)",
          "[pg][mfa][routes][auth_routes]") {
    AuthRoutesHarness h;
    auto secret_b32 = h.enroll_mfa("admin");
    auto step1 = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    std::string pending = body.at("mfa_pending_token");

    h.admin_reset("admin", "reset-by-another-admin");

    auto step2 = h.sink.Post("/login/mfa",
                             form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret_b32)}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 401);
    CHECK(step2->get_header_value("Set-Cookie").empty());

    // The NEW password still logs in normally (nothing else was disturbed).
    auto fresh = h.sink.Post("/login",
                             form({{"username", "admin"}, {"password", "reset-by-another-admin"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(fresh);
    CHECK(fresh->status == 202);
}

// ---------------------------------------------------------------------------
// #6079: the verified {generation, instant} reaches the session unchanged.
//
// `set_mfa_verify_barrier_for_test` fires between the verifier's return and the mint or
// stamp it feeds. The barrier records what the verifier produced and then waits a few
// milliseconds, so the write's own now() is strictly later than the recorded instant and
// "the stored instant equals the recorded one" can only hold if the route CARRIED it.
// ---------------------------------------------------------------------------

namespace {

struct SeenProof {
    std::string route;
    LocalMfaProof proof;
};

/// Installs the recording barrier. `rotate` (optional) runs after the record, still before the
/// mint or stamp, to change the factor in that span.
void record_proofs(AuthRoutesHarness& h, std::vector<SeenProof>& seen,
                   std::function<void()> rotate = {}) {
    h.auth_routes->set_mfa_verify_barrier_for_test(
        [&seen, rotate = std::move(rotate)](std::string_view route, const LocalMfaProof& p) {
            seen.push_back({std::string(route), p});
            if (rotate) {
                rotate();
            } else {
                // Makes the write's now() strictly later than the recorded instant.
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        });
}

std::string pending_token_of(const httplib::Response& r) {
    return nlohmann::json::parse(r.body).at("mfa_pending_token").get<std::string>();
}

/// The raw session token out of a `Set-Cookie: yuzu_session=<token>; ...` header.
std::string cookie_token_of(const httplib::Response& r) {
    const auto hdr = r.get_header_value("Set-Cookie");
    const std::string prefix = "yuzu_session=";
    const auto at = hdr.find(prefix);
    REQUIRE(at != std::string::npos);
    const auto end = hdr.find(';', at);
    return hdr.substr(at + prefix.size(),
                      (end == std::string::npos ? hdr.size() : end) - at - prefix.size());
}

SessionRow stored_row(AuthRoutesHarness& h, const std::string& token) {
    auto found = h.sessions->find(auth::AuthManager::sha256_hex(token));
    REQUIRE(found.has_value());
    REQUIRE(found->has_value());
    return (*found)->row;
}

/// Replace `user`'s factor: clear and re-enrol, so the generation changes twice.
void rotate_factor(AuthRoutesHarness& h, const std::string& user) {
    REQUIRE(h.auth_db->mfa_disable(user).has_value());
    (void)h.enroll_mfa(user);
}

/// Password step of the two-step login; returns the pending token.
std::string login_pending(AuthRoutesHarness& h, const std::string& user, const std::string& pw) {
    auto step1 = h.sink.Post("/login", form({{"username", user}, {"password", pw}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1);
    REQUIRE(step1->status == 202);
    return pending_token_of(*step1);
}

/// What a binding gate decides for the session `token` of `user`, against the live factor.
LocalMfaBinding binding_of(AuthRoutesHarness& h, const std::string& token,
                           const std::string& user) {
    const auto st = h.auth_db->mfa_status(user);
    REQUIRE(st.has_value());
    const auto durable = h.auth_mgr.read_durable_mfa_proof(token, user);
    return judge_local_mfa_binding(durable, st->factor_gen, st->binding_enforced).kind;
}

/// The shared plumbing assertions: one barrier record on `route`, a live generation, and the
/// stored session carrying EXACTLY the recorded proof (so not the write's own now()).
void check_plumbing(AuthRoutesHarness& h, const std::vector<SeenProof>& seen,
                    std::string_view route, const std::string& token, const std::string& user) {
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].route == route);
    const auto& proof = seen[0].proof;
    const auto st = h.auth_db->mfa_status(user);
    REQUIRE(st.has_value());
    REQUIRE(st->enrolled);
    CHECK(proof.factor_gen > 0);
    CHECK(proof.verified_ms > 0);
    CHECK(proof.factor_gen == st->factor_gen); // the verified generation IS the live one
    const auto row = stored_row(h, token);
    CHECK(row.mfa_verified_ms == proof.verified_ms);
    CHECK(row.mfa_factor_gen == proof.factor_gen);
    // The barrier waited, so a stored now() would be later than the recorded instant.
    CHECK(proof.verified_ms < st->db_now_ms);
    CHECK(binding_of(h, token, user) == LocalMfaBinding::kBound);
}

} // namespace

// ── #6995: an MFA CSPRNG fault is its own signal, not a store outage ─────────
//
// #4763 made these faults fail closed; #6995 makes them countable. AuthDB reports
// `EntropyUnavailable`, the routes keep the 503 and count
// `yuzu_secure_random_failure_total{reason=prng_failure,site}` INSTEAD of
// `yuzu_auth_secret_unavailable_total` / `yuzu_auth_read_degrade_total` (no query failed).
namespace {

double prng_failures(AuthRoutesHarness& h, const char* site) {
    return h.metrics
        .counter("yuzu_secure_random_failure_total", {{"reason", "prng_failure"}, {"site", site}})
        .value();
}

double secret_unavailable(AuthRoutesHarness& h, const char* route) {
    return h.metrics.counter("yuzu_auth_secret_unavailable_total", {{"route", route}}).value();
}

double read_degrade(AuthRoutesHarness& h, const char* route, const char* reason) {
    return h.metrics
        .counter("yuzu_auth_read_degrade_total", {{"route", route}, {"reason", reason}})
        .value();
}

} // namespace

TEST_CASE("POST /login/mfa TOTP stores the verifier's generation and instant, not the mint's now() "
          "(#6079 T5)",
          "[pg][mfa][routes][auth_routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    const auto pending = login_pending(h, "admin", "adminpassword1");
    auto res = h.sink.Post("/login/mfa",
                           form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret)}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    check_plumbing(h, seen, "/login/mfa", cookie_token_of(*res), "admin");
    CHECK(seen[0].proof.verified_ms < stored_row(h, cookie_token_of(*res)).created_at_ms);
}

TEST_CASE("POST /login/mfa recovery code stores the verifier's generation and instant (#6079 T5)",
          "[pg][mfa][routes][auth_routes][binding]") {
    AuthRoutesHarness h;
    (void)h.enroll_mfa("admin");
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());
    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    const auto pending = login_pending(h, "admin", "adminpassword1");
    auto res =
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", codes->front()}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    check_plumbing(h, seen, "/login/mfa", cookie_token_of(*res), "admin");
    CHECK(seen[0].proof.verified_ms < stored_row(h, cookie_token_of(*res)).created_at_ms);
}

TEST_CASE("POST /login/mfa/enroll stores the enrolment's generation and a pre-UPDATE instant "
          "(#6079 T5)",
          "[pg][mfa][enroll][routes][auth_routes][binding]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    auto step1 =
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    const auto body = nlohmann::json::parse(step1->body);
    auto res =
        h.sink.Post("/login/mfa/enroll",
                    form({{"mfa_pending_token", body.at("mfa_pending_token").get<std::string>()},
                          {"code", h.totp_at(body.at("secret_base32").get<std::string>(), 0)}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    check_plumbing(h, seen, "/login/mfa/enroll", cookie_token_of(*res), "alice");
    // The instant was captured by the statement that LOADED the provisional secret, before the
    // TOTP check and the enrolling UPDATE, so it precedes the enrolment instant (a timestamp
    // comparison would have called this proof stale; the generation decides).
    const auto st = h.auth_db->mfa_status("alice");
    REQUIRE(st.has_value());
    CHECK(seen[0].proof.verified_ms <= enrolled_ms(h.auth_db, "alice"));
}

TEST_CASE("POST /login/mfa/stepup stores the verifier's generation and instant (#6079 T5, T8)",
          "[pg][mfa][stepup][routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());

    // A recovery code re-proves without waiting out the TOTP replay window.
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());
    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    auto res = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", codes->front()}}),
                               "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(res);
    REQUIRE(res->status == 200);
    check_plumbing(h, seen, "/login/mfa/stepup", token, "admin");
    CHECK(h.count_audits("mfa.step_up.passed", "admin") >= 1);
}

TEST_CASE("POST /login/mfa/stepup by TOTP stores the verifier's generation and instant "
          "(#6079 T5)",
          "[pg][mfa][stepup][routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());
    // The login consumed the current TOTP counter, so replace the factor (the session survives,
    // now holding a proof for the OLD generation): the new secret's counters are unspent.
    REQUIRE(h.auth_db->mfa_disable("admin").has_value());
    const auto new_secret = h.enroll_mfa("admin");
    REQUIRE(binding_of(h, token, "admin") == LocalMfaBinding::kMismatch);

    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    auto res =
        h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", h.totp_at(new_secret, 1)}}),
                        "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(res);
    REQUIRE(res->status == 200);
    check_plumbing(h, seen, "/login/mfa/stepup", token, "admin");
}

// Every `auth.login` row for `user` is a refusal, and exactly one of them carries the mint
// refusal's cause, so a 401 for any other reason cannot satisfy the caller's assertions.
static void check_login_refused_for_factor_change(AuthRoutesHarness& h, const std::string& user) {
    AuditQuery q;
    q.action = "auth.login";
    q.principal = user;
    const auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    int factor_cause_rows = 0;
    for (const auto& row : *rows) {
        CHECK(row.result != "ok");
        if (row.detail.find("session_mint_failed;cause=factor_changed") != std::string::npos)
            ++factor_cause_rows;
    }
    CHECK(factor_cause_rows == 1);
}

// A factor replaced between the verification and the session write must not leave an admissible
// proof. Login routes: the mint is DENIED (no cookie); step-up: the stamp is CLEARED.
TEST_CASE("a factor replaced between verification and mint denies the mint on every login route "
          "(#6079 T5)",
          "[pg][mfa][routes][auth_routes][binding]") {
    AuthRoutesHarness h;
    SECTION("/login/mfa TOTP") {
        auto secret = h.enroll_mfa("admin");
        std::vector<SeenProof> seen;
        record_proofs(h, seen, [&h] { rotate_factor(h, "admin"); });
        const auto pending = login_pending(h, "admin", "adminpassword1");
        auto res = h.sink.Post("/login/mfa",
                               form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret)}}),
                               "application/x-www-form-urlencoded");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(res->get_header_value("Set-Cookie").empty());
        REQUIRE(seen.size() == 1);
        CHECK(seen[0].proof.factor_gen != h.auth_db->mfa_status("admin")->factor_gen);
        // The code was genuinely consumed, so its true row stands; the login row is an honest
        // failure.
        CHECK(h.count_audits("mfa.login.verified", "admin") == 1);
        check_login_refused_for_factor_change(h, "admin");
    }
    SECTION("/login/mfa recovery code") {
        (void)h.enroll_mfa("admin");
        auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
        REQUIRE(codes.has_value());
        std::vector<SeenProof> seen;
        record_proofs(h, seen, [&h] { rotate_factor(h, "admin"); });
        const auto pending = login_pending(h, "admin", "adminpassword1");
        auto res = h.sink.Post("/login/mfa",
                               form({{"mfa_pending_token", pending}, {"code", codes->front()}}),
                               "application/x-www-form-urlencoded");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(res->get_header_value("Set-Cookie").empty());
        CHECK(h.count_audits("mfa.recovery_code.used", "admin") == 1);
        check_login_refused_for_factor_change(h, "admin");
    }
    SECTION("/login/mfa/enroll") {
        h.cfg.mfa_enforcement = "required";
        auto step1 =
            h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                        "application/x-www-form-urlencoded");
        REQUIRE(step1->status == 202);
        const auto body = nlohmann::json::parse(step1->body);
        std::vector<SeenProof> seen;
        record_proofs(h, seen, [&h] { rotate_factor(h, "alice"); });
        auto res = h.sink.Post(
            "/login/mfa/enroll",
            form({{"mfa_pending_token", body.at("mfa_pending_token").get<std::string>()},
                  {"code", h.totp_at(body.at("secret_base32").get<std::string>(), 0)}}),
            "application/x-www-form-urlencoded");
        REQUIRE(res);
        CHECK(res->status == 401);
        CHECK(res->get_header_value("Set-Cookie").empty());
        // The one-time codes are withheld with the session.
        CHECK(res->body.find("recovery_codes") == std::string::npos);
        CHECK(h.count_audits("mfa.enroll.verified", "alice") == 1);
        check_login_refused_for_factor_change(h, "alice");
    }
}

TEST_CASE("a factor replaced between step-up verification and the stamp clears the stamp "
          "(#6079 T5)",
          "[pg][mfa][stepup][routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());

    // The hook must NOT delete the session: a vanished row would never reach the recheck.
    std::vector<SeenProof> seen;
    record_proofs(h, seen, [&h] { rotate_factor(h, "admin"); });
    auto res = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", codes->front()}}),
                               "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(res->body.find("MFA step-up failed") != std::string::npos);
    REQUIRE(seen.size() == 1);
    CHECK(h.count_audits("mfa.step_up.passed", "admin") == 0);
    AuditQuery q;
    q.action = "mfa.step_up.failed";
    q.principal = "admin";
    const auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw = false;
    for (const auto& row : *rows)
        saw = saw || row.detail == "factor_changed_during_step_up";
    CHECK(saw);

    // The stamp is gone (or, were the clear to fail, bound to the OLD generation): never a
    // proof the new factor's gates accept.
    const auto durable = h.auth_mgr.read_durable_mfa_proof(token, "admin");
    CHECK(durable.mfa_verified_ms == 0);
    CHECK(durable.mfa_factor_gen == 0);
    CHECK(binding_of(h, token, "admin") != LocalMfaBinding::kBound);
}

TEST_CASE("a session-store error while recording a valid step-up is a 503 with no retry hint, "
          "and admits nothing (#6079)",
          "[pg][mfa][stepup][routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());
    auto codes = h.auth_db->mfa_regenerate_recovery_codes("admin", std::nullopt);
    REQUIRE(codes.has_value());

    // Hold the account's row lock from a separate connection between the verifier and the
    // stamp: the stamp's factor recheck cannot read the generation inside its lock_timeout,
    // which is a store error (not a verdict) and fails closed.
    yuzu::server::pg::PgConn holder{PQconnectdb(h.auth_db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    std::vector<SeenProof> seen;
    record_proofs(h, seen, [&holder] {
        REQUIRE(yuzu::server::pg::exec_params(holder.get(), "BEGIN", std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
        REQUIRE(yuzu::server::pg::exec_params(
                    holder.get(), "SELECT 1 FROM auth.users WHERE username = $1 FOR UPDATE",
                    std::vector<std::string>{"admin"})
                    .status() == PGRES_TUPLES_OK);
    });
    auto res = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", codes->front()}}),
                               "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    yuzu::server::pg::exec_params(holder.get(), "ROLLBACK", std::vector<std::string>{});
    REQUIRE(res);
    CHECK(res->status == 503); // an outage is not a bad credential
    // The code is already spent, so a retry with the same code is a replay: the envelope says
    // to wait for the next code and carries NO retry hint (a null retry_after_ms).
    const auto body = nlohmann::json::parse(res->body, nullptr, false);
    REQUIRE_FALSE(body.is_discarded());
    CHECK(
        body["error"]["message"].get<std::string>() ==
        "Your code was accepted but could not be recorded. Wait for the next code and try again.");
    CHECK(body["error"]["retry_after_ms"].is_null());
    CHECK(res->body.find("MFA step-up failed") == std::string::npos);
    CHECK(res->body.find("Invalid verification code") == std::string::npos);
    CHECK(h.count_audits("mfa.step_up.passed", "admin") == 0);
    AuditQuery q;
    q.action = "mfa.step_up.failed";
    q.principal = "admin";
    const auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    bool saw = false;
    for (const auto& row : *rows)
        saw = saw || row.detail == "step_up_proof_store_error";
    CHECK(saw);

    // Nothing was admitted: the stamp is cleared, never a proof a gate accepts.
    const auto durable = h.auth_mgr.read_durable_mfa_proof(token, "admin");
    CHECK(durable.mfa_verified_ms == 0);
    CHECK(binding_of(h, token, "admin") != LocalMfaBinding::kBound);
}

// `durable_mfa_proof_for` is the one place a gate turns a request into a stored-proof read.
TEST_CASE("AuthRoutes::durable_mfa_proof_for reads the request's own local session only "
          "(#6079)",
          "[pg][mfa][routes][auth_routes][binding]") {
    AuthRoutesHarness h;
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());

    httplib::Request req;
    req.set_header("Cookie", cookie);
    const auto session = h.auth_mgr.validate_session(token, SessionTouch::kSlide);
    REQUIRE(session.has_value());

    SECTION("a local cookie session answers its stored, bound proof") {
        const auto durable = h.auth_routes->durable_mfa_proof_for(req, *session);
        CHECK(durable.source == auth::DurableMfaProof::Source::kRow);
        CHECK(durable.mfa_verified_ms > 0);
        CHECK(durable.mfa_factor_gen == h.auth_db->mfa_status("admin")->factor_gen);
    }
    SECTION("a bearer, OIDC or SAML session never reaches the store") {
        for (const char* source : {"api_token", "mcp_token", "oidc", "saml"}) {
            auto other = *session;
            other.auth_source = source;
            CHECK(h.auth_routes->durable_mfa_proof_for(req, other).source ==
                  auth::DurableMfaProof::Source::kAbsent);
        }
    }
    SECTION("a cookie that is another principal's, or missing, is kAbsent") {
        auto other = *session;
        other.username = "alice";
        CHECK(h.auth_routes->durable_mfa_proof_for(req, other).source ==
              auth::DurableMfaProof::Source::kAbsent);
        httplib::Request bare;
        CHECK(h.auth_routes->durable_mfa_proof_for(bare, *session).source ==
              auth::DurableMfaProof::Source::kAbsent);
    }
}

// A latched rebind guard is a LOCAL-binding fault: `durable_mfa_proof_for` (the local read the
// generic gates and the local approver use) answers unavailable and counts the degrade, while the
// raw `read_durable_mfa_proof` (the OIDC approver arm in server.cpp) still hands back the row, so
// an SSO approver with a fresh IdP proof is not refused for it (the binding does not apply to SSO).
TEST_CASE("a latched rebind guard makes the local proof read unavailable and leaves the raw read "
          "(the OIDC approver arm) alone (#6079 K1)",
          "[pg][mfa][routes][auth_routes][binding][approval_routes]") {
    AuthRoutesHarness h;
    auto& metrics = h.metrics; // the harness registry, which outlives auth_mgr
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());
    httplib::Request req;
    req.set_header("Cookie", cookie);
    const auto session = h.auth_mgr.validate_session(token, SessionTouch::kSlide);
    REQUIRE(session.has_value());

    // Production-shaped read, as server.cpp binds it: an OIDC session reads the row directly, a
    // local one through the chokepoint.
    auto fx_for = [&](bool oidc_arm) {
        return std::make_unique<yuzu::test::ApproverRouteFixture>(
            h.auth_mgr, *h.auth_db.get(),
            [&h, oidc_arm](const httplib::Request& r, const auth::Session& s) {
                return oidc_arm ? h.auth_mgr.read_durable_mfa_proof(
                                      AuthRoutes::extract_session_cookie(r), s.username)
                                : h.auth_routes->durable_mfa_proof_for(r, s);
            });
    };

    // Latch it: validate on every read, then take the trigger away.
    h.sessions->set_binding_validation_memo_for_test(std::chrono::milliseconds{0});
    {
        auto lease = h.auth_db.pool().acquire();
        REQUIRE(lease);
        auto r = yuzu::server::pg::exec_params(
            lease.get(),
            "ALTER TABLE session_store.sessions DISABLE TRIGGER sessions_mfa_rebind_guard",
            std::vector<std::string>{});
        REQUIRE(r.status() == PGRES_COMMAND_OK);
    }

    // The raw read (what the OIDC arm calls) still returns the row: not refused for the guard.
    const auto raw = h.auth_mgr.read_durable_mfa_proof(token, "admin");
    CHECK(raw.source == auth::DurableMfaProof::Source::kRow);
    CHECK(raw.mfa_verified_ms > 0);
    CHECK_FALSE(h.sessions->rebind_guard_ok());

    const auto degrade = [&] {
        return metrics.counter("yuzu_auth_session_store_degrade_total", {{"op", "rebind_guard"}})
            .value();
    };
    const double before = degrade();
    CHECK(h.auth_routes->durable_mfa_proof_for(req, *session).source ==
          auth::DurableMfaProof::Source::kUnavailable);
    CHECK(degrade() == before + 1.0); // counted once, at the one site that counts it

    // Through the real approver gate: the local arm is a 503 (mfa_proof_unavailable), the
    // direct-read arm decides the ticket.
    {
        auto fx = fx_for(false);
        const auto ticket = fx->submit();
        auto res = fx->decide("approve", ticket, token);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(fx->status_of(ticket) == "pending");
        // The latched guard lasts until an operator repairs it and restarts: no retry hint.
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body.at("error").at("retry_after_ms").is_null());
        CHECK(res->body.find("retry the request") == std::string::npos);
    }
    {
        auto fx = fx_for(true);
        const auto ticket = fx->submit();
        auto res = fx->decide("approve", ticket, token);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(fx->status_of(ticket) == "approved");
    }
}

// One catalog validation that cannot run is a TRANSIENT, per-read fault: the local proof read is
// refused as unavailable with the retry hint and counted as a `validate` degrade (never as the
// sticky `rebind_guard` latch), the raw read the OIDC arm uses still returns the row, and the next
// read validates afresh and passes.
TEST_CASE("an inconclusive rebind-guard validation refuses that one local proof read and no "
          "other (#6079)",
          "[pg][mfa][routes][auth_routes][binding][approval_routes]") {
    AuthRoutesHarness h;
    auto& metrics = h.metrics; // the harness registry, which outlives auth_mgr
    auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    const std::string token = cookie.substr(std::string("yuzu_session=").size());
    httplib::Request req;
    req.set_header("Cookie", cookie);
    const auto session = h.auth_mgr.validate_session(token, SessionTouch::kSlide);
    REQUIRE(session.has_value());

    auto fx_for = [&](bool oidc_arm) {
        return std::make_unique<yuzu::test::ApproverRouteFixture>(
            h.auth_mgr, *h.auth_db.get(),
            [&h, oidc_arm](const httplib::Request& r, const auth::Session& s) {
                return oidc_arm ? h.auth_mgr.read_durable_mfa_proof(
                                      AuthRoutes::extract_session_cookie(r), s.username)
                                : h.auth_routes->durable_mfa_proof_for(r, s);
            });
    };
    const auto degrade = [&](const char* op) {
        return metrics.counter("yuzu_auth_session_store_degrade_total", {{"op", op}}).value();
    };

    h.sessions->set_binding_validation_memo_for_test(std::chrono::milliseconds{0});
    h.sessions->set_binding_validation_inconclusive_for_test(true);

    // The raw read serves the row and says its binding was not confirmed.
    const auto raw = h.auth_mgr.read_durable_mfa_proof(token, "admin");
    CHECK(raw.source == auth::DurableMfaProof::Source::kRow);
    CHECK(raw.guard_unverified);
    CHECK(h.sessions->rebind_guard_ok());

    const double validate_before = degrade("validate");
    const double latch_before = degrade("rebind_guard");
    const auto local = h.auth_routes->durable_mfa_proof_for(req, *session);
    CHECK(local.source == auth::DurableMfaProof::Source::kUnavailable);
    CHECK_FALSE(local.binding_untrusted); // transient: the caller keeps its retry hint
    CHECK(degrade("validate") == validate_before + 1.0);
    CHECK(degrade("rebind_guard") == latch_before);

    {
        auto fx = fx_for(false);
        const auto ticket = fx->submit();
        auto res = fx->decide("approve", ticket, token);
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(fx->status_of(ticket) == "pending");
        const auto body = nlohmann::json::parse(res->body);
        CHECK(body.at("error").at("retry_after_ms") == 5000);
    }
    { // an SSO approver's direct read is not refused for it
        auto fx = fx_for(true);
        const auto ticket = fx->submit();
        auto res = fx->decide("approve", ticket, token);
        REQUIRE(res);
        CHECK(res->status == 200);
    }

    // The next read validates afresh: the local approver is admitted again, and a confirmed read
    // counts no degrade.
    h.sessions->set_binding_validation_inconclusive_for_test(false);
    const double validate_unverified = degrade("validate");
    {
        auto fx = fx_for(false);
        const auto ticket = fx->submit();
        auto res = fx->decide("approve", ticket, token);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(fx->status_of(ticket) == "approved");
    }
    CHECK(degrade("validate") == validate_unverified);
}

// Enrol then approve at once, through the real enrolment route and the real approval route:
// the proof's instant precedes mfa_enrolled_at (it was captured before the enrolling UPDATE),
// which the generation-bound approver gate admits by equality. This is the route-level proof for
// the /login/mfa/enroll path; the Settings path is the sibling case in test_settings_routes_mfa.cpp
// and the hand-stamped one is test_approval_routes.cpp's I14.
TEST_CASE("enrol via /login/mfa/enroll then approve at once passes the real approver gate "
          "(#6079 T18)",
          "[pg][mfa][enroll][routes][auth_routes][binding][approval_routes]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    yuzu::test::ApproverRouteFixture fx(h.auth_mgr, *h.auth_db.get(),
                                        [&h](const httplib::Request& req, const auth::Session& s) {
                                            return h.auth_routes->durable_mfa_proof_for(req, s);
                                        });

    std::vector<SeenProof> seen;
    record_proofs(h, seen);
    auto step1 =
        h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword1"}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    const auto body = nlohmann::json::parse(step1->body);
    auto enrol =
        h.sink.Post("/login/mfa/enroll",
                    form({{"mfa_pending_token", body.at("mfa_pending_token").get<std::string>()},
                          {"code", h.totp_at(body.at("secret_base32").get<std::string>(), 0)}}),
                    "application/x-www-form-urlencoded");
    REQUIRE(enrol);
    REQUIRE(enrol->status == 200);
    const auto token = cookie_token_of(*enrol);
    REQUIRE(seen.size() == 1);
    const auto st = h.auth_db->mfa_status("admin");
    REQUIRE(st.has_value());
    // the case the timestamp rule refused
    REQUIRE(seen[0].proof.verified_ms <= enrolled_ms(h.auth_db, "admin"));

    const auto approve_ticket = fx.submit();
    auto approved = fx.decide("approve", approve_ticket, token);
    REQUIRE(approved);
    CHECK(approved->status == 200);
    CHECK(fx.status_of(approve_ticket) == "approved");
    const auto reject_ticket = fx.submit();
    auto rejected = fx.decide("reject", reject_ticket, token);
    REQUIRE(rejected);
    CHECK(rejected->status == 200);
    CHECK(fx.status_of(reject_ticket) == "rejected");
}

TEST_CASE("POST /login enrol-init on a CSPRNG fault: 503, counted as mfa_enroll prng_failure, "
          "not as a store outage (#6995)",
          "[pg][mfa][enroll][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto res = [&] {
        yuzu::test::ForcedCsprngFailure forced;
        auto r = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                             "application/x-www-form-urlencoded");
        // Proves the TOTP-secret draw was reached and consumed the hook, so the 503 below is
        // the CSPRNG path and not an unrelated earlier failure.
        REQUIRE_FALSE(yuzu::server::test_hooks::is_failure_forced_for_this_thread());
        return r;
    }();
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
    CHECK(res->body.find(R"("otpauth_uri")") == std::string::npos);
    CHECK(h.count_audits("mfa.enroll.required", "alice") >= 1);

    CHECK(prng_failures(h, "mfa_enroll") == 1.0);
    CHECK(prng_failures(h, "mfa_recovery") == 0.0);
    // The misattribution being removed: no store-outage counter moves.
    CHECK(secret_unavailable(h, "login") == 0.0);
    CHECK(read_degrade(h, "login", "query_error") == 0.0);

    // Nothing was written: the retry enrols normally.
    auto retry = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(retry);
    CHECK(retry->status == 202);
    CHECK(prng_failures(h, "mfa_enroll") == 1.0);
}

TEST_CASE("POST /login/mfa/enroll on a recovery-code CSPRNG fault: 503, enrolment rolled back, "
          "counted as mfa_recovery prng_failure (#6995)",
          "[pg][mfa][enroll][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    const std::string pending = body.at("mfa_pending_token");
    const std::string secret = body.at("secret_base32");
    const auto code = h.totp_at(secret, 0);

    auto step2 = [&] {
        yuzu::test::ForcedCsprngFailure forced;
        auto r = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
        REQUIRE_FALSE(yuzu::server::test_hooks::is_failure_forced_for_this_thread());
        return r;
    }();
    REQUIRE(step2);
    CHECK(step2->status == 503);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    CHECK(h.count_audits("mfa.enroll.failed", "alice") >= 1);
    CHECK(h.count_audits("auth.login", "alice") == 0);

    CHECK(prng_failures(h, "mfa_recovery") == 1.0);
    CHECK(prng_failures(h, "mfa_enroll") == 0.0);
    CHECK(secret_unavailable(h, "mfa_enroll") == 0.0);

    // Rolled back: still not enrolled, no recovery codes.
    auto status = h.auth_db->mfa_status("alice");
    REQUIRE(status.has_value());
    CHECK_FALSE(status->enrolled);
    CHECK(status->recovery_codes_remaining == 0);
}

TEST_CASE("POST /login/mfa/enroll on a store write fault still counts as a store outage, not a "
          "CSPRNG fault (#6995 control)",
          "[pg][mfa][enroll][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    const std::string pending = body.at("mfa_pending_token");
    const auto code = h.totp_at(body.at("secret_base32"), 0);

    {
        yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult fn{PQexec(
            conn.get(),
            "CREATE OR REPLACE FUNCTION test_block_users_update() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'test-induced write failure'; END; $$ LANGUAGE plpgsql")};
        REQUIRE(fn.ok());
        yuzu::server::pg::PgResult trg{PQexec(
            conn.get(), "CREATE TRIGGER test_block_users_update_trg BEFORE UPDATE ON auth.users "
                       "FOR EACH ROW EXECUTE FUNCTION test_block_users_update()")};
        REQUIRE(trg.ok());
    }

    auto step2 = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 503);
    CHECK(secret_unavailable(h, "mfa_enroll") == 1.0);
    CHECK(prng_failures(h, "mfa_enroll") == 0.0);
    CHECK(prng_failures(h, "mfa_recovery") == 0.0);
}

// #6995: the new series must exist from boot (a first scrape and absent() alerts see 0, not a
// missing series). The harness above creates counters on first use, so it cannot prove this;
// pin the registration in server.cpp the way the `route="approval"` seed is pinned.
TEST_CASE("server.cpp pre-seeds the MFA CSPRNG-failure series and route=\"mfa_recovery\" at boot "
          "(#6995)",
          "[mfa][routes][auth_routes][wiring]") {
    // The site and metric names are the wire contract the docs and alerts quote.
    CHECK(yuzu::server::mfa_entropy::kMetric == "yuzu_secure_random_failure_total");
    CHECK(yuzu::server::mfa_entropy::kReason == "prng_failure");
    CHECK(yuzu::server::mfa_entropy::kSiteEnroll == "mfa_enroll");
    CHECK(yuzu::server::mfa_entropy::kSiteRecovery == "mfa_recovery");
    // The pre-seed covers EVERY site, not only the two MFA ones (SRE-1): a series first created at
    // its first fault starts at 1 with no earlier sample, so a lone first fault would not trip
    // rate(...[5m]) > 0.
    {
        const auto& all = yuzu::server::mfa_entropy::kAllSites;
        CHECK(all.size() == 6);
        for (const std::string_view want : {"api_token", "api_token_htmx", "device_token",
                                            "engine_principal", "mfa_enroll", "mfa_recovery"}) {
            INFO(want);
            CHECK(std::find(all.begin(), all.end(), want) != all.end());
        }
    }

    const std::string& src = yuzu::test::source_scan::comment_free_source("server.cpp");

    // (a) a seeding loop over BOTH sites, using the one header's names.
    const auto describe = src.find("metrics_.describe(\"yuzu_secure_random_failure_total\"");
    REQUIRE(describe != std::string::npos);
    const auto loop = src.find("for (auto site :", describe);
    REQUIRE(loop != std::string::npos);
    const auto counter = src.find("metrics_.counter(std::string{mfa_entropy::kMetric}", loop);
    REQUIRE(counter != std::string::npos);
    const std::string seeded = src.substr(loop, counter - loop);
    CHECK(seeded.find("mfa_entropy::kAllSites") != std::string::npos);
    // The seed carries the reason the handlers count under; a mismatch seeds a different series.
    const auto seed_end = src.find(");", counter);
    REQUIRE(seed_end != std::string::npos);
    CHECK(src.substr(counter, seed_end - counter).find("mfa_entropy::kReason") !=
          std::string::npos);

    // (b) route="mfa_recovery" is in the secret_unavailable seed loop.
    const auto su_describe = src.find("metrics_.describe(\"yuzu_auth_secret_unavailable_total\"");
    REQUIRE(su_describe != std::string::npos);
    const auto su_loop = src.find("for (auto route :", su_describe);
    REQUIRE(su_loop != std::string::npos);
    const auto su_counter =
        src.find("metrics_.counter(\"yuzu_auth_secret_unavailable_total\"", su_loop);
    REQUIRE(su_counter != std::string::npos);
    CHECK(src.substr(su_loop, su_counter - su_loop).find("\"mfa_recovery\"") !=
          std::string::npos);
}

// The four token sites still count this metric INLINE (not through mfa_entropy::count), so the
// kAllSites entries for them are only as good as the call sites. `labels_key` is ORDER-sensitive
// (Labels is a vector of pairs), so a site rewritten as {site, reason} would silently create a second
// series next to the pre-seeded one. Pin the ADJACENT `{reason, site}` text, not just the site literal.
TEST_CASE("every pre-seeded yuzu_secure_random_failure_total token site is still emitted with the "
          "pre-seeded label order at its call site (#6995)",
          "[mfa][routes][auth_routes][wiring]") {
    using yuzu::test::source_scan::comment_free_source;
    const std::pair<const char*, const char*> kSiteFile[] = {
        {"rest_api_v1.cpp", "api_token"},        {"mcp_server.cpp", "api_token"},
        {"rest_api_v1.cpp", "engine_principal"}, {"rest_api_v1.cpp", "device_token"},
        {"settings_routes.cpp", "api_token_htmx"},
    };
    for (const auto& [file, site] : kSiteFile) {
        INFO(file << " " << site);
        const std::string needle =
            std::string("{\"reason\", \"prng_failure\"}, {\"site\", \"") + site + "\"}";
        CHECK(comment_free_source(file).find(needle) != std::string::npos);
    }
}

// The REVERSE direction: a fifth inline site added without touching mfa_entropy_signal.hpp would start
// at 1 with no earlier sample, reopening the first-fault gap the pre-seed closes (SRE-1). Find EVERY
// inline `{"reason", "prng_failure"}, {"site", "<x>"}` in server/core/src and require `<x>` to be listed
// in kAllSites.
TEST_CASE("every inline yuzu_secure_random_failure_total site in server/core/src is in kAllSites "
          "(#6995)",
          "[mfa][routes][auth_routes][wiring]") {
    namespace fs = std::filesystem;
    const std::string marker = "{\"reason\", \"prng_failure\"}, {\"site\", \"";
    const auto& all = yuzu::server::mfa_entropy::kAllSites;
    std::size_t found = 0;
    for (const auto& entry : fs::recursive_directory_iterator(YUZU_SERVER_SRC_DIR)) {
        if (!entry.is_regular_file())
            continue;
        const auto ext = entry.path().extension().string();
        if (ext != ".cpp" && ext != ".hpp")
            continue;
        // Cheap prefilter on the raw bytes: only a file that mentions the reason can hold a site.
        {
            std::ifstream in(entry.path(), std::ios::binary);
            std::ostringstream raw;
            raw << in.rdbuf();
            if (raw.str().find("prng_failure") == std::string::npos)
                continue;
        }
        const auto rel = fs::relative(entry.path(), YUZU_SERVER_SRC_DIR).generic_string();
        const std::string& src = yuzu::test::source_scan::comment_free_source(rel);
        for (auto pos = src.find(marker); pos != std::string::npos;
             pos = src.find(marker, pos + marker.size())) {
            const auto start = pos + marker.size();
            const auto end = src.find('"', start);
            REQUIRE(end != std::string::npos);
            const std::string_view site{src.data() + start, end - start};
            INFO(rel << ": site \"" << site << "\"");
            CHECK(std::find(all.begin(), all.end(), site) != all.end());
            ++found;
        }
    }
    // The four token sites (five literals across rest_api_v1.cpp, mcp_server.cpp, settings_routes.cpp
    // = api_token x2, engine_principal, device_token, api_token_htmx). Guards against the scan going
    // silent (e.g. the directory macro pointing somewhere empty).
    CHECK(found >= 5);
}

TEST_CASE("POST /login enrol-init on a STORE write fault counts a store outage, not a CSPRNG fault "
          "(#6995 control)",
          "[pg][mfa][enroll][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    // Only the TOTP-secret mint changes mfa_totp_secret, so login bookkeeping is unaffected.
    yuzu::test::block_users_update_when(h.auth_db.dsn(), "NEW.mfa_totp_secret IS DISTINCT FROM OLD.mfa_totp_secret");

    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
    // A real store fault keeps BOTH store counters, exactly as before #6995 ...
    CHECK(secret_unavailable(h, "login") == 1.0);
    CHECK(read_degrade(h, "login", "query_error") == 1.0);
    // ... and never moves the entropy counter. This is the mutation that mattered: if the entropy
    // test were widened to "any store-unavailable error", a database outage would page as an RNG
    // failure.
    CHECK(prng_failures(h, "mfa_enroll") == 0.0);
    CHECK(prng_failures(h, "mfa_recovery") == 0.0);
}

#ifndef _WIN32
TEST_CASE("POST /login/mfa/enroll on a recovery-code SALT-draw failure: 503, audited, counted as "
          "mfa_recovery prng_failure, enrolment rolled back (#6995, was a bare 500)",
          "[pg][mfa][enroll][routes][auth_routes][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step1->status == 202);
    auto body = nlohmann::json::parse(step1->body);
    const std::string pending = body.at("mfa_pending_token");
    const auto code = h.totp_at(body.at("secret_base32"), 0);

    auto step2 = [&] {
        yuzu::test::FailNthSaltDraw fail{1}; // the first recovery code's salt
        auto r = h.sink.Post("/login/mfa/enroll",
                             form({{"mfa_pending_token", pending}, {"code", code}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(fail.fired());
        return r;
    }();
    // Before the catch in regenerate_recovery_codes_locked the exception escaped to httplib: a bare
    // 500 with no body, no audit row, no event and no counter.
    REQUIRE(step2);
    CHECK(step2->status == 503);
    CHECK(step2->get_header_value("Set-Cookie").empty());
    CHECK_FALSE(step2->body.empty());
    CHECK(h.count_audits("mfa.enroll.failed", "alice") >= 1);
    CHECK(h.count_audits("auth.login", "alice") == 0);

    CHECK(prng_failures(h, "mfa_recovery") == 1.0);
    CHECK(prng_failures(h, "mfa_enroll") == 0.0);
    CHECK(secret_unavailable(h, "mfa_enroll") == 0.0);

    auto status = h.auth_db->mfa_status("alice");
    REQUIRE(status.has_value());
    CHECK_FALSE(status->enrolled);
    CHECK(status->recovery_codes_remaining == 0);
}

// ---------------------------------------------------------------------------
// WP03 F8/F15: durable per-account MFA failure budget
// ---------------------------------------------------------------------------
namespace {
bool audit_detail_contains(AuthRoutesHarness& h, const std::string& action,
                           const std::string& needle) {
    AuditQuery q;
    q.action = action;
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    for (const auto& r : *rows)
        if (r.detail.find(needle) != std::string::npos)
            return true;
    return false;
}
} // namespace

TEST_CASE("POST /login/mfa: wrong codes across re-minted pending tokens lock the account "
          "(F15), and a valid code is then refused",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");

    // One wrong code per FRESH pending token: the per-token cap (5) is never reached, so
    // only the per-account budget can stop this.
    for (int i = 0; i < 3; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        auto r = h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    CHECK(h.count_audits("auth.mfa.lockout.applied", "admin") == 1);

    // The CORRECT code on a fresh token is refused while locked: no cookie, honest audit.
    const auto pending = login_pending(h, "admin", "adminpassword1");
    auto locked = h.sink.Post("/login/mfa",
                              form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 1)}}),
                              "application/x-www-form-urlencoded");
    REQUIRE(locked);
    CHECK(locked->status == 401);
    CHECK(locked->get_header_value("Set-Cookie").empty());
    CHECK(audit_detail_contains(h, "mfa.login.failed", "mfa locked"));
}

TEST_CASE("POST /login/mfa: a password success does not reset the MFA failure budget (F15)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    h.cfg.auth_lockout_window_secs = 900;
    h.enroll_mfa("admin");
    for (int i = 0; i < 2; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                    "application/x-www-form-urlencoded");
    }
    login_pending(h, "admin", "adminpassword1"); // a further password success
    auto st = h.auth_db->mfa_lockout_status("admin");
    REQUIRE(st.has_value());
    CHECK(st->failed_count == 2);
}

namespace {
/// Expire the MFA lock DB-side (no sleeping): the window has "passed" 1 h ago.
void expire_mfa_lock(const std::string& dsn) {
    yuzu::server::pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(
        conn.get(),
        "UPDATE auth.users SET mfa_locked_until = now() - interval '1 hour', "
        "mfa_last_attempt_at = now() - interval '1 hour'")};
    REQUIRE(r.ok());
}
} // namespace

TEST_CASE("POST /login/mfa: a correct code after the lock window has passed succeeds (F15)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");
    for (int i = 0; i < 3; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                    "application/x-www-form-urlencoded");
    }
    {
        auto st = h.auth_db->mfa_lockout_status("admin");
        REQUIRE(st.has_value());
        REQUIRE(st->locked); // the lock really armed before we expire it
        const auto pending = login_pending(h, "admin", "adminpassword1");
        auto still = h.sink.Post("/login/mfa",
                                 form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 1)}}),
                                 "application/x-www-form-urlencoded");
        REQUIRE(still);
        CHECK(still->status == 401);
    }
    expire_mfa_lock(h.auth_db.dsn());
    const auto pending = login_pending(h, "admin", "adminpassword1");
    auto ok = h.sink.Post("/login/mfa",
                          form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 1)}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("POST /login/mfa/stepup: wrong codes lock step-up for the account (F8)",
          "[pg][mfa][stepup][routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);

    for (int i = 0; i < 3; ++i) {
        auto r = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", "000000"}}),
                                 "application/x-www-form-urlencoded", {{"Cookie", cookie}});
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    CHECK(h.count_audits("auth.mfa.lockout.applied", "admin") == 1);

    auto locked = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", "000000"}}),
                                  "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(locked);
    CHECK(locked->status == 401);
    CHECK(audit_detail_contains(h, "mfa.step_up.failed", "mfa locked"));
}


TEST_CASE("POST /login/mfa: an attempt that cannot be counted is never verified (503, fail closed)",
          "[pg][mfa][routes][auth_routes][lockout][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");
    const auto pending = login_pending(h, "admin", "adminpassword1");
    // Break ONLY the budget write: every other users write passes.
    yuzu::test::block_users_update_when(h.auth_db.dsn(),
                                        "NEW.mfa_failed_count IS DISTINCT FROM OLD.mfa_failed_count");
    // A VALID code: if the handler verified before counting, this would mint a session.
    auto r = h.sink.Post("/login/mfa",
                         form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 1)}}),
                         "application/x-www-form-urlencoded");
    REQUIRE(r);
    CHECK(r->status == 503);
    CHECK(r->get_header_value("Set-Cookie").empty());
    CHECK(audit_detail_contains(h, "mfa.login.failed", "could not be counted"));
}

TEST_CASE("POST /login/mfa/stepup: an attempt that cannot be counted is never verified (503)",
          "[pg][mfa][stepup][routes][lockout][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");
    const auto cookie = login_with_mfa(h, "admin", "adminpassword1", secret);
    yuzu::test::block_users_update_when(h.auth_db.dsn(),
                                        "NEW.mfa_failed_count IS DISTINCT FROM OLD.mfa_failed_count");
    auto r = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", "000000"}}),
                             "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(r);
    CHECK(r->status == 503); // 503, never the 401 of an ordinary wrong code
    CHECK(audit_detail_contains(h, "mfa.step_up.failed", "could not be counted"));
    // Recovery-code shaped input takes the same gate.
    auto rc = h.sink.dispatch("POST", "/login/mfa/stepup", form({{"code", "AAAA-BBBB-CCCC-DDDD"}}),
                              "application/x-www-form-urlencoded", {{"Cookie", cookie}});
    REQUIRE(rc);
    CHECK(rc->status == 503);
}

TEST_CASE("POST /login/mfa: a verified code refunds its own reservation only",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    const auto secret = h.enroll_mfa("admin");
    auto p1 = login_pending(h, "admin", "adminpassword1");
    h.sink.Post("/login/mfa", form({{"mfa_pending_token", p1}, {"code", "000000"}}),
                "application/x-www-form-urlencoded");
    // The threshold-th reservation arms the lock but the code is still verified; success must
    // give back just that one reservation: the earlier failure stays counted, the lock lifts.
    auto p2 = login_pending(h, "admin", "adminpassword1");
    auto ok = h.sink.Post("/login/mfa",
                          form({{"mfa_pending_token", p2}, {"code", h.totp_at(secret, 1)}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
    auto st = h.auth_db->mfa_lockout_status("admin");
    REQUIRE(st.has_value());
    CHECK(st->failed_count == 1);
    CHECK_FALSE(st->locked);
}

TEST_CASE("POST /login/mfa: a concurrent burst of wrong codes verifies at most `threshold` of them",
          "[pg][mfa][routes][auth_routes][lockout][concurrency]") {
    AuthRoutesHarness h;
    const int threshold = 3;
    h.cfg.auth_lockout_threshold = threshold;
    h.cfg.auth_lockout_window_secs = 900;
    h.enroll_mfa("admin");
    constexpr int kThreads = 12;
    std::vector<std::string> pendings;
    for (int i = 0; i < kThreads; ++i)
        pendings.push_back(login_pending(h, "admin", "adminpassword1"));
    std::vector<int> statuses(kThreads, 0);
    std::vector<std::thread> ts;
    for (int i = 0; i < kThreads; ++i)
        ts.emplace_back([&, i] {
            auto r = h.sink.Post("/login/mfa",
                                 form({{"mfa_pending_token", pendings[i]}, {"code", "000000"}}),
                                 "application/x-www-form-urlencoded");
            if (r)
                statuses[i] = r->status;
        });
    for (auto& t : ts)
        t.join();
    for (int s : statuses)
        CHECK(s == 401);
    // Only `threshold` guesses reached verification; the rest were refused as locked.
    AuditQuery q;
    q.action = "mfa.login.failed";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    int verified_wrong = 0, locked = 0;
    for (const auto& r : *rows) {
        if (r.detail.find("totp code rejected") != std::string::npos)
            ++verified_wrong;
        if (r.detail.find("mfa locked") != std::string::npos)
            ++locked;
    }
    CHECK(verified_wrong == threshold);
    CHECK(locked == kThreads - threshold);
    CHECK(h.count_audits("auth.mfa.lockout.applied", "admin") == 1);
}


TEST_CASE("MFA budget: threshold 0 does NOT disable it (falls back to 5 / default window)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 0; // password lockout off
    h.enroll_mfa("admin");
    for (int i = 0; i < 5; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                    "application/x-www-form-urlencoded");
    }
    auto st = h.auth_db->mfa_lockout_status("admin");
    REQUIRE(st.has_value());
    CHECK(st->locked);
    CHECK(h.count_audits("auth.mfa.lockout.applied", "admin") == 1);
}

TEST_CASE("MFA budget: wrong RECOVERY codes spend the same budget",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    h.enroll_mfa("admin");
    for (int i = 0; i < 2; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        auto r = h.sink.Post("/login/mfa",
                             form({{"mfa_pending_token", pending}, {"code", "AAAA-BBBB-CCCC-DDDD"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 401);
    }
    auto st = h.auth_db->mfa_lockout_status("admin");
    REQUIRE(st.has_value());
    CHECK(st->locked);
}

TEST_CASE("MFA budget: operator unlock, admin reset and break-glass arming all lift the lock",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    h.enroll_mfa("admin");
    auto lock = [&] {
        for (int i = 0; i < 2; ++i) {
            const auto pending = login_pending(h, "admin", "adminpassword1");
            h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                        "application/x-www-form-urlencoded");
        }
        auto st = h.auth_db->mfa_lockout_status("admin");
        REQUIRE(st.has_value());
        REQUIRE(st->locked);
    };
    auto unlocked = [&] {
        auto st = h.auth_db->mfa_lockout_status("admin");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->locked);
        CHECK(st->failed_count == 0);
    };
    lock();
    REQUIRE(h.auth_db->clear_account_lockouts("admin").has_value()); // REST + MCP unlock
    unlocked();
    lock();
    h.admin_reset("admin", "adminpassword2"); // admin reset
    unlocked();
    h.sink.Post("/login", form({{"username", "admin"}, {"password", "adminpassword2"}}),
                "application/x-www-form-urlencoded");
    for (int i = 0; i < 2; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword2");
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                    "application/x-www-form-urlencoded");
    }
    REQUIRE(h.auth_db->mfa_lockout_status("admin")->locked);
    REQUIRE(h.auth_db->arm_break_glass("admin", 60).has_value()); // out-of-band recovery
    unlocked();
}

TEST_CASE("POST /login answers a uniform 429 when the PBKDF2 budget is full (perf-F1)",
          "[pg][mfa][routes][auth_routes][concurrency]") {
    AuthRoutesHarness h;
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8); // break-glass floor 2, main share 6 (unauthenticated 3, authenticated 3)
    auto held = yuzu::test::fill_pbkdf2_budget(budget);
    REQUIRE(held.size() == 8);
    // Same shape for a real and an unknown username: no enumeration through the refusal.
    for (const char* user : {"alice", "no-such-user-xyz"}) {
        auto r = h.sink.Post("/login", form({{"username", user}, {"password", "whatever"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 429);
        CHECK(r->get_header_value("Retry-After") == "2");
        CHECK(r->get_header_value("Set-Cookie").empty());
    }
    held.clear(); // free every slot
    auto ok = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("reserve_mfa_attempt SQL: `reserved` comes from the pre-update lock state, not timestamps",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    // Two reservations inside ONE transaction share now(). The second must see the lock the first
    // armed and report reserved=false; a `mfa_last_attempt_at = now()` derivation reads it as
    // reserved (a verification admitted past a live lock).
    yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::PgResult{PQexec(conn.get(), "BEGIN")}.ok());
    const char* params[3] = {"1", "900", "admin"}; // threshold 1: one reservation arms the lock
    auto run = [&] {
        return yuzu::server::pg::PgResult{PQexecParams(
            conn.get(), yuzu::server::auth_sql::kReserveMfaAttemptSql, 3, nullptr, params,
            nullptr, nullptr, 0)};
    };
    auto first = run();
    REQUIRE(PQresultStatus(first.get()) == PGRES_TUPLES_OK);
    REQUIRE(PQntuples(first.get()) == 1);
    CHECK(std::string(PQgetvalue(first.get(), 0, 1)) == "t"); // reserved
    CHECK(std::string(PQgetvalue(first.get(), 0, 2)) == "t"); // locked by it
    auto second = run();
    REQUIRE(PQresultStatus(second.get()) == PGRES_TUPLES_OK);
    CHECK(std::string(PQgetvalue(second.get(), 0, 1)) == "f"); // NOT reserved: row was locked
    CHECK(std::string(PQgetvalue(second.get(), 0, 0)) == "1"); // and nothing was spent
    // Control: the retired derivation, `mfa_last_attempt_at = now()`, reads this LOCKED row as
    // "reserved" inside the same transaction. That is the defect the pre-update CTE removes.
    yuzu::server::pg::PgResult old_way{PQexec(
        conn.get(),
        "SELECT (mfa_last_attempt_at = now()) FROM auth.users WHERE username = 'admin'")};
    REQUIRE(PQresultStatus(old_way.get()) == PGRES_TUPLES_OK);
    CHECK(std::string(PQgetvalue(old_way.get(), 0, 0)) == "t");
    yuzu::server::pg::PgResult rb{PQexec(conn.get(), "ROLLBACK")};
}

TEST_CASE("PBKDF2 budget exhaustion is a uniform 429 for locked and unlocked accounts alike",
          "[pg][mfa][routes][auth_routes][lockout][concurrency]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    h.enroll_mfa("admin");
    // Lock admin's second factor AND alice's password.
    for (int i = 0; i < 2; ++i) {
        const auto pending = login_pending(h, "admin", "adminpassword1");
        h.sink.Post("/login/mfa", form({{"mfa_pending_token", pending}, {"code", "000000"}}),
                    "application/x-www-form-urlencoded");
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                    "application/x-www-form-urlencoded");
    }
    REQUIRE(h.auth_db->mfa_lockout_status("admin")->locked);
    REQUIRE(pw_locked(*h.auth_db, "alice"));
    const auto p_locked = login_pending(h, "admin", "adminpassword1"); // taken before saturating
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8);
    auto held = yuzu::test::fill_pbkdf2_budget(budget);
    REQUIRE(held.size() == 8);
    // Locked password account, unlocked password account, unknown name: all 429.
    for (const char* user : {"alice", "admin", "no-such-user-xyz"}) {
        auto r = h.sink.Post("/login", form({{"username", user}, {"password", "adminpassword1"}}),
                             "application/x-www-form-urlencoded");
        REQUIRE(r);
        CHECK(r->status == 429);
    }
    // Locked second factor + recovery-shaped code: 429, not the locked 401.
    auto rl = h.sink.Post("/login/mfa",
                          form({{"mfa_pending_token", p_locked}, {"code", "AAAA-BBBB-CCCC-DDDD"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(rl);
    CHECK(rl->status == 429);
}

TEST_CASE("POST /login/mfa: a 429 on a recovery code leaves the pending token usable",
          "[pg][mfa][routes][auth_routes][concurrency]") {
    AuthRoutesHarness h;
    const auto secret = h.enroll_mfa("admin");
    const auto pending = login_pending(h, "admin", "adminpassword1");
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8);
    auto held = yuzu::test::fill_pbkdf2_budget(budget); // every lane full
    REQUIRE(held.size() == 8);
    auto busy = h.sink.Post("/login/mfa",
                            form({{"mfa_pending_token", pending}, {"code", "AAAA-BBBB-CCCC-DDDD"}}),
                            "application/x-www-form-urlencoded");
    REQUIRE(busy);
    CHECK(busy->status == 429);
    held.clear();
    auto ok = h.sink.Post("/login/mfa",
                          form({{"mfa_pending_token", pending}, {"code", h.totp_at(secret, 1)}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200); // the same token still works: the Retry-After hint is honest
}


// ---------------------------------------------------------------------------
// #8215 (PR A): the password attempt is RESERVED in the database before it is verified
// ---------------------------------------------------------------------------
namespace {
/// Run `body` while another connection holds an exclusive lock on auth.users, so every statement
/// that reaches the table parks on it (a stalled or contended store).
template <typename F>
void with_users_table_locked(const std::string& dsn, F&& body) {
    yuzu::server::pg::PgConn locker{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(yuzu::server::pg::PgResult{PQexec(locker.get(), "BEGIN")}.ok());
    REQUIRE(yuzu::server::pg::PgResult{
        PQexec(locker.get(), "LOCK TABLE auth.users IN ACCESS EXCLUSIVE MODE")}.ok());
    body();
    (void)yuzu::server::pg::PgResult{PQexec(locker.get(), "COMMIT")};
}

void exec_sql(const std::string& dsn, const std::string& sql) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    yuzu::server::pg::PgResult r{PQexec(c.get(), sql.c_str())};
    REQUIRE(r.ok());
}
} // namespace

TEST_CASE("reserve_password_attempt: exactly `threshold` reservations succeed, the rest are locked, "
          "and the arming reservation is reported exactly once",
          "[pg][mfa][routes][auth_routes][lockout][concurrency]") {
    AuthRoutesHarness h;
    constexpr int kThreshold = 4;
    constexpr int kThreads = 24;
    // A SECOND connection pool on the same database stands for a second replica: the row lock,
    // not any per-process state, is what makes the budget hold.
    yuzu::server::pg::PgPool pool2{yuzu::server::pg::PgPool::Options{.conninfo = h.auth_db.dsn(), .size = 4}};
    std::atomic<int> reserved{0}, locked_out{0}, just_locked{0};
    std::atomic<int> highest{0};
    std::vector<yuzu::test::JoiningThread> ts;
    for (int i = 0; i < kThreads; ++i)
        ts.emplace_back([&, i] {
            // Half the attempts go through the harness's AuthDB, half through a raw statement
            // on the second pool: the same SQL, the same row.
            if (i % 2 == 0) {
                auto r = pw_reserve(*h.auth_db, "alice", kThreshold, 900);
                if (!r)
                    return;
                (r->reserved ? reserved : locked_out)++;
                if (r->source_armed)
                    ++just_locked;
                int cur = highest.load();
                while (r->failed_count > cur && !highest.compare_exchange_weak(cur, r->failed_count)) {}
            } else {
                auto lease = pool2.try_acquire_for(std::chrono::seconds(5));
                if (!lease)
                    return;
                auto begin = yuzu::server::pg::exec_params(lease.get(), "BEGIN",
                                                           std::vector<std::string>{});
                auto row = yuzu::server::pg::exec_params(
                    lease.get(), yuzu::server::auth_sql::kLockUserRowSql,
                    std::vector<std::string>{"alice"});
                if (row.status() != PGRES_TUPLES_OK || PQntuples(row.get()) != 1)
                    return;
                const std::vector<std::string> params{PQgetvalue(row.get(), 0, 0),
                                                      kTestSource,
                                                      std::to_string(kThreshold),
                                                      "100",
                                                      "900",
                                                      "30"};
                auto res = yuzu::server::pg::exec_params(
                    lease.get(), yuzu::server::auth_sql::kReservePasswordAttemptSql, params);
                if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1)
                    return;
                const bool was_reserved = std::string(PQgetvalue(res.get(), 0, 2)) == "t";
                const bool armed = std::string(PQgetvalue(res.get(), 0, 4)) == "t";
                auto commit = yuzu::server::pg::exec_params(lease.get(), "COMMIT",
                                                            std::vector<std::string>{});
                (was_reserved ? reserved : locked_out)++;
                if (armed)
                    ++just_locked;
            }
        });
    ts.clear(); // join
    CHECK(reserved.load() == kThreshold);                // at most `threshold` would ever hash
    CHECK(locked_out.load() == kThreads - kThreshold);   // every other attempt was refused
    CHECK(just_locked.load() == 1);                      // the arm is reported to ONE attempt
    auto st = h.auth_db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK(pw_locked(*h.auth_db, "alice"));
    CHECK(st->failed_count == kThreshold); // refused attempts spend nothing
}

TEST_CASE("reserve_password_attempt: an expired lock restarts the count at 1; a live lock changes "
          "nothing; an unknown name returns zero rows and creates none",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    for (int i = 0; i < 3; ++i)
        REQUIRE(pw_reserve(*h.auth_db, "alice", 3, 900).has_value());
    auto live = pw_reserve(*h.auth_db, "alice", 3, 900);
    REQUIRE(live.has_value());
    CHECK_FALSE(live->reserved);
    CHECK(live->refused == yuzu::server::AuthDB::LockScope::kSource);
    CHECK(live->failed_count == 3); // a live lock spends nothing
    // The lock expires (the database clock, not ours).
    exec_sql(h.auth_db.dsn(),
             "UPDATE auth.users SET locked_until = now() - interval '1 second' WHERE username = 'alice'");
    exec_sql(h.auth_db.dsn(),
             "UPDATE auth.login_source_attempts SET locked_until = now() - interval '1 second'");
    auto restart = pw_reserve(*h.auth_db, "alice", 3, 900);
    REQUIRE(restart.has_value());
    CHECK(restart->reserved);
    CHECK(restart->failed_count == 1); // restarted, not 4
    CHECK(restart->refused == yuzu::server::AuthDB::LockScope::kNone);
    CHECK_FALSE(restart->source_armed);
    // Unknown and inactive names: zero rows, reserved, count 0, no row created.
    auto ghost = pw_reserve(*h.auth_db, "no-such-user-xyz", 3, 900);
    REQUIRE(ghost.has_value());
    CHECK(ghost->reserved);
    CHECK(ghost->failed_count == 0);
    CHECK(ghost->refused == yuzu::server::AuthDB::LockScope::kNone);
    CHECK_FALSE(h.auth_db->get_user("no-such-user-xyz").has_value());
    // Lockout off / a non-positive window is refused, never fail-open.
    CHECK_FALSE(pw_reserve(*h.auth_db, "alice", 0, 900).has_value());
    CHECK_FALSE(pw_reserve(*h.auth_db, "alice", 3, 0).has_value());
}

TEST_CASE("refund_password_attempt: subtracts what the reserve returned, never resets, clamps at 0 "
          "and lifts the lock only under the threshold",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    auto count = [&] { return h.auth_db->lockout_status("alice")->failed_count; };
    auto locked = [&] { return pw_locked(*h.auth_db, "alice"); };

    SECTION("a refund does not un-count a failure reserved after this attempt") {
        auto earlier = pw_reserve(*h.auth_db, "alice", 5, 900); // A: count 1
        auto mine = pw_reserve(*h.auth_db, "alice", 5, 900);    // me: count 2
        auto later = pw_reserve(*h.auth_db, "alice", 5, 900);   // B: count 3
        REQUIRE((earlier && mine && later));
        REQUIRE(mine->failed_count == 2);
        REQUIRE(pw_refund(*h.auth_db, "alice", mine->failed_count, 5).has_value());
        CHECK(count() == 1); // B's concurrent failure stays counted
    }
    SECTION("an admin clear between reserve and refund leaves 0, never a negative") {
        (void)pw_reserve(*h.auth_db, "alice", 5, 900);
        auto mine = pw_reserve(*h.auth_db, "alice", 5, 900);
        REQUIRE(mine.has_value());
        REQUIRE(h.auth_db->clear_account_lockouts("alice").has_value());
        REQUIRE(pw_refund(*h.auth_db, "alice", mine->failed_count, 5).has_value());
        CHECK(count() == 0);
        CHECK_FALSE(locked());
    }
    SECTION("the lock lifts only when the result is back under the threshold") {
        for (int i = 0; i < 3; ++i)
            (void)pw_reserve(*h.auth_db, "alice", 3, 900);
        REQUIRE(locked());
        REQUIRE(pw_refund(*h.auth_db, "alice", 1, 3).has_value()); // 3 -> 2: under
        CHECK(count() == 2);
        CHECK_FALSE(locked());
        for (int i = 0; i < 1; ++i)
            (void)pw_reserve(*h.auth_db, "alice", 3, 900); // back to 3: locked again
        REQUIRE(locked());
    }
    SECTION("a refund after the lock-expiry restart takes the restarted count to 0") {
        for (int i = 0; i < 3; ++i)
            (void)pw_reserve(*h.auth_db, "alice", 3, 900);
        exec_sql(h.auth_db.dsn(),
                 "UPDATE auth.users SET locked_until = now() - interval '1 second' "
                 "WHERE username = 'alice'");
        exec_sql(h.auth_db.dsn(),
                 "UPDATE auth.login_source_attempts SET locked_until = now() - interval '1 second'");
        auto mine = pw_reserve(*h.auth_db, "alice", 3, 900);
        REQUIRE(mine.has_value());
        REQUIRE(mine->failed_count == 1);
        REQUIRE(pw_refund(*h.auth_db, "alice", mine->failed_count, 3).has_value());
        CHECK(count() == 0);
    }
    SECTION("a success concurrent with the arming failure: the lock lifts, the failure stays counted") {
        // Threshold 2. The correct password reserves first (count 1); a wrong one reserves second
        // (count 2) and ARMS the lock; the correct one then refunds its 1. The documented
        // residual: the lock the failure armed is lifted at once (count 1 < 2), the failure
        // itself stays counted.
        auto ok = pw_reserve(*h.auth_db, "alice", 2, 900);
        auto wrong = pw_reserve(*h.auth_db, "alice", 2, 900);
        REQUIRE((ok && wrong));
        CHECK(wrong->source_armed);
        REQUIRE(pw_refund(*h.auth_db, "alice", ok->failed_count, 2).has_value());
        CHECK(count() == 1);
        CHECK_FALSE(locked());
    }
    SECTION("a result still AT the threshold keeps the lock (an unconditional lift dies here)") {
        for (int i = 0; i < 3; ++i)
            (void)pw_reserve(*h.auth_db, "alice", 2, 900); // count 2, locked
        REQUIRE(locked());
        REQUIRE(count() == 2);
        REQUIRE(pw_refund(*h.auth_db, "alice", 1, 1).has_value()); // 1 >= threshold 1
        CHECK(count() == 1);
        CHECK(locked());
    }
    SECTION("an unknown name / nothing reserved refunds nothing") {
        CHECK(pw_refund(*h.auth_db, "no-such-user-xyz", 0, 5).has_value());
        CHECK(pw_refund(*h.auth_db, "no-such-user-xyz", 3, 5).has_value());
    }
}

TEST_CASE("a burst of wrong passwords through the route check verifies at most `threshold` of them",
          "[pg][mfa][routes][auth_routes][lockout][concurrency]") {
    AuthRoutesHarness h;
    constexpr int kThreshold = 3;
    constexpr int kThreads = 16;
    h.cfg.auth_lockout_threshold = kThreshold;
    h.cfg.auth_lockout_window_secs = 900;
    h.auth_routes->pbkdf2_budget().set_cap(64);
    h.auth_routes->pbkdf2_budget().set_per_source_cap(64);
    std::vector<PasswordCheckOutcome> outcomes(kThreads, PasswordCheckOutcome::kVerified);
    std::vector<yuzu::test::JoiningThread> ts;
    for (int i = 0; i < kThreads; ++i)
        ts.emplace_back([&, i] {
            httplib::Request req;
            req.remote_addr = "203.0.113.7";
            PasswordCheckOptions opts;
            opts.metric_route = "login";
            outcomes[i] = h.auth_routes->verify_password_with_lockout("alice", "wrong-password-1",
                                                                      req, opts).outcome;
        });
    ts.clear();
    const auto bad = std::count(outcomes.begin(), outcomes.end(), PasswordCheckOutcome::kBadCredential);
    const auto locked = std::count(outcomes.begin(), outcomes.end(), PasswordCheckOutcome::kLocked);
    CHECK(bad == kThreshold);            // the only attempts that reached the hash
    CHECK(locked == kThreads - kThreshold);
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
}

TEST_CASE("the threshold-th attempt with the CORRECT password writes no lock row and leaves no lock",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    auto attempt = [&](const char* pw) {
        auto r = h.sink.Post("/login", form({{"username", "alice"}, {"password", pw}}),
                             "application/x-www-form-urlencoded");
        return r ? r->status : -1;
    };
    CHECK(attempt("wrong-1-password") == 401);
    CHECK(attempt("wrong-2-password") == 401);
    // The attempt that WOULD have armed the lock is the right password: it reserves count 3
    // (arming), verifies, and refunds, so no applied row and no standing lock.
    CHECK(attempt("alicepassword1") == 200);
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
    CHECK(h.count_audits("auth.lockout.cleared", "alice") == 1); // there WAS a failure to clear
    auto st = h.auth_db->lockout_status("alice");
    REQUIRE(st.has_value());
    CHECK_FALSE(st->locked);
    CHECK(st->failed_count == 0);
    // A clean success at a zero counter writes no cleared row.
    CHECK(attempt("alicepassword1") == 200);
    CHECK(h.count_audits("auth.lockout.cleared", "alice") == 1);
}

TEST_CASE("an operator unlock still clears a password lock, and the lockout evidence is unchanged",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    for (int i = 0; i < 2; ++i)
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                    "application/x-www-form-urlencoded");
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
    auto locked = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                              "application/x-www-form-urlencoded");
    REQUIRE(locked);
    CHECK(locked->status == 401);
    REQUIRE(h.auth_db->clear_account_lockouts("alice").has_value());
    auto ok = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                          "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

namespace {
/// A trigger on auth.users in this test's throwaway database. `when_sql` is the trigger's raise
/// condition over OLD/NEW; every other update passes. Leaves the READ path untouched, so a build
/// that failed OPEN on a reserve error would go on to verify (and the test would see it).
void install_users_update_fault(const std::string& dsn, const std::string& when_sql) {
    exec_sql(dsn,
             "CREATE FUNCTION public.yuzu_test_users_fault() RETURNS trigger LANGUAGE plpgsql AS "
             "$f$ BEGIN IF " + when_sql + " THEN RAISE EXCEPTION 'yuzu_test_fault' "
             "USING ERRCODE = 'XX000'; END IF; RETURN NEW; END $f$; "
             "CREATE TRIGGER yuzu_test_users_fault BEFORE UPDATE ON auth.users "
             "FOR EACH ROW EXECUTE FUNCTION public.yuzu_test_users_fault()");
}

/// Hold the row lock of one account from a second connection until `release()`.
struct UserRowLock {
    yuzu::server::pg::PgConn conn;
    explicit UserRowLock(const std::string& dsn, const char* user) : conn{PQconnectdb(dsn.c_str())} {
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        REQUIRE(yuzu::server::pg::PgResult{PQexec(conn.get(), "BEGIN")}.ok());
        const std::string sql = std::string("SELECT 1 FROM auth.users WHERE username = '") + user +
                                "' FOR UPDATE";
        REQUIRE(yuzu::server::pg::PgResult{PQexec(conn.get(), sql.c_str())}.ok());
    }
    void release() { (void)yuzu::server::pg::PgResult{PQexec(conn.get(), "COMMIT")}; }
};

PasswordCheckOptions default_login_opts() {
    PasswordCheckOptions o;
    o.metric_route = "login";
    return o;
}

PasswordCheckResult check_password(AuthRoutesHarness& h, const char* user, const char* pw,
                                   const PasswordCheckOptions& opts = default_login_opts()) {
    httplib::Request req;
    // No peer address: the same source as the pw_* helpers and the test sink.
    return h.auth_routes->verify_password_with_lockout(user, pw, req, opts);
}
} // namespace

TEST_CASE("a stalled account row fails the reservation closed within the short bound, labelled "
          "row_lock_timeout, and a WRONG password is never hashed",
          "[pg][mfa][routes][auth_routes][lockout][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    yuzu::test::LogCapture cap{spdlog::level::warn};
    UserRowLock lock(h.auth_db.dsn(), "alice");
    // Watchdog: a regression (an unbounded wait, or a fail-open build that goes on to verify and
    // waits on the same row) must FAIL this test, never hang it.
    auto fut = std::async(std::launch::async, [&] {
        const auto t0 = std::chrono::steady_clock::now();
        auto r = check_password(h, "alice", "wrong-password-1");
        return std::pair{r.outcome, std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::steady_clock::now() - t0)};
    });
    const bool in_time = fut.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    lock.release();
    auto [outcome, took] = fut.get();
    cap.stop();
    CHECK(in_time);
    CHECK(outcome == PasswordCheckOutcome::kStoreUnavailable);
    CHECK(took < std::chrono::milliseconds(1500) * yuzu::test::kSpinScale);
    CHECK(cap.text().find("bad password") == std::string::npos); // no hash ran
    CHECK(h.metrics.counter("yuzu_auth_secret_unavailable_total", {{"route", "login"}}).value() == 1.0);
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "row_lock_timeout"}}).value() == 1.0);
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "pool_acquire_timeout"}}).value() == 0.0);
    CHECK(h.auth_db->lockout_status("alice")->failed_count == 0); // nothing was counted
    // AuthDB level: the stall is RowLockTimeout, distinct from an empty lease (StoreBusy).
    UserRowLock lock2(h.auth_db.dsn(), "alice");
    auto rsv = pw_reserve(*h.auth_db, "alice", 3, 900);
    lock2.release();
    REQUIRE_FALSE(rsv.has_value());
    CHECK(rsv.error() == AuthDBError::RowLockTimeout);
    CHECK(yuzu::server::is_store_unavailable(rsv.error()));
}

TEST_CASE("a reservation write that fails (not a lock timeout) refuses even the CORRECT password: "
          "503, never a 200, never verified",
          "[pg][mfa][routes][auth_routes][lockout][fail-closed]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 3;
    h.cfg.auth_lockout_window_secs = 900;
    // Only a counter INCREMENT is refused; the read path (get_user, the role recheck) and every
    // other write still work, so a fail-open build would verify and answer kVerified.
    install_users_update_fault(h.auth_db.dsn(),
                               "NEW.failed_login_count > OLD.failed_login_count");
    yuzu::test::LogCapture cap{spdlog::level::warn};
    auto r = check_password(h, "alice", "alicepassword1");
    cap.stop();
    CHECK(r.outcome == PasswordCheckOutcome::kStoreUnavailable);
    CHECK_FALSE(r.role.has_value());
    CHECK(cap.text().find("bad password") == std::string::npos);
    CHECK(h.metrics.counter("yuzu_auth_secret_unavailable_total", {{"route", "login"}}).value() == 1.0);
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "query_error"}}).value() == 1.0);
    auto rsv = pw_reserve(*h.auth_db, "alice", 3, 900);
    REQUIRE_FALSE(rsv.has_value());
    CHECK(rsv.error() == AuthDBError::WriteFailed); // the non-55P03 mapping
    // And through the real route: 503 with no cookie.
    auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", "alicepassword1"}}),
                           "application/x-www-form-urlencoded");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Set-Cookie").empty());
}

TEST_CASE("a failed refund after a verified password: the login still succeeds, `cleared` is not "
          "written, the attempt stays counted and lockout_refund_failed is counted",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    h.cfg.auth_lockout_window_secs = 900;
    REQUIRE(pw_reserve(*h.auth_db, "alice", 5, 900).has_value()); // one prior strike
    // Only a DECREMENT is refused: the reservation works, the refund fails.
    install_users_update_fault(h.auth_db.dsn(),
                               "NEW.failed_login_count < OLD.failed_login_count");
    auto r = check_password(h, "alice", "alicepassword1");
    CHECK(r.outcome == PasswordCheckOutcome::kVerified);
    CHECK(h.count_audits("auth.lockout.cleared", "alice") == 0);
    CHECK(h.auth_db->lockout_status("alice")->failed_count == 2); // prior strike + this attempt
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value() == 1.0);
}

TEST_CASE("no auth store at the refund: the refund failure is counted, the verdict stands",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    h.cfg.auth_lockout_window_secs = 900;
    h.auth_routes->set_after_reserve_hook_for_test([&] { h.auth_mgr.set_auth_db(nullptr); });
    auto r = check_password(h, "alice", "alicepassword1");
    h.auth_routes->set_after_reserve_hook_for_test(nullptr);
    CHECK((r.outcome == PasswordCheckOutcome::kVerified || r.outcome == PasswordCheckOutcome::kTransient));
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value() >= 1.0);
}

TEST_CASE("the reservation guard: an exception between the reservation and the verdict refunds "
          "exactly 1; a verified wrong password keeps its strike even if later evidence throws",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    auto count = [&] { return h.auth_db->lockout_status("alice")->failed_count; };
    auto locked = [&] { return pw_locked(*h.auth_db, "alice"); };
    SECTION("a throw after an ordinary reservation") {
        h.auth_routes->set_after_reserve_hook_for_test([] { throw std::runtime_error("injected"); });
        CHECK_THROWS_AS(check_password(h, "alice", "alicepassword1"), std::runtime_error);
        CHECK(count() == 0);
    }
    SECTION("a throw after the ARMING reservation leaves neither a lock nor an applied row") {
        REQUIRE(pw_reserve(*h.auth_db, "alice", 2, 900).has_value()); // strike 1 of 2
        h.auth_routes->set_after_reserve_hook_for_test([] { throw std::runtime_error("injected"); });
        CHECK_THROWS_AS(check_password(h, "alice", "wrong-password-1"), std::runtime_error);
        CHECK(count() == 1);
        CHECK_FALSE(locked());
        CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
    }
    SECTION("a verified WRONG password keeps its strike when the failure evidence throws") {
        PasswordCheckOptions opts;
        opts.metric_route = "login";
        opts.on_bad_credential = [] { throw std::runtime_error("evidence write failed"); };
        CHECK_THROWS_AS(check_password(h, "alice", "wrong-password-1", opts), std::runtime_error);
        CHECK(count() == 1); // NOT refunded: the guess was evaluated
    }
}

TEST_CASE("an ARMING attempt with the correct password whose refund fails still writes the applied "
          "row (with a marker): the lock stands and must leave evidence",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    REQUIRE(pw_reserve(*h.auth_db, "alice", 2, 900).has_value()); // strike 1 of 2
    install_users_update_fault(h.auth_db.dsn(),
                               "NEW.failed_login_count < OLD.failed_login_count");
    auto r = check_password(h, "alice", "alicepassword1"); // reserve arms (count 2), refund fails
    CHECK(r.outcome == PasswordCheckOutcome::kVerified);
    CHECK(pw_locked(*h.auth_db, "alice"));
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
    AuditQuery q;
    q.action = "auth.lockout.applied";
    auto rows = h.audit_store->query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].detail.find("refund failed, lock stands") != std::string::npos);
    CHECK(h.metrics.counter("yuzu_auth_lockout_applied_total", {{"scope", "source"}}).value() == 1.0);
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value() == 1.0);
    CHECK(h.count_audits("auth.lockout.cleared", "alice") == 0); // nothing was cleared
}

TEST_CASE("a NON-arming attempt whose refund fails writes no applied row",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    h.cfg.auth_lockout_window_secs = 900;
    REQUIRE(pw_reserve(*h.auth_db, "alice", 5, 900).has_value());
    install_users_update_fault(h.auth_db.dsn(),
                               "NEW.failed_login_count < OLD.failed_login_count");
    auto r = check_password(h, "alice", "alicepassword1");
    CHECK(r.outcome == PasswordCheckOutcome::kVerified);
    CHECK_FALSE(pw_locked(*h.auth_db, "alice"));
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
    // Not vacuous: the trigger really refused the refund (counted once) and the attempt stayed
    // counted (prior strike + this one). If the fault went inert these would fail.
    CHECK(h.metrics.counter("yuzu_auth_read_degrade_total",
                            {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value() == 1.0);
    CHECK(h.auth_db->lockout_status("alice")->failed_count == 2);
}

TEST_CASE("an ARMING attempt that hits a TRANSIENT verify failure and cannot refund still writes the "
          "applied row (marker); a non-arming transient with a failed refund writes none",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_window_secs = 900;
    auto failed_refunds = [&] {
        return h.metrics.counter("yuzu_auth_read_degrade_total",
                                 {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value();
    };
    // The credential read fails AFTER the reservation (a store fault: kStoreUnavailable), and the
    // refund of that one reservation fails too.
    h.auth_routes->set_after_reserve_hook_for_test([&] {
        exec_sql(h.auth_db.dsn(), "ALTER TABLE auth.users DROP COLUMN identity_source");
    });
    h.auth_routes->set_refund_hook_for_test(
        [](int) -> std::optional<AuthDBError> { return AuthDBError::WriteFailed; });
    SECTION("arming") {
        h.cfg.auth_lockout_threshold = 2;
        REQUIRE(pw_reserve(*h.auth_db, "alice", 2, 900).has_value()); // strike 1 of 2
        auto r = check_password(h, "alice", "alicepassword1"); // reserve arms (count 2)
        CHECK(r.outcome == PasswordCheckOutcome::kTransient);
        CHECK(pw_locked(*h.auth_db, "alice"));
        CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
        AuditQuery q;
        q.action = "auth.lockout.applied";
        auto rows = h.audit_store->query(q);
        REQUIRE(rows.has_value());
        REQUIRE(rows->size() == 1);
        CHECK((*rows)[0].detail.find("refund failed, lock stands") != std::string::npos);
        CHECK(failed_refunds() == 1.0);
    }
    SECTION("non-arming") {
        h.cfg.auth_lockout_threshold = 5;
        REQUIRE(pw_reserve(*h.auth_db, "alice", 5, 900).has_value());
        auto r = check_password(h, "alice", "alicepassword1"); // reserve count 2 of 5
        CHECK(r.outcome == PasswordCheckOutcome::kTransient);
        CHECK_FALSE(pw_locked(*h.auth_db, "alice"));
        CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
        CHECK(failed_refunds() == 1.0);
        CHECK(h.auth_db->lockout_status("alice")->failed_count == 2);
    }
    h.auth_routes->set_after_reserve_hook_for_test(nullptr);
    h.auth_routes->set_refund_hook_for_test(nullptr);
}

TEST_CASE("refund ordering and the one bounded retry: the guard is resolved before the refund; "
          "only the success branch retries, once, and only for StoreBusy / RowLockTimeout",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    h.cfg.auth_lockout_window_secs = 900;
    auto count = [&] { return h.auth_db->lockout_status("alice")->failed_count; };
    auto seed = [&](int n) {
        for (int i = 0; i < n; ++i)
            REQUIRE(pw_reserve(*h.auth_db, "alice", 5, 900).has_value());
    };
    auto failed_refunds = [&] {
        return h.metrics.counter("yuzu_auth_read_degrade_total",
                                 {{"route", "login"}, {"reason", "lockout_refund_failed"}}).value();
    };
    SECTION("a refund that throws after its SQL committed is NOT refunded again by the guard") {
        seed(2); // the attempt reserves count 3
        h.auth_routes->set_refund_hook_for_test([&](int) -> std::optional<AuthDBError> {
            // The refund's SQL commits (gives back ONE of the three) and then the call throws.
            REQUIRE(pw_refund(*h.auth_db, "alice", 1, 5).has_value());
            throw std::runtime_error("injected after commit");
        });
        CHECK_THROWS_AS(check_password(h, "alice", "alicepassword1"), std::runtime_error);
        h.auth_routes->set_refund_hook_for_test(nullptr);
        CHECK(count() == 2); // 3 - 1: a guard that refunded again would leave 1
    }
    SECTION("the success branch retries a RowLockTimeout once and the retry lands") {
        seed(1); // the attempt reserves count 2
        std::atomic<int> calls{0};
        h.auth_routes->set_refund_hook_for_test([&](int attempt) -> std::optional<AuthDBError> {
            ++calls;
            if (attempt == 0)
                return AuthDBError::RowLockTimeout;
            return std::nullopt; // the real refund runs
        });
        auto r = check_password(h, "alice", "alicepassword1");
        h.auth_routes->set_refund_hook_for_test(nullptr);
        CHECK(r.outcome == PasswordCheckOutcome::kVerified);
        CHECK(calls.load() == 2);
        CHECK(count() == 0);
        CHECK(failed_refunds() == 0.0); // counted only if the retry fails too
    }
    SECTION("a retry that fails too is counted once; the attempt stays counted") {
        seed(1);
        std::atomic<int> calls{0};
        h.auth_routes->set_refund_hook_for_test([&](int) -> std::optional<AuthDBError> {
            ++calls;
            return AuthDBError::StoreBusy;
        });
        auto r = check_password(h, "alice", "alicepassword1");
        h.auth_routes->set_refund_hook_for_test(nullptr);
        CHECK(r.outcome == PasswordCheckOutcome::kVerified);
        CHECK(calls.load() == 2); // exactly one retry, never more
        CHECK(count() == 2);
        CHECK(failed_refunds() == 1.0);
    }
    SECTION("a non-retriable failure is not retried") {
        seed(1);
        std::atomic<int> calls{0};
        h.auth_routes->set_refund_hook_for_test([&](int) -> std::optional<AuthDBError> {
            ++calls;
            return AuthDBError::WriteFailed;
        });
        auto r = check_password(h, "alice", "alicepassword1");
        h.auth_routes->set_refund_hook_for_test(nullptr);
        CHECK(r.outcome == PasswordCheckOutcome::kVerified);
        CHECK(calls.load() == 1);
        CHECK(failed_refunds() == 1.0);
    }
    SECTION("a transient verify failure never retries its refund") {
        seed(1);
        std::atomic<int> calls{0};
        h.auth_routes->set_refund_hook_for_test([&](int) -> std::optional<AuthDBError> {
            ++calls;
            return AuthDBError::StoreBusy;
        });
        h.auth_routes->set_after_reserve_hook_for_test([&] {
            // Break the credential read so the verify is transient (a store fault).
            exec_sql(h.auth_db.dsn(), "ALTER TABLE auth.users DROP COLUMN identity_source");
        });
        auto r = check_password(h, "alice", "alicepassword1");
        h.auth_routes->set_refund_hook_for_test(nullptr);
        h.auth_routes->set_after_reserve_hook_for_test(nullptr);
        CHECK(r.outcome == PasswordCheckOutcome::kTransient);
        CHECK(calls.load() == 1);
    }
}

TEST_CASE("a lowered threshold arms with a count above it: exactly one applied row",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_window_secs = 900;
    h.cfg.auth_lockout_threshold = 10;
    for (int i = 0; i < 3; ++i)
        h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                    "application/x-www-form-urlencoded");
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 0);
    h.cfg.auth_lockout_threshold = 2; // an operator lowers it below the standing count (3)
    h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                "application/x-www-form-urlencoded"); // count 4 >= 2: THIS attempt arms the lock
    CHECK(pw_locked(*h.auth_db, "alice"));
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
    h.sink.Post("/login", form({{"username", "alice"}, {"password", "wrong"}}),
                "application/x-www-form-urlencoded"); // blocked: no second row
    CHECK(h.count_audits("auth.lockout.applied", "alice") == 1);
}

TEST_CASE("reserve_mfa_attempt: just_locked is `reserved && locked`, so a threshold lowered below "
          "the standing count still reports the arming attempt exactly once",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    for (int i = 0; i < 3; ++i) {
        auto r = h.auth_db->reserve_mfa_attempt("admin", 10, 900); // counts 1..3, never locks
        REQUIRE(r.has_value());
        CHECK_FALSE(r->just_locked);
    }
    // The operator lowers the threshold to 2 while the count stands at 3: the next reservation
    // makes the count 4 (>= 2), so THIS statement arms the lock. An `== threshold` derivation
    // (4 != 2) would report no arming and no `auth.mfa.lockout.applied` row would follow.
    auto arming = h.auth_db->reserve_mfa_attempt("admin", 2, 900);
    REQUIRE(arming.has_value());
    CHECK(arming->reserved);
    CHECK(arming->locked);
    CHECK(arming->failed_count == 4);
    CHECK(arming->just_locked);
    // A blocked attempt neither spends nor reports an arming.
    auto blocked = h.auth_db->reserve_mfa_attempt("admin", 2, 900);
    REQUIRE(blocked.has_value());
    CHECK_FALSE(blocked->reserved);
    CHECK_FALSE(blocked->just_locked);
}

TEST_CASE("a blocked attempt on a locked account writes nothing (the row is not rewritten)",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    for (int i = 0; i < 3; ++i)
        REQUIRE(pw_reserve(*h.auth_db, "alice", 3, 900).has_value());
    auto snapshot = [&] {
        yuzu::server::pg::PgConn c{PQconnectdb(h.auth_db.dsn().c_str())};
        REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(
            c.get(), "SELECT u.xmin::text, u.failed_login_count, u.last_failed_login_at::text, "
                     "u.locked_until::text, s.xmin::text, s.failed_count, s.locked_until::text "
                     "FROM auth.users u JOIN auth.login_source_attempts s ON s.user_id = u.id "
                     "WHERE u.username = 'alice'")};
        REQUIRE(PQntuples(r.get()) == 1);
        std::string s;
        for (int i = 0; i < 7; ++i)
            s += std::string(PQgetvalue(r.get(), 0, i)) + "|";
        return s;
    };
    const auto before = snapshot();
    for (int i = 0; i < 3; ++i) {
        auto blocked = pw_reserve(*h.auth_db, "alice", 3, 900);
        REQUIRE(blocked.has_value());
        CHECK_FALSE(blocked->reserved);
        CHECK(blocked->refused == yuzu::server::AuthDB::LockScope::kSource);
        CHECK(blocked->failed_count == 3);
        CHECK_FALSE(blocked->source_armed);
    }
    CHECK(snapshot() == before); // same xmin: no new tuple version was written
}

TEST_CASE("a malformed username: no 503, no row, no strike, no lock row",
          "[pg][mfa][routes][auth_routes][lockout]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_window_secs = 900;
    for (int i = 0; i < 3; ++i) {
        auto r = check_password(h, "bob;drop table", "wrong-password-1");
        CHECK(r.outcome == PasswordCheckOutcome::kBadCredential);
    }
    CHECK(h.count_audits("auth.lockout.applied") == 0);
    CHECK_FALSE(h.auth_db->get_user("bob;drop table").has_value());
}

TEST_CASE("an unknown-name flood on a real 10-worker pool: no wait path, no pinned workers, and a "
          "legitimate login still succeeds",
          "[pg][mfa][routes][auth_routes][concurrency]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8);
    budget.set_per_source_cap(64);
    httplib::Server svr;
    // ten workers that can NOT grow (production: ThreadPool(pool_max, pool_max)), so a blocked
    // request really pins one. The server owns and deletes the queue.
    svr.new_task_queue = [] { return new httplib::ThreadPool(10, 10, 400); };
    std::atomic<int> saw_ghost{0};
    svr.Post("/login", [&](const httplib::Request& req, httplib::Response& res) {
        if (req.get_param_value("username") == "flood-ghost")
            ++saw_ghost;
        PasswordCheckOptions opts;
        opts.metric_route = "login";
        const auto r = h.auth_routes->verify_password_with_lockout(
            req.get_param_value("username"), req.get_param_value("password"), req, opts);
        res.status = r.outcome == PasswordCheckOutcome::kBusy       ? 429
                     : r.outcome == PasswordCheckOutcome::kVerified ? 200
                                                                    : 401;
        res.set_content("x", "text/plain");
    });
    svr.Get("/healthz", [](const httplib::Request&, httplib::Response& res) {
        res.set_content("ok", "text/plain");
    });
    const int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    yuzu::test::JoiningThread server_thread([&] { svr.listen_after_bind(); });
    struct StopGuard {
        httplib::Server& s;
        ~StopGuard() { s.stop(); }
    } stop_guard{svr};
    svr.wait_until_ready();
    {
        // Warm libstdc++'s lazily filled std::ctype<char>::narrow cache with ONE sequential
        // request before the flood (GCC PR 77704, #8945): a harmless but TSan-visible race.
        httplib::Client warm("127.0.0.1", port);
        warm.set_read_timeout(10, 0);
        auto r = warm.Get("/healthz");
        CHECK((r && r->status == 200));
    }
    auto flood_of = [&](int n, std::atomic<int>& answered, std::atomic<int>& refused) {
        std::vector<yuzu::test::JoiningThread> flood;
        for (int i = 0; i < n; ++i)
            flood.emplace_back([&, port] {
                httplib::Client c("127.0.0.1", port);
                c.set_read_timeout(30, 0);
                auto r = c.Post("/login", "username=flood-ghost&password=whatever-123456",
                                "application/x-www-form-urlencoded");
                if (r) {
                    ++answered;
                    if (r->status == 429)
                        ++refused;
                }
            });
        return flood;
    };
    constexpr int kFlood = 80;

    // Phase 1: every lane slot is held (REAL occupancy of the budget). Nothing may wait: the
    // whole flood is refused at once, so it can neither pin a worker nor delay /healthz.
    {
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        REQUIRE(held.size() == 8);
        std::atomic<int> answered{0}, refused{0};
        const auto t0 = std::chrono::steady_clock::now();
        {
            auto flood = flood_of(kFlood, answered, refused);
        } // join
        const auto flood_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0);
        CHECK(answered.load() == kFlood);
        CHECK(refused.load() == kFlood);
        if (yuzu::test::kSpinScale == 1) // wall-clock: not asserted under any sanitizer (GCC or Clang)
            CHECK(flood_ms < std::chrono::milliseconds(20000));
        httplib::Client hc("127.0.0.1", port);
        hc.set_read_timeout(10, 0);
        auto health = hc.Get("/healthz");
        CHECK((health && health->status == 200));
    }
    // Phase 2: the lane is free; the flood really hashes (bounded by the lane), concurrently
    // with a health probe on the same ten workers.
    {
        std::atomic<int> answered{0}, refused{0};
        auto flood = flood_of(kFlood, answered, refused);
        const auto t0 = std::chrono::steady_clock::now();
        httplib::Client hc("127.0.0.1", port);
        hc.set_read_timeout(10, 0);
        auto health = hc.Get("/healthz");
        const auto health_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0);
        CHECK((health && health->status == 200));
        if (yuzu::test::kSpinScale == 1) // wall-clock: not asserted under any sanitizer (GCC or Clang)
            CHECK(health_ms < std::chrono::milliseconds(5000));
        flood.clear(); // join
        CHECK(answered.load() == kFlood);
    }
    CHECK(saw_ghost.load() == 2 * kFlood); // the handler really received the flooded name
    // A legitimate attempt succeeds once the flood has drained: the flooded name left no lock and
    // no state behind (an unknown name has no row).
    httplib::Client c("127.0.0.1", port);
    c.set_read_timeout(10, 0);
    auto ok = c.Post("/login", "username=alice&password=alicepassword1",
                     "application/x-www-form-urlencoded");
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("an over-length password takes a hashing slot too: a full lane refuses it (no flood escape)",
          "[pg][mfa][routes][auth_routes][concurrency]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8);
    auto held = yuzu::test::fill_pbkdf2_budget(budget);
    httplib::Request req;
    req.remote_addr = "198.51.100.50";
    PasswordCheckOptions opts;
    opts.metric_route = "login";
    const std::string over(yuzu::server::auth::kMaxPasswordBytes + 1, 'x');
    // Before the fix the over-length shortcut skipped the slot (the hash is skipped) but the
    // request still did a database statement, so a flood of them escaped every cap.
    CHECK(h.auth_routes->verify_password_with_lockout("over-max-ghost", over, req, opts).outcome ==
          PasswordCheckOutcome::kBusy);
}

TEST_CASE("live pool of 10: unique unknown names with over-length passwords cannot pin the workers",
          "[pg][mfa][routes][auth_routes][concurrency]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_cap(8); // unauthenticated lane 3 (production for a pool of 10 is cap 5)
    budget.set_per_source_cap(64);
    httplib::Server svr;
    svr.new_task_queue = [] { return new httplib::ThreadPool(10, 10, 400); };
    std::atomic<int> in_handler{0}, entered{0};
    svr.Post("/login", [&](const httplib::Request& req, httplib::Response& res) {
        ++entered;
        ++in_handler;
        PasswordCheckOptions opts;
        opts.metric_route = "login";
        const auto r = h.auth_routes->verify_password_with_lockout(
            req.get_param_value("username"), req.get_param_value("password"), req, opts);
        --in_handler;
        res.status = r.outcome == PasswordCheckOutcome::kBusy ? 429 : 401;
        res.set_content("x", "text/plain");
    });
    svr.Get("/healthz", [](const httplib::Request&, httplib::Response& res) {
        res.set_content("ok", "text/plain");
    });
    // Every REQUIRE sits ABOVE the thread start: a throw after it would destroy a joinable
    // std::thread (std::terminate). The server thread is a jthread behind a stop guard.
    // Make the reservation SLOW: another connection holds an exclusive lock on auth.users, so
    // every request that reaches the database blocks there (a slow or contended store), each for
    // at most the reservation's own lock_timeout.
    yuzu::server::pg::PgConn locker{PQconnectdb(h.auth_db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    const int port = svr.bind_to_any_port("127.0.0.1");
    REQUIRE(port > 0);
    yuzu::test::JoiningThread server_thread([&] { svr.listen_after_bind(); });
    struct StopGuard {
        httplib::Server& s;
        ~StopGuard() { s.stop(); }
    } stop_guard{svr};
    svr.wait_until_ready();
    {
        const auto begin = yuzu::server::pg::PgResult{PQexec(locker.get(), "BEGIN")};
        const auto lock = yuzu::server::pg::PgResult{
            PQexec(locker.get(), "LOCK TABLE auth.users IN ACCESS EXCLUSIVE MODE")};
        CHECK(begin.ok());
        CHECK(lock.ok());
    }

    const std::string over(yuzu::server::auth::kMaxPasswordBytes + 1, 'x');
    constexpr int kFlood = 160; // unique names: no lockout rows
    // Peak number of handlers parked INSIDE the slot (a refused request leaves at once), sampled
    // by polling. Each parked request is bounded by the reservation's own short lock_timeout.
    std::atomic<int> peak{0};
    std::atomic<bool> sampling{true};
    yuzu::test::JoiningThread sampler([&] {
        while (sampling.load()) {
            const int cur = in_handler.load();
            int pk = peak.load();
            while (cur > pk && !peak.compare_exchange_weak(pk, cur)) {}
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    });
    // Declared AFTER the sampler, so it is destroyed BEFORE the sampler's join: `sampling` goes
    // false on every path out of this test (a REQUIRE or an exception included).
    struct StopSampling {
        std::atomic<bool>& flag;
        ~StopSampling() { flag = false; }
    } stop_sampling{sampling};
    std::vector<yuzu::test::JoiningThread> flood;
    std::atomic<int> answered{0};
    for (int i = 0; i < kFlood; ++i)
        flood.emplace_back([&, i, port] {
            httplib::Client c("127.0.0.1", port);
            c.set_read_timeout(30, 0);
            auto r = c.Post("/login", "username=over-max-" + std::to_string(i) + "&password=" + over,
                            "application/x-www-form-urlencoded");
            if (r)
                ++answered;
        });
    // Saturation is ASSERTED, not assumed: poll (bounded) until the flood has reached the handlers.
    for (int i = 0; i < 500 && entered.load() < 40; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const bool saturated = entered.load() >= 40;
    const auto t0 = std::chrono::steady_clock::now();
    httplib::Client hc("127.0.0.1", port);
    hc.set_read_timeout(10, 0);
    auto health = hc.Get("/healthz");
    const auto health_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    // Release the lock so anything still waiting finishes, then drain.
    (void)yuzu::server::pg::PgResult{PQexec(locker.get(), "COMMIT")};
    flood.clear(); // jthreads join here
    sampling = false;
    sampler.join();
    svr.stop();
    CHECK(saturated);
    CHECK((health && health->status == 200));
    CHECK(answered.load() == kFlood);
    // The slot (lane 3) bounds how many requests are ever parked on the stalled store at once,
    // whatever the flood size. Without the slot for over-length passwords all ten workers park.
    CHECK(peak.load() >= 1);
    CHECK(peak.load() <= 8); // lane 3 + margin: strictly below the ten workers
    if (yuzu::test::kSpinScale == 1) // wall-clock: not asserted under any sanitizer (GCC or Clang)
        CHECK(health_ms < std::chrono::milliseconds(2500));
    INFO("healthz " << health_ms.count() << " ms, peak parked " << peak.load());
}

#endif // !_WIN32

// ── Per-(user, source) lockout through the routes (#10879) ──────────────────

TEST_CASE("POST /login: one source locks itself out, another still signs in and is recognised",
          "[pg][mfa][routes][auth_routes][lockout][source]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 2;
    h.cfg.auth_lockout_account_threshold = 4;
    h.cfg.auth_lockout_window_secs = 900;
    auto login = [&](const char* peer, const char* password) {
        h.sink.peer_addr = peer;
        auto res = h.sink.Post("/login", form({{"username", "alice"}, {"password", password}}),
                               "application/x-www-form-urlencoded");
        REQUIRE(res);
        return res->status;
    };
    auto known = [&](const char* source) {
        yuzu::server::pg::PgConn c{PQconnectdb(h.auth_db.dsn().c_str())};
        const std::string sql = std::string("SELECT 1 FROM auth.login_source_attempts WHERE "
                                            "known_at IS NOT NULL AND source = '") +
                                source + "'";
        yuzu::server::pg::PgResult r{PQexec(c.get(), sql.c_str())};
        REQUIRE(r.ok());
        return PQntuples(r.get()) == 1;
    };

    CHECK(login("198.51.100.1", "wrong-password-1") == 401);
    CHECK(login("198.51.100.1", "wrong-password-2") == 401);
    CHECK(login("198.51.100.1", "alicepassword1") == 401); // this source is locked
    CHECK(audit_detail_contains(h, "auth.lockout.applied", "scope=source source=198.51.100.1"));
    CHECK(h.metrics.counter("yuzu_auth_lockout_applied_total", {{"scope", "source"}}).value() ==
          1.0);
    CHECK(h.metrics.counter("yuzu_auth_lockout_blocked_total", {{"scope", "source"}}).value() ==
          1.0);
    CHECK_FALSE(known("198.51.100.1"));

    CHECK(login("198.51.100.2", "alicepassword1") == 200);
    CHECK(known("198.51.100.2"));

    // Two more strangers fill the account threshold; only the recognised source gets in.
    CHECK(login("198.51.100.3", "wrong-password-1") == 401);
    CHECK(login("198.51.100.4", "wrong-password-1") == 401);
    CHECK(audit_detail_contains(h, "auth.lockout.applied", "scope=account source=198.51.100.4"));
    CHECK(login("198.51.100.5", "alicepassword1") == 401);
    CHECK(h.metrics.counter("yuzu_auth_lockout_blocked_total", {{"scope", "account"}}).value() ==
          1.0);
    CHECK(login("198.51.100.2", "alicepassword1") == 200);
}

TEST_CASE("POST /login: a password step alone recognises no source; the session mint does",
          "[pg][mfa][routes][auth_routes][lockout][source]") {
    AuthRoutesHarness h;
    h.cfg.auth_lockout_threshold = 5;
    const auto secret = h.enroll_mfa("alice");
    auto known = [&] {
        yuzu::server::pg::PgConn c{PQconnectdb(h.auth_db.dsn().c_str())};
        yuzu::server::pg::PgResult r{PQexec(
            c.get(), "SELECT count(*) FROM auth.login_source_attempts WHERE known_at IS NOT NULL")};
        REQUIRE(r.ok());
        return std::string(PQgetvalue(r.get(), 0, 0));
    };
    h.sink.peer_addr = "198.51.100.7";
    const auto pending = login_pending(h, "alice", "alicepassword1");
    CHECK(known() == "0");
    auto step2 = h.sink.Post("/login/mfa",
                             form({{"mfa_pending_token", pending},
                                   {"code", h.totp_at(secret)}}),
                             "application/x-www-form-urlencoded");
    REQUIRE(step2);
    CHECK(step2->status == 200);
    CHECK(known() == "1");
}

// ── #8307: the known-device cookie and lane ─────────────────────────────────
//
// Real Pbkdf2Budget slots held, a real auth store. A cookie is obtained by signing in through
// the route, never minted by the test except to make a tampered or expired one.

namespace {

namespace dc = yuzu::server::device_cookie;

constexpr const char* kFormType = "application/x-www-form-urlencoded";

struct DeviceHarness : AuthRoutesHarness {
    DeviceHarness() {
        auth_routes->load_device_cookie_key();
        auth_routes->pbkdf2_budget().set_cap(8);
        auth_routes->pbkdf2_budget().set_device_min_interval(std::chrono::milliseconds(0));
        add_user("carol", "carolpassword1");
        add_user("dave", "davepassword1");
    }

    // AuthDB only, so AuthManager hydrates the row and the verified hash IS the stored one.
    void add_user(const std::string& name, const std::string& pw) {
        const auto salt = auth::AuthManager::random_bytes(16);
        REQUIRE(auth_db
                    ->upsert_user(name, auth::AuthManager::pbkdf2_sha256(pw, salt, 100'000),
                                  auth::AuthManager::bytes_to_hex(salt), auth::Role::user)
                    .has_value());
    }

    std::unique_ptr<httplib::Response> login(const std::string& user, const std::string& pw,
                                             const std::string& cookie = {}) {
        std::unordered_map<std::string, std::string> h;
        if (!cookie.empty())
            h.emplace("Cookie", cookie);
        return sink.dispatch("POST", "/login", form({{"username", user}, {"password", pw}}),
                             kFormType, h);
    }

    static std::vector<std::string> set_cookies(const httplib::Response& r) {
        std::vector<std::string> out;
        auto range = r.headers.equal_range("Set-Cookie");
        for (auto it = range.first; it != range.second; ++it)
            out.push_back(it->second);
        return out;
    }
    /// The `name=value` pair of the device cookie a response set, or empty.
    static std::string device_pair(const httplib::Response& r) {
        for (const auto& c : set_cookies(r))
            if (c.find("yuzu_device=") != std::string::npos)
                return c.substr(0, c.find(';'));
        return {};
    }
    std::string sign_in_cookie(const std::string& user, const std::string& pw) {
        auto r = login(user, pw);
        REQUIRE(r);
        REQUIRE(r->status == 200);
        auto pair = device_pair(*r);
        REQUIRE_FALSE(pair.empty());
        return pair;
    }
    int status_of(const std::string& user, const std::string& pw, const std::string& cookie = {}) {
        auto r = login(user, pw, cookie);
        REQUIRE(r);
        return r->status;
    }
    /// The limiter and lane key of a `yuzu_device=v1.<kid>.<uid>.<issued>.<tag>.<mac>` pair.
    static std::string account_key(const std::string& pair) {
        std::vector<std::string> parts;
        std::istringstream in(pair);
        for (std::string part; std::getline(in, part, '.');)
            parts.push_back(part);
        REQUIRE(parts.size() == 6);
        return parts[2] + ":" + parts[4];
    }
    double lane(const char* result) {
        return metrics.counter("yuzu_auth_device_lane_total", {{"result", result}}).value();
    }
    std::string sql(const std::string& q) {
        yuzu::server::pg::PgConn c{PQconnectdb(auth_db.dsn().c_str())};
        yuzu::server::pg::PgResult r{PQexec(c.get(), q.c_str())};
        REQUIRE((r.status() == PGRES_TUPLES_OK || r.status() == PGRES_COMMAND_OK));
        return PQntuples(r.get()) > 0 ? std::string(PQgetvalue(r.get(), 0, 0)) : std::string{};
    }
};

/// A second server process on the same database and key directory: own pool, codec and store.
struct SecondReplica {
    yuzu::server::pg::SecretCodec codec;
    yuzu::server::pg::PgPool pool;
    AuthDB db;
    SecondReplica(yuzu::test::AuthDbPg& first, std::size_t pool_size)
        : codec(first.key_provider()), pool({.conninfo = first.dsn(), .size = pool_size}),
          db(pool, codec, 0) {
        REQUIRE(db.is_open());
        yuzu::server::pg::PgConn conn{PQconnectdb(first.dsn().c_str())};
        REQUIRE(codec.init(conn.get()).has_value());
    }
};

/// The parts of a refusal a caller can compare (the correlation id is per request).
std::string refusal_shape(const httplib::Response& r) {
    auto body = nlohmann::json::parse(r.body);
    body["error"].erase("correlation_id");
    return std::to_string(r.status) + "|" + r.get_header_value("Retry-After") + "|" + body.dump() +
           "|" + std::to_string(r.headers.count("Set-Cookie"));
}

} // namespace

TEST_CASE("known-device cookie: a full sign-in sets it beside the session cookie",
          "[pg][auth][routes][device][8307]") {
    DeviceHarness h;
    SECTION("plain HTTP") {
        auto r = h.login("carol", "carolpassword1");
        REQUIRE(r);
        REQUIRE(r->status == 200);
        const auto cookies = DeviceHarness::set_cookies(*r);
        REQUIRE(cookies.size() == 2);
        CHECK(cookies[0].starts_with("yuzu_session="));
        CHECK(cookies[1].starts_with("yuzu_device=v1.1."));
        CHECK(cookies[1].ends_with("; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000"));
    }
    SECTION("HTTPS") {
        h.cfg.https_enabled = true;
        auto r = h.login("carol", "carolpassword1");
        REQUIRE(r);
        const auto cookies = DeviceHarness::set_cookies(*r);
        REQUIRE(cookies.size() == 2);
        CHECK(cookies[1].starts_with("__Host-yuzu_device=v1."));
        CHECK(cookies[1].ends_with("; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000; Secure"));
    }
    SECTION("it is not a credential") {
        const auto cookie = h.sign_in_cookie("carol", "carolpassword1");
        httplib::Request req;
        req.set_header("Cookie", cookie);
        CHECK_FALSE(h.auth_routes->resolve_session(req).has_value());
    }
    SECTION("a wrong password sets nothing") {
        auto r = h.login("carol", "wrong-password-1");
        REQUIRE(r);
        CHECK(r->status == 401);
        CHECK(DeviceHarness::set_cookies(*r).empty());
    }
}

TEST_CASE("known-device lane: with every lane full only the cookie holder's own account gets in",
          "[pg][auth][routes][device][concurrency][8307]") {
    DeviceHarness h;
    // Lockout off is the same path minus the reservation; both must hold.
    h.cfg.auth_lockout_threshold = GENERATE(0, 5);
    CAPTURE(h.cfg.auth_lockout_threshold);
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    const auto dave = h.sign_in_cookie("dave", "davepassword1");
    auto& budget = h.auth_routes->pbkdf2_budget();
    auto held = yuzu::test::fill_pbkdf2_budget(budget);
    REQUIRE(held.size() == 8);

    CHECK(h.status_of("carol", "carolpassword1") == 429);
    CHECK(h.status_of("carol", "carolpassword1", carol) == 200);
    // The lane admits, it does not authenticate.
    CHECK(h.status_of("carol", "wrong-password-1", carol) == 401);

    auto tampered = carol;
    tampered.back() = tampered.back() == '0' ? '1' : '0';
    CHECK(h.status_of("carol", "carolpassword1", tampered) == 429);
    const auto key = h.auth_db->load_or_create_device_cookie_key();
    REQUIRE(key.has_value());
    const auto account = h.auth_db->device_account("carol");
    REQUIRE((account.has_value() && account->has_value()));
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    const dc::Key k{key->id, SecureBuffer{key->secret.span()}};
    const auto expired = "yuzu_device=" + dc::mint(k, (*account)->id, (*account)->password_hash,
                                                   now - dc::kLifetimeSecs - 1);
    CHECK(h.status_of("carol", "carolpassword1", expired) == 429);
    CHECK(h.status_of("carol", "carolpassword1", dave) == 429); // another account's cookie

    // Without a valid cookie for the name, known and unknown names are refused identically.
    const auto plain_known = h.login("carol", "carolpassword1");
    const auto plain_unknown = h.login("no-such-user", "carolpassword1");
    const auto other_known = h.login("carol", "carolpassword1", dave);
    const auto other_unknown = h.login("no-such-user", "carolpassword1", dave);
    REQUIRE((plain_known && plain_unknown && other_known && other_unknown));
    CHECK(refusal_shape(*plain_known) == refusal_shape(*plain_unknown));
    CHECK(refusal_shape(*plain_known) == refusal_shape(*other_known));
    CHECK(refusal_shape(*plain_known) == refusal_shape(*other_unknown));
    CHECK(h.lane("mismatch") >= 3.0);

    // An over-length password earns no device slot.
    const auto admitted = h.lane("admitted");
    CHECK(h.status_of("carol", std::string(yuzu::server::auth::kMaxPasswordBytes + 1, 'a'),
                      carol) == 429);
    CHECK(h.lane("admitted") == admitted);

    held.clear();
    CHECK(h.status_of("carol", "carolpassword1") == 200);
}

TEST_CASE("known-device lane: one in flight per account, a bounded lane, a per-account rate",
          "[pg][auth][routes][device][concurrency][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    const auto carol_key = DeviceHarness::account_key(carol);
    const auto dave_key = DeviceHarness::account_key(h.sign_in_cookie("dave", "davepassword1"));
    auto& budget = h.auth_routes->pbkdf2_budget();
    auto held = yuzu::test::fill_pbkdf2_budget(budget); // cap 8: device lane of 1
    {
        auto own = budget.try_acquire_device(carol_key);
        REQUIRE(own.ok());
        CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
        CHECK(h.lane("account_busy") == 1.0);
    }
    {
        auto other = budget.try_acquire_device(dave_key);
        REQUIRE(other.ok());
        CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
        CHECK(h.lane("lane_full") == 1.0);
    }
    CHECK(h.status_of("carol", "carolpassword1", carol) == 200); // released
    budget.set_device_min_interval(std::chrono::minutes(10));
    CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
    CHECK(h.lane("rate_limited") == 1.0);
}

TEST_CASE("known-device cookie: the limiter only ever adds admission, per password",
          "[pg][auth][routes][device][rate_limiter][8307]") {
    namespace ck = yuzu::server::client_key;
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    // A frozen clock: no bucket refills while the case runs.
    const auto frozen = RateLimiter::Clock::now();
    const RateLimiter::NowFn clock = [frozen] {
        return frozen;
    };
    constexpr auto kMax = RateLimiter::kMaxBuckets;
    RateLimiter login{1, kMax, clock}, api{1, kMax, clock}, rl{1, kMax, clock}, ra{1, kMax, clock},
        device{1, kMax, clock};
    const ck::LimiterSet set{login, api, rl, ra, device};
    const ck::TrustedProxyConfig proxies{};
    const auto admit = [&](const std::string& cookie, const char* ip, const char* path = "/login",
                           const char* method = "POST") {
        httplib::Request req;
        req.method = method;
        req.path = path;
        req.remote_addr = ip;
        if (!cookie.empty())
            req.set_header("Cookie", cookie);
        const auto key = h.auth_routes->device_cookie_limiter_key(req);
        return std::pair{ck::admit_rate_limit(set, req, true, proxies, key), key};
    };
    const auto drain = [](RateLimiter& l, const std::string& key) {
        while (l.allow(key)) {}
    };

    SECTION("an empty account bucket does not refuse an address that still has tokens") {
        drain(device, DeviceHarness::account_key(carol));
        const auto a = admit(carol, "203.0.113.9").first;
        CHECK(a.admitted);
        CHECK_FALSE(a.device_only);
    }
    SECTION("an empty address bucket falls back to the account's, which is bounded") {
        drain(login, "203.0.113.9");
        CHECK_FALSE(admit("", "203.0.113.9").first.admitted);
        const auto a = admit(carol, "203.0.113.9").first;
        CHECK(a.admitted);
        CHECK(a.device_only);
        CHECK_FALSE(admit(carol, "203.0.113.9").first.admitted);
    }
    SECTION("a cookie for an older password spends nothing of the current one") {
        h.admin_reset("carol", "carolpassword2");
        const auto current = h.sign_in_cookie("carol", "carolpassword2");
        REQUIRE(DeviceHarness::account_key(current) != DeviceHarness::account_key(carol));
        drain(login, "203.0.113.9");
        while (admit(carol, "203.0.113.9").first.admitted) {}
        CHECK(admit(current, "203.0.113.9").first.admitted);
    }
    SECTION("no key without a verified cookie on a password login") {
        auto tampered = carol;
        tampered.back() = tampered.back() == '0' ? '1' : '0';
        CHECK(admit(tampered, "203.0.113.9", "/login/mfa").second.empty());
        CHECK(admit(carol, "203.0.113.9", "/login/mfa/stepup").second.empty());
        CHECK(admit(carol, "203.0.113.9", "/auth/oidc/start", "GET").second.empty());
    }
}

TEST_CASE("known-device cookie: a stale cookie spends nothing of the current cookie's lane",
          "[pg][auth][routes][device][concurrency][8307]") {
    DeviceHarness h;
    const auto stale = h.sign_in_cookie("carol", "carolpassword1");
    h.admin_reset("carol", "carolpassword2");
    const auto current = h.sign_in_cookie("carol", "carolpassword2");
    auto& budget = h.auth_routes->pbkdf2_budget();
    budget.set_device_min_interval(std::chrono::minutes(10));
    auto held = yuzu::test::fill_pbkdf2_budget(budget);
    CHECK(h.status_of("carol", "carolpassword2", stale) == 429);
    CHECK(h.lane("mismatch") == 1.0);
    CHECK(h.status_of("carol", "carolpassword2", current) == 200);
}

TEST_CASE("known-device cookie: its bucket alone admits only its own account",
          "[pg][auth][routes][device][rate_limiter][mfa][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    const auto init = h.auth_db->mfa_init_enrollment("dave", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    REQUIRE(
        h.auth_db->mfa_verify_enrollment("dave", h.totp_at(init->secret_base32, 0), std::nullopt)
            .has_value());
    // What server.cpp does for a request only the cookie's bucket admitted.
    const auto post = [&](const char* path, const std::string& body, const std::string& cookie) {
        AuthRoutes::note_device_only_admission(true);
        auto r = h.sink.dispatch("POST", path, body, kFormType, {{"Cookie", cookie}});
        REQUIRE(r);
        return r;
    };
    const auto creds = [&](const char* user, const char* pw) {
        return form({{"username", user}, {"password", pw}});
    };

    CHECK(post("/login", creds("carol", "carolpassword1"), carol)->status == 200);
    // Another account, right or wrong password, and an unknown name: the limiter's own 429.
    for (const auto& body : {creds("dave", "davepassword1"), creds("dave", "wrong-password-1"),
                             creds("no-such-user", "carolpassword1")}) {
        const auto r = post("/login", body, carol);
        CHECK(r->status == 429);
        CHECK(r->get_header_value("Retry-After") == "1");
        CHECK(DeviceHarness::set_cookies(*r).empty());
    }
    CHECK(post("/login", creds("carol", "carolpassword1"), "")->status == 429);

    auto step1 = h.login("dave", "davepassword1");
    REQUIRE((step1 && step1->status == 202));
    const auto pending =
        nlohmann::json::parse(step1->body).at("mfa_pending_token").get<std::string>();
    const auto code =
        form({{"mfa_pending_token", pending}, {"code", h.totp_at(init->secret_base32)}});
    CHECK(post("/login/mfa", code, carol)->status == 429);
    CHECK(post("/login/mfa", form({{"mfa_pending_token", "nope"}, {"code", "000000"}}), carol)
              ->status == 429);
    // The refusal took nothing: dave's own request still completes that pending login.
    const auto done = h.sink.Post("/login/mfa", code, kFormType);
    REQUIRE(done);
    CHECK(done->status == 200);
}

TEST_CASE("known-device cookie: its bucket alone completes its own account's second step only",
          "[pg][auth][routes][device][rate_limiter][mfa][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    const auto dave = h.sign_in_cookie("dave", "davepassword1");
    const auto init = h.auth_db->mfa_init_enrollment("carol", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    REQUIRE(
        h.auth_db->mfa_verify_enrollment("carol", h.totp_at(init->secret_base32, 0), std::nullopt)
            .has_value());
    const auto device_only = [&](const std::string& pending, const std::string& code,
                                 const std::string& cookie) {
        AuthRoutes::note_device_only_admission(true);
        auto r = h.sink.dispatch("POST", "/login/mfa",
                                 form({{"mfa_pending_token", pending}, {"code", code}}), kFormType,
                                 {{"Cookie", cookie}});
        REQUIRE(r);
        return r->status;
    };

    SECTION("the cookie's account") {
        const auto pending = login_pending(h, "carol", "carolpassword1");
        CHECK(device_only(pending, h.totp_at(init->secret_base32), carol) == 200);
    }
    SECTION("never a forced-enrolment pending login") {
        h.cfg.mfa_enforcement = "required";
        const auto pending = login_pending(h, "dave", "davepassword1");
        CHECK(device_only(pending, "000000", dave) == 429);
    }
    SECTION("never a break-glass pending login") {
        h.cfg.auth_mode = "sso-only";
        h.cfg.break_glass_user = "carol";
        REQUIRE(h.auth_db->arm_break_glass("carol", 600).has_value());
        h.auth_routes->reset_break_glass_arm_cache_for_test();
        const auto pending = login_pending(h, "carol", "carolpassword1");
        // Back to standard so the cookie itself is honoured: only the entry's flag excludes it.
        h.cfg.auth_mode = "standard";
        h.cfg.break_glass_user.clear();
        CHECK(device_only(pending, h.totp_at(init->secret_base32), carol) == 429);
    }
}

TEST_CASE("known-device cookie: a password change or reset ends it, an unlock does not",
          "[pg][auth][routes][device][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    auto& budget = h.auth_routes->pbkdf2_budget();

    REQUIRE(h.auth_db->clear_failed_logins("carol").has_value());
    REQUIRE(h.auth_db->clear_account_lockouts("carol").has_value());
    {
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        CHECK(h.status_of("carol", "carolpassword1", carol) == 200);
    }
    SECTION("password reset") {
        h.admin_reset("carol", "carolpassword2");
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        CHECK(h.status_of("carol", "carolpassword2", carol) == 429);
    }
    SECTION("password rewritten in the store") {
        // Any rewrite of the stored hash, however it was made, ends the cookie.
        h.sql("UPDATE auth.users SET password_hash = reverse(password_hash) "
              "WHERE username = 'carol'");
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        CHECK(h.status_of("carol", "carolpassword3", carol) == 429);
    }
    SECTION("deactivated account") {
        h.sql("UPDATE auth.users SET is_active = FALSE WHERE username = 'carol'");
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
    }
}

TEST_CASE("known-device cookie: replicas on one database, and a restart, share the key",
          "[pg][auth][routes][device][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    const auto first = h.auth_db->load_or_create_device_cookie_key();
    REQUIRE(first.has_value());
    SecondReplica replica{h.auth_db, 2};
    AuthDB& second = replica.db;
    const auto again = second.load_or_create_device_cookie_key();
    REQUIRE(again.has_value());
    CHECK(again->id == first->id);
    CHECK(std::ranges::equal(again->secret.span(), first->secret.span()));

    h.auth_mgr.set_auth_db(&second);
    AuthRoutes other(h.cfg, h.auth_mgr, nullptr, nullptr, h.audit_store.get(), nullptr, nullptr,
                     h.analytics_store.get(), h.oidc_mu, h.oidc_provider);
    other.load_device_cookie_key();
    httplib::Request req;
    req.method = "POST";
    req.path = "/login";
    req.set_header("Cookie", carol);
    CHECK_FALSE(other.device_cookie_limiter_key(req).empty());
    h.auth_mgr.set_auth_db(h.auth_db.get());

    // The key column is in the KEK rotation scan: re-wrapped, still readable.
    yuzu::server::pg::PgConn conn{PQconnectdb(h.auth_db.dsn().c_str())};
    const auto rotated = h.auth_db.codec().rotate_kek(conn.get());
    REQUIRE(rotated.has_value());
    const auto oldest = h.auth_db.codec().oldest_kek_version_in_use(conn.get());
    REQUIRE((oldest.has_value() && oldest->has_value()));
    CHECK(**oldest == *rotated);
    const auto after = h.auth_db->load_or_create_device_cookie_key();
    REQUIRE(after.has_value());
    CHECK(std::ranges::equal(after->secret.span(), first->secret.span()));
}

TEST_CASE("known-device cookie: a key or account read failure never fails sign-in or boot",
          "[pg][auth][routes][device][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    auto& budget = h.auth_routes->pbkdf2_budget();
    SECTION("the account read fails: the flood 429") {
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        const auto plain = h.login("carol", "carolpassword1");
        h.sql("ALTER TABLE auth.users RENAME COLUMN password_hash TO password_hash_moved");
        const auto broken = h.login("carol", "carolpassword1", carol);
        AuthRoutes::note_device_only_admission(true);
        const auto bucket_only = h.login("carol", "carolpassword1", carol);
        REQUIRE(bucket_only);
        CHECK(bucket_only->status == 429);
        CHECK(h.lane("store_error") == 2.0);
        h.sql("ALTER TABLE auth.users RENAME COLUMN password_hash_moved TO password_hash");
        REQUIRE((plain && broken));
        CHECK(refusal_shape(*plain) == refusal_shape(*broken));
        CHECK(h.status_of("carol", "carolpassword1", carol) == 200); // the slot was released
    }
    SECTION("the key cannot be read: the lane is off") {
        h.sql("UPDATE auth.device_cookie_keys SET secret = "
              "set_byte(secret, length(secret) - 1, get_byte(secret, length(secret) - 1) # 1)");
        h.auth_routes->load_device_cookie_key();
        CHECK(h.metrics.gauge("yuzu_auth_device_key_ready").value() == 0.0);
        auto r = h.login("carol", "carolpassword1");
        REQUIRE(r);
        CHECK(r->status == 200);
        CHECK(DeviceHarness::device_pair(*r).empty());
        auto held = yuzu::test::fill_pbkdf2_budget(budget);
        CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
    }
}

TEST_CASE("known-device cookie: none under sso-only or for the break-glass account",
          "[pg][auth][routes][device][8307]") {
    DeviceHarness h;
    const auto carol = h.sign_in_cookie("carol", "carolpassword1");
    SECTION("sso-only neither honours nor loads") {
        h.cfg.auth_mode = "sso-only";
        httplib::Request req;
        req.method = "POST";
        req.path = "/login";
        req.set_header("Cookie", carol);
        CHECK(h.auth_routes->device_cookie_limiter_key(req).empty());
        h.auth_routes->load_device_cookie_key();
        CHECK(h.auth_routes->device_cookie_limiter_key(req).empty());
    }
    SECTION("the configured break-glass name") {
        h.cfg.break_glass_user = "carol";
        auto r = h.login("carol", "carolpassword1");
        REQUIRE(r);
        REQUIRE(r->status == 200);
        CHECK(DeviceHarness::device_pair(*r).empty());
        auto held = yuzu::test::fill_pbkdf2_budget(h.auth_routes->pbkdf2_budget());
        CHECK(h.status_of("carol", "carolpassword1", carol) == 429);
    }
}

TEST_CASE("known-device cookie: sso-only leaves the key gauge unpublished",
          "[pg][auth][routes][device][8307]") {
    AuthRoutesHarness h;
    h.cfg.auth_mode = "sso-only";
    h.auth_routes->load_device_cookie_key();
    // `== 0` would page for a lane that is off by design.
    CHECK(h.metrics.serialize().find("yuzu_auth_device_key_ready") == std::string::npos);
    h.cfg.auth_mode = "standard";
    h.auth_routes->load_device_cookie_key();
    CHECK(h.metrics.serialize().find("yuzu_auth_device_key_ready 1") != std::string::npos);
}

TEST_CASE("known-device cookie: concurrent first creators all read the one stored key",
          "[pg][auth][routes][device][concurrency][8307]") {
    DeviceHarness h;
    h.sql("DELETE FROM auth.device_cookie_keys");
    constexpr int kCreators = 4;
    std::vector<std::unique_ptr<SecondReplica>> replicas;
    for (int i = 0; i < kCreators; ++i)
        replicas.push_back(std::make_unique<SecondReplica>(h.auth_db, 1));
    std::vector<std::optional<std::expected<AuthDB::DeviceCookieKey, AuthDBError>>> got(kCreators);
    std::atomic<bool> go{false};
    {
        std::vector<yuzu::test::JoiningThread> threads;
        for (int i = 0; i < kCreators; ++i)
            threads.emplace_back([&, i] {
                while (!go.load())
                    std::this_thread::yield();
                got[i].emplace(replicas[i]->db.load_or_create_device_cookie_key());
            });
        go = true;
    }
    for (auto& k : got) {
        REQUIRE((k.has_value() && k->has_value()));
        CHECK((*k)->id == 1);
        CHECK(std::ranges::equal((*k)->secret.span(), (**got[0]).secret.span()));
    }
    CHECK(h.sql("SELECT count(*) FROM auth.device_cookie_keys") == "1");
}

TEST_CASE("known-device cookie: only after the second factor, and honoured for a recovery code",
          "[pg][auth][routes][device][mfa][8307]") {
    DeviceHarness h;
    const auto init = h.auth_db->mfa_init_enrollment("carol", "Yuzu", std::nullopt);
    REQUIRE(init.has_value());
    const auto enrolled =
        h.auth_db->mfa_verify_enrollment("carol", h.totp_at(init->secret_base32, 0), std::nullopt);
    REQUIRE(enrolled.has_value());

    auto step1 = h.login("carol", "carolpassword1");
    REQUIRE(step1);
    REQUIRE(step1->status == 202);
    CHECK(DeviceHarness::set_cookies(*step1).empty());
    auto token = [](const httplib::Response& r) {
        return nlohmann::json::parse(r.body).at("mfa_pending_token").get<std::string>();
    };
    auto step2 = h.sink.Post(
        "/login/mfa",
        form({{"mfa_pending_token", token(*step1)}, {"code", h.totp_at(init->secret_base32)}}),
        kFormType);
    REQUIRE(step2);
    REQUIRE(step2->status == 200);
    const auto carol = DeviceHarness::device_pair(*step2);
    REQUIRE_FALSE(carol.empty());

    const auto pending = token(*h.login("carol", "carolpassword1"));
    auto held = yuzu::test::fill_pbkdf2_budget(h.auth_routes->pbkdf2_budget());
    const auto body =
        form({{"mfa_pending_token", pending}, {"code", enrolled->recovery_codes.at(0)}});
    auto refused = h.sink.Post("/login/mfa", body, kFormType);
    REQUIRE(refused);
    CHECK(refused->status == 429);
    auto admitted = h.sink.dispatch("POST", "/login/mfa", body, kFormType, {{"Cookie", carol}});
    REQUIRE(admitted);
    CHECK(admitted->status == 200);
}

TEST_CASE("known-device cookie: forced enrolment sets it only when enrolment completes",
          "[pg][auth][routes][device][mfa][8307]") {
    DeviceHarness h;
    h.cfg.mfa_enforcement = "required";
    auto step1 = h.login("carol", "carolpassword1");
    REQUIRE(step1);
    REQUIRE(step1->status == 202);
    CHECK(DeviceHarness::set_cookies(*step1).empty());
    const auto body = nlohmann::json::parse(step1->body);
    auto done =
        h.sink.Post("/login/mfa/enroll",
                    form({{"mfa_pending_token", body.at("mfa_pending_token").get<std::string>()},
                          {"code", h.totp_at(body.at("secret_base32").get<std::string>(), 0)}}),
                    kFormType);
    REQUIRE(done);
    REQUIRE(done->status == 200);
    CHECK_FALSE(DeviceHarness::device_pair(*done).empty());
}

// The case the lane exists for: a 16-worker pool (cap 8, device lane 1) under a continuous flood
// from many sources naming ONE known account. Real threads, real hashing, real row locks. The
// per-account interval is shortened (the deterministic cases above pin the rate) and the counts
// allow a few transient refusals on a loaded machine; without the lane the holder gets none.
TEST_CASE("known-device lane: pool of 16 under a flood naming one known account",
          "[pg][auth][routes][device][flood][8307]") {
    DeviceHarness h;
    const auto sz = yuzu::server::login_sizing(16, 4);
    REQUIRE((sz.cap == 8 && sz.device_lane == 1));
    constexpr auto kInterval = std::chrono::milliseconds(100);
    h.auth_routes->pbkdf2_budget().set_cap(sz.cap);
    h.auth_routes->pbkdf2_budget().set_device_min_interval(kInterval);
    auto proxies = yuzu::server::client_key::TrustedProxyConfig::make({"10.0.0.0/24"}, 1);
    REQUIRE(proxies.has_value());
    h.auth_routes->set_client_key_config(*proxies);
    h.sink.peer_addr = "10.0.0.1";
    // The server's default pool size (--postgres-pool-size 16), not the fixture's 4.
    SecondReplica replica{h.auth_db, 16};
    h.auth_mgr.set_auth_db(&replica.db);
    struct Restore {
        AuthRoutesHarness& h;
        ~Restore() { h.auth_mgr.set_auth_db(h.auth_db.get()); }
    } restore{h};

    const bool lockout = GENERATE(false, true);
    const std::string target = GENERATE(as<std::string>{}, "carol", "dave");
    const bool recognised = GENERATE(false, true);
    CAPTURE(lockout, target, recognised);
    h.cfg.auth_lockout_threshold = lockout ? 5 : 0;
    h.cfg.auth_lockout_account_threshold = 10; // the flood arms the account lock quickly
    // The one combination where the account lock, not the lane, decides the holder's answer: the
    // flood names the holder's account and the holder's address is not a recognised one.
    const bool account_locks_holder = lockout && target == "carol" && !recognised;
    // Status of the holder's request, or -1 for no response.
    const auto holder = [&](const std::string& cookie, const std::string& ip) {
        std::unordered_map<std::string, std::string> hdr{{"X-Forwarded-For", ip}};
        if (!cookie.empty())
            hdr.emplace("Cookie", cookie);
        return h.sink.dispatch("POST", "/login",
                               form({{"username", "carol"}, {"password", "carolpassword1"}}),
                               kFormType, hdr);
    };
    auto first = holder("", "192.0.2.10");
    REQUIRE(first);
    REQUIRE(first->status == 200);
    const auto carol = DeviceHarness::device_pair(*first);
    const std::string holder_ip = recognised ? "192.0.2.10" : "192.0.2.99";

    std::atomic<bool> stop{false};
    std::atomic<bool> flood_threw{false};
    std::atomic<int> flood_sent{0};
    std::map<int, int> with_cookie;
    {
        std::vector<yuzu::test::JoiningThread> flood;
        // Declared after the threads, so it stops them before they are joined on any exit.
        struct StopFlood {
            std::atomic<bool>& stop;
            ~StopFlood() { stop = true; }
        };
        // 15 concurrent requests: one of the 16 workers is left for the holder.
        flood.reserve(15);
        StopFlood stopper{stop};
        for (int t = 0; t < 15; ++t)
            flood.emplace_back([&, t] {
                try {
                    for (int i = 0; !stop.load(); ++i) {
                        const std::string ip =
                            "198.51." + std::to_string(t) + "." + std::to_string(i % 250 + 1);
                        (void)h.sink.dispatch(
                            "POST", "/login",
                            form({{"username", target}, {"password", "flood-guess-123"}}),
                            kFormType, {{"X-Forwarded-For", ip}});
                        ++flood_sent;
                    }
                } catch (...) {
                    flood_threw = true;
                }
            });
        // Under way: requests are being answered and, where it matters, the lock is armed.
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        const auto under_way = [&] {
            if (flood_sent.load() < 200)
                return false;
            if (!account_locks_holder)
                return true;
            const auto st = replica.db.lockout_status("carol");
            return st.has_value() && st->locked;
        };
        while (!under_way() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        CHECK(under_way());
        for (int i = 0; i < 10; ++i) {
            const auto r = holder(carol, holder_ip);
            with_cookie[r ? r->status : -1]++;
            std::this_thread::sleep_for(kInterval + std::chrono::milliseconds(10));
        }
    }
    CHECK_FALSE(flood_threw.load());
    CAPTURE(with_cookie[200], with_cookie[401], with_cookie[429], with_cookie[503], with_cookie[-1],
            h.lane("admitted"), flood_sent.load());
    if (account_locks_holder) {
        CHECK(with_cookie[200] == 0);
        CHECK(with_cookie[401] >= 8);
    } else {
        CHECK(with_cookie[200] >= 8);
        CHECK(h.lane("admitted") >= 1.0);
    }
}
