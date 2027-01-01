/**
 * auth_db.cpp — Postgres-backed authentication persistence for Yuzu Server
 * (ADR-0006 server substrate migration; schema `auth`).
 *
 * Fixes carried forward from the SQLite-era Red Team review (semantics
 * preserved across the port):
 * - C1: Role parameter stripped from user creation (admin-only via separate endpoint)
 * - C2: Enrollment token consumption is atomic + persisted immediately
 * - C3: OIDC admin role ONLY via group membership (removed local username matching)
 * - H1: Username validation (alphanumeric + ._- only, no ':' config injection)
 *
 * ★ Security fix carried by THIS port: MFA readers that touch
 * `mfa_totp_secret` now fail CLOSED (`AuthDBError::SecretUnavailable`) on any
 * decrypt failure, rather than silently reading as "not enrolled" / "code
 * didn't match" — see auth_db.hpp's `AuthDBError::SecretUnavailable` doc.
 */

#include <yuzu/server/auth_db.hpp>

#include "background_jobs.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_migration_runner.hpp"
#include "acquire_retry.hpp"
#include "auth_lock_bounds.hpp" // kAuthRecheckLockTimeout: the write budget the owners stay below
#include "auth_db_sql_helpers.hpp" // one copy of the soft-delete / role-write statements (#4966)
#include "client_key.hpp"           // kUnattributed: never a recognised source (#10879)
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg/secret_codec.hpp"
#include "totp.hpp"

#include <yuzu/log_token.hpp> // log_key_token: IdP-controlled principal in log lines
#include <yuzu/server/auth.hpp>

#include <spdlog/spdlog.h>

#include <libpq-fe.h>

// MSVC's STL does not transitively include these via <regex>/<chrono>/<thread>.
// Keep them explicit (cf. governance round 7ea7be6 + xp-B1 / cpp-SH-2).
#include <algorithm> // std::min
#include <atomic>
#include <cctype> // std::isalnum / std::toupper
#include <chrono>
#include <cstdint>
#include <cstdlib> // std::strtoll
#include <mutex>
#include <span>
#include <stdexcept> // std::runtime_error: the salt-draw catch (#6995)
#include <thread>
#include <vector>

namespace yuzu::server {

// The reserved engine-principal namespace (auth-engine-principals design
// §3.3 / decision log #3). Single literal so every write-surface guard in
// this file agrees on the exact prefix rather than re-deriving it.
// `rbac_store.cpp` has its own internal-linkage `kEnginePrefix` for the same
// string — no shared header exists across those two translation units, so
// this is auth_db.cpp's own copy.
constexpr std::string_view kEngineReservedPrefix = "engine:";

// ── Username Validation (H1 Fix) ─────────────────────────────────────────────

bool is_valid_username(const std::string& username) {
    if (username.empty() || username.size() > 64) {
        spdlog::warn("Username validation failed: invalid length ({})", username.size());
        return false;
    }
    for (char c : username) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '_' && c != '-') {
            // `username` can be an IdP-derived SSO principal (is_valid_principal calls this first
            // for every OIDC sign-in): fold the log copies, never the value under test.
            spdlog::warn("Username validation failed: invalid character '{}' in '{}'",
                         ::yuzu::log_key_token(std::string_view(&c, 1)),
                         ::yuzu::log_key_token(username));
            return false;
        }
    }
    return true;
}

bool is_reserved_identity_prefix(const std::string& username) {
    static constexpr std::string_view kReservedPrefixes[] = {"oidc:", "saml:", "ad:",
                                                              kEngineReservedPrefix};
    for (auto prefix : kReservedPrefixes) {
        if (username.size() < prefix.size())
            continue;
        bool matches = true;
        for (std::size_t i = 0; i < prefix.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(username[i])) !=
                std::tolower(static_cast<unsigned char>(prefix[i]))) {
                matches = false;
                break;
            }
        }
        if (matches)
            return true;
    }
    return false;
}

bool is_valid_principal(const std::string& s) {
    if (is_valid_username(s)) {
        return true;
    }
    if (!is_reserved_identity_prefix(s)) {
        return false;
    }
    if (s.empty() || s.size() > 255) {
        return false;
    }
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F || c == ';' || c == '=' || c == '\\' || c == '\'' ||
            c == '"' || c == '`' || c == ' ') {
            return false;
        }
    }
    return true;
}

namespace {

// ── PG result helpers ────────────────────────────────────────────────────────

// Null-safe column read: a NULL cell degrades to "" rather than dereferencing
// a nullptr into std::string. Mirrors api_token_store.cpp's `col`.
const char* col(PGresult* res, int row, int c) {
    return PQgetisnull(res, row, c) ? "" : PQgetvalue(res, row, c);
}

int64_t to_i64(const char* s) {
    if (s == nullptr || s[0] == '\0')
        return 0;
    return static_cast<int64_t>(std::strtoll(s, nullptr, 10));
}

bool to_bool(const char* s) {
    return s != nullptr && (s[0] == 't' || s[0] == 'T' || s[0] == '1');
}

/// SQLSTATE of a failed result ("" when none): a 5-character code, safe to log.
std::string sqlstate_of(const pg::PgResult& res) {
    const char* p = PQresultErrorField(res.get(), PG_DIAG_SQLSTATE);
    return p ? std::string(p) : std::string{};
}

std::string col_str(PGresult* res, int row, int c) { return std::string(col(res, row, c)); }

/// True if `s` contains an embedded NUL byte. PostgreSQL `text` columns
/// cannot round-trip one — `pg::exec_params` hands libpq a NUL-terminated
/// C string regardless of the caller's `std::string` length, so anything
/// after the first NUL is silently dropped on write, not stored. Same
/// truncation class as the SCIM parse-boundary guard
/// (`scim_json.cpp::has_embedded_nul`, #2018 UP-3) — `external_sub` in
/// particular is identity-matching material (SSO re-login resolves by
/// `external_iss`+`external_sub`), so a silently-truncated value here would
/// let a crafted "victim-sub\0decoy" collide with a shorter legitimate
/// subject.
bool has_embedded_nul(std::string_view s) {
    return s.find('\0') != std::string_view::npos;
}

// Same first advisory-lock key as PgMigrationRunner/SecretCodec (cluster-wide
// "yuzu" namespace, 2037545589); constant second key scoped to first-boot
// admin seeding. `INSERT ... SELECT ... WHERE NOT EXISTS` alone is NOT
// race-free under READ COMMITTED: two server processes racing first boot can
// each run their SELECT against a still-empty `auth.users`, see zero rows,
// and both proceed to INSERT before either commits — two admins (unhappy F2,
// governance hardening round). Wrapping the whole statement in a
// transaction-scoped advisory lock serializes the two processes so the loser
// re-evaluates WHERE NOT EXISTS against the winner's now-committed row and
// correctly no-ops.
constexpr const char* kSeedAdminLockSql =
    // Literal second key (not hashtext, which is NOT guaranteed stable across
    // Postgres major versions — two mixed-version first-boot processes could
    // otherwise compute different locks and both seed). `1` in the shared
    // `2037545589` yuzu namespace (the migration runner's global lock uses `0`).
    //
    // Duplicated byte-for-byte in `rbac_admin_authority_owner.cpp`'s
    // anonymous-namespace `kProvisionFirstAdminLockSql` (no shared header
    // exists between the two TUs) — the two MUST stay equal, or
    // `RbacStore::provision_first_admin` and `AuthDB::seed_admin_if_empty`
    // stop serializing against each other on a shared first boot. Changing
    // this literal without updating that copy silently reopens the race
    // both comments describe.
    "SELECT pg_advisory_xact_lock(2037545589, 1)";

// Legacy enrollment .cfg import (WS-6 6.2): second key `2` in the same namespace,
// distinct from `0` (PgMigrationRunner's global lock) and `1` (first-boot admin
// seed above). Literal for the same cross-version-stability reason as `1`.
constexpr const char* kEnrollmentImportLockSql = "SELECT pg_advisory_xact_lock(2037545589, 2)";

// ── Schema ────────────────────────────────────────────────────────────────

constexpr const char* kStoreName = "auth";

// Bounded acquires (ADR-0012 §2). Reads get the shorter budget; multi-
// statement / mutation paths get a little more room. Neither is unbounded —
// unbounded `acquire()` is construction-only (used once, in the ctor).
constexpr std::chrono::milliseconds kReadTimeout{1500};
constexpr std::chrono::milliseconds kWriteTimeout{kAuthRecheckLockTimeout};
// Also the lock_timeout of recheck_role_locked; CredentialChangeOwner::kWriteTimeout and
// MfaDisableOwner::kWriteTimeout MUST both stay strictly below it (R22e). The value lives in
// auth_lock_bounds.hpp, where a static_assert beside each owner enforces the ordering.

// Bounded acquire-retry (issue #2396). The shared PG pool arms a short
// connect-backoff breaker after a connectivity hiccup (pg_pool.cpp): for a
// 200ms..5s window EVERY acquire returns an empty lease *immediately*, so a
// single transient blip denies logins fleet-wide even after the database has
// recovered. A first acquire can also come back empty under genuine pool
// saturation. Both are TRANSIENT. `acquire_with_retry` rides one out by
// retrying the acquire a few times within a tight total budget, so a
// momentary blip does not turn into a total console lockout.
//
// This NEVER weakens the fail-closed guarantee: on budget exhaustion the
// caller still returns a store-unavailable error (`StoreBusy`) ->
// `is_store_unavailable()` -> 503, no session minted. Only the ACQUIRE is
// retried; a query that RAN and errored (non-`PGRES_TUPLES_OK`) is not an empty
// lease, will not self-heal in milliseconds, and is never retried.
//
// SCOPE (deliberately narrow — governance Gate 4, worker-pool starvation).
// Applied ONLY to the login-DECISION reads `mfa_status` and `load_mfa_row`,
// which run after the password step has released its PBKDF2 slot. It is
// deliberately NOT applied to the lockout reserve / refund
// (`reserve_password_attempt`, `refund_password_attempt`), which keep their
// plain single bounded acquire and run while the request holds a PBKDF2 slot:
// sleeping there would hold the slot and an httplib worker through an outage,
// so a login pile-up would starve unrelated routes (/metrics, SSE). `mfa_status`
// is also the exact call #2396 names as denying ALL logins - it 503s a
// legitimate, correct-password login on a blip. A failed reserve is itself a
// fail-CLOSED 503 and the client retries. NO `acquire_with_retry` call
// therefore ever sleeps while a PBKDF2 slot is held.
// Worst-case added latency past the first attempt:
// kAcquireRetries * (kAcquireRetryBackoff + kAcquireRetryTimeout) =
// 2 * (150 + 150) = 600ms.
constexpr int kAcquireRetries = 2; // extra attempts AFTER the first
constexpr std::chrono::milliseconds kAcquireRetryBackoff{150};
// >= the backoff so the retry acquire actually has time to catch a
// just-freed connection once the breaker clears, rather than fast-failing a
// too-narrow window into a false StoreBusy under mere contention (Gate 4 UP-3).
constexpr std::chrono::milliseconds kAcquireRetryTimeout{150};

// Acquire a pooled connection, retrying a bounded number of times on a
// transient empty lease (see the block above). Returns an empty lease iff the
// budget is exhausted — the caller maps that to `AuthDBError::StoreBusy`. The
// retry loop itself lives in the header-only, pool-free
// `detail::acquire_with_bounded_retry` so its ride-out-to-success behaviour is
// deterministically unit-testable without a live pool (adv-review CDX-P1-02).
[[nodiscard]] pg::PgPool::Lease acquire_with_retry(pg::PgPool& pool,
                                                   std::chrono::milliseconds first_timeout) {
    return detail::acquire_with_bounded_retry(
        kAcquireRetries,
        [&](bool first) {
            return pool.try_acquire_for(first ? first_timeout : kAcquireRetryTimeout);
        },
        [] { std::this_thread::sleep_for(kAcquireRetryBackoff); });
}

// #6079: the body of `users_mfa_factor_gen()`, pinned. ONE constant feeds both the v3 migration
// (the text between the `$$` delimiters, which Postgres stores verbatim as `pg_proc.prosrc`) and
// the validation query (`prosrc = $1`), so the two cannot drift: a function replaced with any
// other body is reported as tampering. Application code never writes `mfa_factor_gen`; the trigger
// assigns it on EVERY change of `mfa_enrolled_at`, whichever binary issued the UPDATE.
// The value is an opaque token, not a counter: each change draws a fresh random value in
// [1, 2^60], the last 15 hex digits of a version-4 UUID from `gen_random_uuid()` (a CSPRNG, core
// in PostgreSQL 13+), which sit past the UUID's fixed version and variant nibbles. Consumers only
// compare it for equality, and 0 means "never assigned". Why random: after an auth-only database
// restore over a newer `session_store`, a counter would walk back onto a value that a surviving
// stored proof carries, and that stale proof would match again; a random value is not reproduced
// by replaying enrolments on the restored row. The distinctness guard keeps two changes of one
// row in one transaction different even in the one-in-2^60 case of a repeated draw.
// The function is created with `SET search_path = pg_catalog, pg_temp`, so the names it calls
// (`gen_random_uuid`, `replace`, `substr`) and the operators it uses resolve in pg_catalog and
// never in a schema the calling session lists first: without the pin, a session whose search_path
// names a writable schema before pg_catalog could shadow them and force a known generation.
// pg_temp is listed LAST on purpose: a path that omits it still searches the session's temporary
// schema FIRST for relations and types, so a role with TEMP privilege could create a temporary
// type named `text` (the body's `::text`) plus implicit casts through it and force a known
// generation; listed explicitly, pg_temp is searched after pg_catalog and can no longer win.
// The boot check requires the pin (`pg_proc.proconfig`), so a `CREATE OR REPLACE FUNCTION` that
// omits the SET clause (which resets `proconfig`) is reported as tampering.
// FROZEN: shipped in migration v3 and pinned byte-for-byte by the boot check, together with the
// SET clause; changing either needs a NEW migration (CREATE OR REPLACE) and an accepted (old,new)
// pair in the check, or every migrated replica refuses to boot.
constexpr std::string_view kUsersMfaFactorGenBody =
    "\n"
    "BEGIN\n"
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

// v3 is a hard cutover (no upgrade path, no seed): the column starts at 0 for every existing row
// and the trigger assigns a fresh value at the next enrolment change. An enrolled account that
// already exists when this migration runs therefore reads generation 0, which every gate refuses
// (503 `mfa_proof_unavailable`) until `yuzu-server --mfa-reset <user>` re-enrols it, so the
// cutover is meant for a fresh database.
std::string migration_v3_sql() {
    std::string sql;
    sql += "SET LOCAL lock_timeout = '3s'; ";
    sql += "ALTER TABLE users ADD COLUMN mfa_factor_gen BIGINT NOT NULL DEFAULT 0; ";
    sql += "CREATE FUNCTION users_mfa_factor_gen() RETURNS trigger LANGUAGE plpgsql "
           "SET search_path = pg_catalog, pg_temp AS $$";
    sql += kUsersMfaFactorGenBody;
    sql += "$$; ";
    sql += "CREATE TRIGGER users_mfa_factor_gen BEFORE UPDATE OF mfa_enrolled_at, mfa_factor_gen "
           "ON users FOR EACH ROW EXECUTE FUNCTION users_mfa_factor_gen(); ";
    // ENABLE ALWAYS (pg_trigger.tgenabled = 'A') fires under every session_replication_role; the
    // default 'O' is skipped under 'replica', which a restore tool or a superuser can select.
    sql += "ALTER TABLE users ENABLE ALWAYS TRIGGER users_mfa_factor_gen;";
    return sql;
}

const std::vector<pg::PgMigration>& migrations() {
    // Unqualified DDL: the runner sets search_path to the store schema for
    // the migration txn. Runtime statements below schema-qualify explicitly
    // (`auth.users`, ...). Deliberately NO `sessions` / `auth_kv` tables —
    // sessions stay in-memory only (AuthManager's `sessions_` map); `auth_kv`
    // was unused scaffolding in the SQLite era and is not carried forward.
    //
    // EXTERNAL cross-schema reader of `users.is_active` (routed-concerns
    // access-control table, "A2 global human role assignment" row):
    // `RbacStore::unassign_role`'s last-Administrator guard
    // (`RbacAdminAuthorityOwner`, rbac_admin_authority_owner.cpp) runs
    // `rbac_store.principal_roles JOIN auth.users ... WHERE
    // u.is_active` in its OWN transaction, on the assumption this column
    // keeps its name and its "not soft-deleted / deactivated" meaning — the
    // precondition every LOCAL PASSWORD login path filters on (lockout via
    // locked_until/failed_login_count, an MFA-enrolled-but-pending account,
    // and --auth-mode=sso-only all additionally gate the local path). An
    // OIDC/SAML session is minted directly from IdP group membership
    // (AuthManager::create_oidc_session/create_saml_session, auth.cpp) and
    // never reads this column at all — see docs/user-manual/rbac.md's
    // local-account-only-check note (#4966) for the resulting guard-coverage
    // gap. A rename fails the guard closed (SQL error); a change to what
    // `is_active` *means* silently changes what the guard counts.
    //
    // The guard (`RbacAdminAuthorityOwner`, rbac_admin_authority_owner.cpp) also TAKES
    // A ROW LOCK on one `auth.users` row: for an Administrator unassign whose removed
    // grant was not already among the rows it counted, it runs `SELECT <the account
    // predicate> FROM auth.users WHERE username = $1 FOR UPDATE` (the same predicate as the
    // count: active and not a `saml` row) for the deleted principal after its
    // DELETE, so a concurrent reactivation (`reactivate_user`, a single autocommit
    // UPDATE that just blocks on this lock) cannot commit between that read and the
    // guard's own COMMIT. The lock order is documented in
    // rbac_admin_authority_owner.hpp: `principal_roles` rows, then one `auth.users`
    // row, then `rbac_meta`. A change here that holds an `auth.users` row lock and then
    // touches `principal_roles` or `rbac_meta` would invert it and can deadlock. The
    // last-Administrator guard for account lifecycle (#4966) honours that order: it lives
    // in the owner (`RbacAdminAuthorityOwner::deactivate_account` / `set_local_role`),
    // which takes `rbac_enabled` and the counted `principal_roles` rows BEFORE its one
    // `auth.users` row, and calls this file's `auth_sql::` statements (auth_db_sql_helpers.hpp)
    // so the soft delete and the role write exist once. Keep this file free of
    // `rbac_store` SQL (tests/test_rbac_query_owner_seam.py pins it).
    //
    // A1's `RbacAdminAuthorityOwner::set_enforcement` (`RbacStore::set_rbac_enforcement`
    // delegates to it, same as `unassign_role` above) is the SECOND external
    // cross-schema reader of `users.is_active` (its enable direction shares
    // the identical JOIN above via `kAuthenticatableAdminGrantsFrom`) — and so
    // is its sibling `regime_authority` (`RbacStore::check_caller_authorized_
    // under_current_regime`'s own delegate), reusing the SAME fragment for its
    // own fresh regime read. Both ALSO read `users.role` for the literal
    // `'admin'` on the DISABLE-regime path (written here by the first-admin
    // bootstrap and by `update_role`'s `SET role = $1`) — a rename of EITHER
    // column fails that guard closed
    // the same way.
    static const std::vector<pg::PgMigration> kMigrations = {
        {1,
         "CREATE TABLE users ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  username TEXT NOT NULL UNIQUE,"
         "  password_hash TEXT NOT NULL DEFAULT '',"
         "  salt_hex TEXT NOT NULL DEFAULT '',"
         "  role TEXT NOT NULL DEFAULT 'user',"
         "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  last_login_at TIMESTAMPTZ,"
         "  is_active BOOLEAN NOT NULL DEFAULT TRUE," // see RbacStore::unassign_role back-reference
                                                      // above
         "  mfa_totp_secret BYTEA,"
         "  mfa_enrolled_at TIMESTAMPTZ,"
         "  mfa_disabled_at TIMESTAMPTZ,"
         "  mfa_last_counter BIGINT NOT NULL DEFAULT 0,"
         "  failed_login_count INTEGER NOT NULL DEFAULT 0,"
         "  last_failed_login_at TIMESTAMPTZ,"
         "  locked_until TIMESTAMPTZ,"
         "  break_glass_armed_until TIMESTAMPTZ,"
         "  elevation_eligible BOOLEAN NOT NULL DEFAULT FALSE,"
         "  identity_source TEXT NOT NULL DEFAULT 'local',"
         "  external_iss TEXT,"
         "  external_sub TEXT,"
         "  display_name TEXT,"
         "  last_seen_at TIMESTAMPTZ,"
         "  provisioning_source TEXT NOT NULL DEFAULT 'local'"
         ");"
         "CREATE INDEX users_active_idx ON users (is_active) WHERE is_active;"

         "CREATE TABLE enrollment_tokens ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  token_hash TEXT NOT NULL UNIQUE,"
         "  created_by TEXT NOT NULL,"
         "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  expires_at TIMESTAMPTZ NOT NULL,"
         "  is_used BOOLEAN NOT NULL DEFAULT FALSE,"
         "  used_at TIMESTAMPTZ,"
         "  used_by_agent_id TEXT"
         ");"
         "CREATE INDEX enrollment_tokens_expires_idx ON enrollment_tokens (expires_at);"

         "CREATE TABLE pending_agents ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  agent_id TEXT NOT NULL UNIQUE,"
         "  hostname TEXT NOT NULL,"
         "  os TEXT,"
         "  arch TEXT,"
         "  agent_version TEXT,"
         "  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  approved_at TIMESTAMPTZ,"
         "  approved_by TEXT,"
         "  status TEXT NOT NULL DEFAULT 'pending'"
         ");"
         "CREATE INDEX pending_agents_status_idx ON pending_agents (status);"

         "CREATE TABLE mfa_recovery_codes ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  username TEXT NOT NULL,"
         "  code_hash TEXT NOT NULL,"
         "  code_salt TEXT NOT NULL,"
         "  consumed_at TIMESTAMPTZ,"
         "  created_at TIMESTAMPTZ NOT NULL DEFAULT now()"
         ");"
         "CREATE INDEX mfa_recovery_username_idx ON mfa_recovery_codes (username);"
         "CREATE INDEX mfa_recovery_unconsumed_idx ON mfa_recovery_codes (username) "
         "  WHERE consumed_at IS NULL;"},

        // v2 (WS-6 slice 6.2, ADR-2002 §8): the enrollment token + pending-agent
        // state moves from per-replica .cfg files into these tables so every
        // replica shares one authoritative view. DROP + CREATE (not ALTER): the
        // v1 tables were dead scaffolding with NO production writer (enrollment
        // lived in AuthManager's in-memory maps + enrollment-tokens.cfg /
        // pending-agents.cfg), so there is no row to carry and the clean shape
        // differs in every column. The v1 step above is deliberately untouched
        // (a v0 -> v2 boot still creates then drops them; cheap and keeps the
        // migration history append-only). NO prune pass: a token row IS the audit
        // trail of an enrollment.
        //
        // All timestamps are authored from PG now() in SQL; expiry is evaluated
        // in SQL (`expires_at IS NULL OR expires_at > now()`) — never against a
        // replica clock. `expires_at` NULL = never expires; `max_uses` 0 =
        // unlimited. `token_id` (8 hex of the hash) is UNIQUE so a display-id
        // collision surfaces as 23505 and the creator regenerates rather than
        // overwriting an existing token. Only the SHA-256 `token_hash` is stored.
        {2,
         "DROP TABLE enrollment_tokens;"
         "DROP TABLE pending_agents;"

         "CREATE TABLE enrollment_tokens ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  token_id TEXT NOT NULL UNIQUE,"
         "  token_hash TEXT NOT NULL UNIQUE,"
         "  label TEXT NOT NULL DEFAULT '',"
         "  max_uses INTEGER NOT NULL CHECK (max_uses >= 0)," // 0 = unlimited
         "  use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),"
         "  revoked BOOLEAN NOT NULL DEFAULT FALSE,"
         "  created_by TEXT NOT NULL DEFAULT '',"
         "  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  expires_at TIMESTAMPTZ," // NULL = never expires
         "  last_used_at TIMESTAMPTZ,"
         "  last_consumed_by_agent_id TEXT"
         ");"

         "CREATE TABLE pending_agents ("
         "  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
         "  agent_id TEXT NOT NULL UNIQUE,"
         "  hostname TEXT NOT NULL DEFAULT '',"
         "  os TEXT NOT NULL DEFAULT '',"
         "  arch TEXT NOT NULL DEFAULT '',"
         "  agent_version TEXT NOT NULL DEFAULT '',"
         "  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  status TEXT NOT NULL DEFAULT 'pending' "
         "    CHECK (status IN ('pending','approved','denied')),"
         "  status_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  status_changed_by TEXT NOT NULL DEFAULT ''"
         ");"
         "CREATE INDEX pending_agents_status_idx ON pending_agents (status);"

         // One-time legacy-.cfg import markers (per-FILE key, content
         // fingerprint) — written by the boot importer (a later 6.2 commit) in
         // the same txn as the imported rows, so a re-run or a restored old
         // backup file can be told apart from a first import.
         "CREATE TABLE import_meta ("
         "  key TEXT PRIMARY KEY,"
         "  fingerprint TEXT NOT NULL,"
         "  imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  imported_by TEXT NOT NULL DEFAULT ''"
         ");"},

        // v3 (#6079): a database-owned factor generation on `users`. The row trigger assigns a
        // fresh random token on every change of `mfa_enrolled_at`, so "which factor is enrolled
        // right now" is a value no repeated or skewed enrolment timestamp can forge and no
        // restored row can re-issue (see kUsersMfaFactorGenBody). Every existing row
        // starts at 0 (a hard cutover: no seed, see migration_v3_sql). A legacy binary ignores the
        // column but its enrol and clear UPDATEs still fire the trigger. The 3 s lock_timeout
        // bounds the ALTER and CREATE TRIGGER waits: while they queue behind a long transaction,
        // every new users query on a running peer queues behind them, so a short cap keeps that
        // stall short. A failed attempt rolls back and the next boot retries it.
        {3, migration_v3_sql()},
        // v4 (WP03 F8/F15): durable per-account MFA failure budget, separate from the password
        // lockout columns so a password success cannot reset it. Additive; defaults are inert.
        {4, "SET LOCAL lock_timeout = '3s'; "
            "ALTER TABLE users ADD COLUMN mfa_failed_count INTEGER NOT NULL DEFAULT 0, "
            "ADD COLUMN mfa_locked_until TIMESTAMPTZ, ADD COLUMN mfa_last_attempt_at TIMESTAMPTZ;"},
        // v5 (#5182): the administrator-group fact written by each OIDC sign-in's identity
        // write. NULL on every existing row (NULL = no sign-in has attested admin); only
        // upsert_sso_identity writes it. Additive, same lock_timeout shape as v4.
        {5, "SET LOCAL lock_timeout = '3s'; "
            "ALTER TABLE users ADD COLUMN idp_admin_group TEXT, "
            "ADD COLUMN idp_admin_asserted_at TIMESTAMPTZ;"},
        // v6 (#10879): the per-(user, source) password-attempt tier. `source` is the resolved
        // login client key. `known_at` is the last completed password sign-in from it. The
        // account-wide columns on `users` are the account threshold, counted in a window that
        // starts at `failed_login_window_started_at`.
        {6,
         "SET LOCAL lock_timeout = '3s'; "
         "ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_window_started_at TIMESTAMPTZ; "
         "CREATE TABLE IF NOT EXISTS login_source_attempts ("
         "  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
         "  source TEXT NOT NULL,"
         "  failed_count INTEGER NOT NULL DEFAULT 0,"
         "  last_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),"
         "  locked_until TIMESTAMPTZ,"
         "  known_at TIMESTAMPTZ,"
         "  PRIMARY KEY (user_id, source));"},
        // v7 (#8307): the known-device cookie key. `secret` is a SecretCodec envelope
        // (ADR-0010), never the key itself; `id` is the key id carried in the cookie.
        {7, "CREATE TABLE IF NOT EXISTS device_cookie_keys ("
            "  id BIGINT PRIMARY KEY CHECK (id = 1),"
            "  secret BYTEA NOT NULL,"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT now());"},
    };
    return kMigrations;
}

constexpr int kRecoveryCodeCount = 10;
constexpr int kRecoveryCodePbkdfIters = 100'000;

// Txn-free core of recovery-code regeneration: DELETE the user's existing
// codes and INSERT `kRecoveryCodeCount` fresh ones, on a connection the
// CALLER already holds inside an open transaction (mirrors the SQLite-era
// `regenerate_recovery_codes_locked`, ported from `TxnGuard` to
// `pool.with_txn_for`'s callback connection).
//
// CONTRACT: the caller MUST already hold the `auth.users` row lock for
// `username` (a `SELECT … FOR UPDATE` or a guarded row `UPDATE`) for the life
// of this call. DELETE-all + INSERT is NOT self-serializing — two concurrent
// callers without that lock each persist 10 rows (20 total under READ
// COMMITTED, since neither DELETE sees the other's uncommitted INSERTs) and
// each receive a code set that does not match storage (#3779).
// `mfa_verify_enrollment` holds it via its guarded `UPDATE`;
// `mfa_regenerate_recovery_codes` via a `SELECT … FOR UPDATE`.
[[nodiscard]] std::expected<std::vector<std::string>, AuthDBError>
regenerate_recovery_codes_locked(PGconn* conn, const std::string& username) {
    pg::PgResult del = pg::exec_params(conn, "DELETE FROM auth.mfa_recovery_codes WHERE username = $1",
                                       std::vector<std::string>{username});
    if (del.status() != PGRES_COMMAND_OK)
        return std::unexpected(AuthDBError::WriteFailed);

    std::vector<std::string> raw_codes;
    raw_codes.reserve(kRecoveryCodeCount);
    for (int i = 0; i < kRecoveryCodeCount; ++i) {
        auto minted = mfa::random_recovery_code();
        if (!minted.has_value()) {
            // #4763: CSPRNG failure — fail closed. Returning unexpected makes the
            // caller roll back the txn, so the DELETE above is undone and the
            // user keeps their existing codes; no partial set is ever issued.
            spdlog::error("regenerate_recovery_codes: CSPRNG failure minting a recovery code "
                          "for '{}' — refusing to issue recovery codes",
                          username);
            return std::unexpected(AuthDBError::EntropyUnavailable); // #6995: not a store fault
        }
        auto code = std::move(*minted);
        std::string norm;
        norm.reserve(code.size());
        for (char c : code) {
            if (c == '-' || c == ' ')
                continue;
            norm += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
        // #6995 (gov UP-1/CO-1): the per-code salt is drawn through AuthManager::random_bytes,
        // which THROWS (std::runtime_error) when the CSPRNG fails, unlike the typed
        // mfa::random_recovery_code draw above. Left uncaught it unwinds through the txn
        // callback (PgTxn still rolls back) into httplib, which installs no exception handler:
        // a bare 500 with NO audit row, NO event and NO counter, for the very fault class this
        // follow-up exists to make visible. Catch it HERE, inside the callback's helper, so the
        // rollback is unchanged and the fault takes the same audited EntropyUnavailable path.
        std::vector<std::uint8_t> salt;
        try {
            salt = auth::AuthManager::random_bytes(16);
        } catch (const std::runtime_error& e) {
            // runtime_error is all random_bytes throws for an entropy failure (RAND_bytes or
            // BCryptGenRandom); a std::bad_alloc is NOT an entropy fault and must propagate rather
            // than be audited and counted as one.
            spdlog::error("regenerate_recovery_codes: CSPRNG failure drawing a recovery-code salt "
                          "for '{}' ({}) - refusing to issue recovery codes",
                          username, e.what());
            return std::unexpected(AuthDBError::EntropyUnavailable);
        }
        auto salt_hex = auth::AuthManager::bytes_to_hex(salt);
        auto hash = auth::AuthManager::pbkdf2_sha256(norm, salt, kRecoveryCodePbkdfIters);

        pg::PgResult ins = pg::exec_params(
            conn, "INSERT INTO auth.mfa_recovery_codes (username, code_hash, code_salt) VALUES ($1,$2,$3)",
            std::vector<std::string>{username, hash, salt_hex});
        if (ins.status() != PGRES_COMMAND_OK)
            return std::unexpected(AuthDBError::WriteFailed);
        raw_codes.push_back(std::move(code));
    }
    return raw_codes;
}

// Row shape shared by every MFA reader that needs the encrypted secret +
// its AAD-binding row id. `secret_blob` is the raw envelope bytes (still
// encrypted) — empty when the column is NULL (no provisional/enrolled
// secret at all). `encode(col,'hex')`/`decode($n,'hex')` is used for every
// BYTEA read/write in this file rather than relying on the session's
// `bytea_output` GUC (hex is the modern default, but this makes the wire
// format explicit and GUC-independent — see the .hpp header note).
struct LoadedMfaRow {
    int64_t id{0};
    std::vector<uint8_t> secret_blob;
    bool enrolled{false};
    int64_t last_counter{0};
    // #5342 Gate 8 (F4): the stored password hash, read in the SAME statement
    // as the MFA columns — the credential anchor a `std::nullopt` caller of
    // mfa_init_enrollment / mfa_verify_enrollment binds its write to.
    // (`password_hash` is NOT NULL DEFAULT '', so an SSO-shaped row anchors
    // to '' and still compares by equality.)
    std::string password_hash_hex;
    // #6079: the DATABASE instant (now(), epoch ms) of the statement that loaded this row, i.e. of
    // the load that precedes the cryptographic check. Carried out as `MfaEnrolment::verified_ms`.
    int64_t load_ms{0};
};

// ★ SECURITY (2026-07-25 review, HIGH #2): this helper returns a TYPED
// result, never a bare `optional`, because every one of its failure modes has
// a different correct response and an `optional` cannot carry them:
//
//   * `QueryFailed`   — the pool lease timed out OR the SELECT came back
//                       non-`PGRES_TUPLES_OK` (connection reset,
//                       `statement_timeout`, failover). BOTH are store
//                       outages. The second used to collapse into the same
//                       empty answer as "this user has no secret", which let
//                       `mfa_init_enrollment` mint a fresh secret over a live
//                       provisional one during a blip — precisely the outcome
//                       its own comment below says must never happen. The
//                       earlier `acquire_failed` out-param only ever covered
//                       the lease half, so it closed half the hole.
//   * `UserNotFound`  — no active row for this username. A real business
//                       outcome, not an outage.
//   * success         — the row was read. `secret_blob` MAY be empty; that is
//                       data, not an error, and the CALLER decides what it
//                       means (for an enrolled row it is `SecretUnavailable`;
//                       for a provisional one it is "mint a fresh secret").
//                       Folding it into a failure here is what erased the
//                       enrolled-vs-absent distinction from every caller.
[[nodiscard]] std::expected<LoadedMfaRow, AuthDBError> load_mfa_row(pg::PgPool& pool,
                                                                    const std::string& username) {
    auto lease = acquire_with_retry(pool, kReadTimeout); // #2396 transient-blip ride-out
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res =
        pg::exec_params(lease.get(),
                        "SELECT id, encode(mfa_totp_secret, 'hex'), (mfa_enrolled_at IS NOT NULL), "
                        "mfa_last_counter, password_hash, (extract(epoch from now())*1000)::bigint "
                        "FROM auth.users WHERE username = $1 AND is_active = TRUE",
                        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);

    LoadedMfaRow out;
    out.id = to_i64(col(res.get(), 0, 0));
    if (!PQgetisnull(res.get(), 0, 1))
        out.secret_blob = auth::AuthManager::hex_to_bytes(col_str(res.get(), 0, 1));
    out.enrolled = to_bool(col(res.get(), 0, 2));
    out.last_counter = to_i64(col(res.get(), 0, 3));
    out.password_hash_hex = col_str(res.get(), 0, 4);
    out.load_ms = to_i64(col(res.get(), 0, 5));
    return out;
}

// Decrypt one loaded row's secret through the shared codec. Returns
// SecretUnavailable (never silently "not enrolled"/"no match") on any
// decrypt failure — the single chokepoint every MFA reader below funnels
// through.
[[nodiscard]] std::expected<SecureBuffer, AuthDBError>
decrypt_mfa_secret(pg::SecretCodec& codec, const LoadedMfaRow& row) {
    auto pk = pg::SecretCodec::encode_bigint_pk(row.id);
    auto dec = codec.decrypt(pg::SecretCodec::SecretId{"auth", "users", "mfa_totp_secret", pk},
                             row.secret_blob);
    if (!dec.has_value())
        return std::unexpected(AuthDBError::SecretUnavailable);
    return std::move(*dec);
}

// #6079: is the factor-generation trigger EFFECTIVELY in force? Reads the catalog, not the
// migration history: the trigger must exist, be ENABLE ALWAYS (tgenabled = 'A', so it also fires
// under `session_replication_role = replica`), be a BEFORE UPDATE row trigger whose column list
// is EXACTLY those two columns (attnum equality of the sorted lists; a superset is refused too,
// so a catalog edit that widened the list reads as altered), with the INSERT/DELETE/TRUNCATE
// bits clear and no WHEN clause, and call the plpgsql function of that name, in the table's
// schema, whose body is byte-identical to the pinned constant and whose `proconfig` is exactly
// `{"search_path=pg_catalog, pg_temp"}` (one element; pg_temp last so the session's temporary
// schema cannot shadow a type name first): the pin keeps the function's name resolution and
// operators independent of the caller's search_path, and a NULL `proconfig` (what
// `CREATE OR REPLACE FUNCTION` without the SET clause leaves) reads as Invalid.
// `tgtype` bits (pg_trigger.h): ROW 1, BEFORE 2,
// INSERT 4, DELETE 8, UPDATE 16, TRUNCATE 32, INSTEAD 64.
enum class BindingCheck : std::uint8_t {
    Valid,   // the query ran and the trigger is in force
    Invalid, // the query ran and the trigger is missing, disabled, replica-only, or altered
    Unknown, // the query could not run (statement failure): says nothing about the trigger
};

[[nodiscard]] BindingCheck check_factor_trigger(PGconn* conn) {
    pg::PgResult res = pg::exec_params(
        conn,
        "SELECT t.tgenabled = 'A' "
        "AND (t.tgtype & 127) = 19 "
        "AND t.tgqual IS NULL "
        "AND ARRAY(SELECT x FROM unnest(t.tgattr::int2[]) AS x ORDER BY x) = "
        "    ARRAY(SELECT attnum FROM pg_attribute "
        "           WHERE attrelid = t.tgrelid "
        "             AND attname IN ('mfa_enrolled_at','mfa_factor_gen') ORDER BY attnum) "
        "AND p.proname = 'users_mfa_factor_gen' "
        "AND p.pronamespace = (SELECT relnamespace FROM pg_class WHERE oid = t.tgrelid) "
        "AND p.prolang = (SELECT oid FROM pg_language WHERE lanname = 'plpgsql') "
        "AND p.prosrc = $1::text "
        "AND COALESCE(p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']::text[], false) "
        "FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid "
        "WHERE t.tgrelid = 'auth.users'::regclass AND t.tgname = 'users_mfa_factor_gen' "
        "AND NOT t.tgisinternal",
        std::vector<std::string>{std::string(kUsersMfaFactorGenBody)});
    if (res.status() != PGRES_TUPLES_OK)
        return BindingCheck::Unknown;
    if (PQntuples(res.get()) != 1)
        return BindingCheck::Invalid;
    return to_bool(col(res.get(), 0, 0)) ? BindingCheck::Valid : BindingCheck::Invalid;
}

} // namespace

// ── AuthDB Implementation ────────────────────────────────────────────────────

struct AuthDB::Impl {
    pg::PgPool& pool;
    pg::SecretCodec& secret_codec;
    bool open{false};
    int cleanup_interval_secs{60};

    // #6079 factor-generation binding. `binding_ok` is STICKY: once the trigger has been observed
    // not in force it never returns to true in this process, because generation changes made while
    // it was not firing cannot be reconstructed (see `AuthDB::MfaStatus::binding_enforced`).
    // Validation is request-driven: `mfa_status` re-runs it when the steady-clock deadline lapses.
    // A tampering that begins and ends between two validations is not observable by this
    // mechanism; the trust boundary is the database role, which can alter the generation itself.
    std::atomic<bool> binding_ok{true};
    std::atomic<std::int64_t> binding_next_check_ns{0}; // steady_clock ns; 0 = due now
    std::atomic<std::int64_t> binding_memo_ns{
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::seconds(60)).count()};
    // Set while the last validation could not run (BindingCheck::Unknown); cleared by the next
    // Valid result. Every `mfa_status` reports "not enforced" while it is set, so once ONE
    // check has come back inconclusive no reader (a compare-exchange loser included) reads
    // "enforced" until a later check returns Valid. A loser that arrives while the FIRST
    // inconclusive check is still in flight reads the previous state: that window is one catalog
    // query (mirrors SessionStore::last_validation_inconclusive_).
    std::atomic<bool> binding_inconclusive{false};

    // Test seams (never set in production).
    std::atomic<bool> commit_ack_lost{false};
    std::atomic<bool> force_binding_unknown{false}; // forces BindingCheck::Unknown in mfa_status
    std::function<void()> binding_check_hook;       // runs inside the forced-Unknown check
    std::mutex hook_mu;
    std::function<void()> enrolment_pre_txn_hook;

    // Background stale-provisional-MFA reaper. Sessions are no longer
    // persisted here at all, so this thread has exactly one job (unlike the
    // SQLite era, which also reaped expired session rows).
#ifdef __cpp_lib_jthread
    std::jthread cleanup_thread;
#else
    std::thread cleanup_thread;
    std::atomic<bool> stop_cleanup{false};
#endif

    Impl(pg::PgPool& p, pg::SecretCodec& sc) : pool(p), secret_codec(sc) {}

    ~Impl() {
        // Stop the cleanup thread BEFORE either reference could conceivably
        // become invalid — the thread only touches `pool`/`secret_codec`
        // (both owned by the caller, outliving this AuthDB by contract), but
        // stopping first keeps teardown ordering simple and matches the
        // SQLite-era shutdown discipline.
#ifdef __cpp_lib_jthread
        if (cleanup_thread.joinable()) {
            cleanup_thread.request_stop();
            cleanup_thread.join();
        }
#else
        stop_cleanup.store(true);
        if (cleanup_thread.joinable()) {
            cleanup_thread.join();
        }
#endif
    }
};

AuthDB::AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec)
    : AuthDB(pool, secret_codec, /*cleanup_interval_secs=*/60) {}

AuthDB::AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec, int cleanup_interval_secs)
    : AuthDB(pool, secret_codec, cleanup_interval_secs, MfaBindingCheck::kEnforce) {}

AuthDB::AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec, int cleanup_interval_secs,
               MfaBindingCheck binding_check)
    : impl_(std::make_unique<Impl>(pool, secret_codec)) {
    impl_->cleanup_interval_secs = cleanup_interval_secs;

    // Construction-only unbounded acquire (ADR-0012 §2) — every runtime
    // acquire elsewhere in this file is bounded.
    auto lease = impl_->pool.acquire();
    if (!lease) {
        spdlog::error("AuthDB: no database connection at construction ({}) — auth store disabled",
                      impl_->pool.last_error());
        return;
    }
    if (!pg::PgMigrationRunner::run(lease.get(), kStoreName, migrations())) {
        spdlog::error("AuthDB: schema migration failed — auth store disabled");
        return;
    }
    // #6079: boot gate. The generation trigger must be in force NOW, not merely recorded in
    // schema_meta: a trigger dropped, disabled, switched to replica-only or given another body
    // after the migration ran leaves the version table untouched. A failure (or a query that
    // cannot run) leaves the store closed, the same fail-closed posture as a failed migration,
    // so the server refuses to start rather than serving MFA decisions it cannot bind.
    const BindingCheck boot_check = check_factor_trigger(lease.get());
    if (binding_check == MfaBindingCheck::kBypassForRecovery) {
        // Host-CLI recovery one-shot (--mfa-reset, --break-glass-arm): a locked-out operator must
        // still be able to clear a factor or arm the break-glass account, so the store opens
        // whatever the trigger state. The binding is reported NOT enforced for the life of this
        // instance (sticky, like an observed tamper), so any binding decision made through it
        // fails closed; the one-shots make none.
        spdlog::warn("AuthDB: recovery bypass of the MFA factor-generation trigger check "
                     "(trigger state: {}); this one-shot process does not enforce factor binding",
                     boot_check == BindingCheck::Valid ? "in force"
                     : boot_check == BindingCheck::Invalid
                         ? "missing, not ENABLE ALWAYS, or altered"
                         : "unreadable");
        impl_->binding_ok.store(false);
    } else if (boot_check != BindingCheck::Valid) {
        spdlog::error("AuthDB: the MFA factor-generation trigger (auth.users_mfa_factor_gen) is "
                      "missing, not ENABLE ALWAYS, or altered - auth store disabled");
        impl_->binding_ok.store(false);
        return;
    }
    // Validated just now: the first request-driven re-validation is due one memo period out.
    impl_->binding_next_check_ns.store(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                           std::chrono::steady_clock::now().time_since_epoch())
                                           .count() +
                                       impl_->binding_memo_ns.load());
    lease.reset(); // release before touching the codec (never hold a lease across other work)

    // ADR-0010: register the secret-bearing columns (rotation and retirement walk them). This ctor
    // never calls `secret_codec.init()` — the codec is only CONSTRUCTED by the caller at this
    // point; `init()` (substrate-level boot init) runs AFTER this ctor returns, once
    // `mfa_totp_secret` has been registered and `auth.users` has been migrated, so the column it
    // validates already exists (authdb MEDIUM, governance hardening round — this comment previously
    // had the order backwards: register-then-init, not init-then-register).
    if (!impl_->secret_codec.register_secret_column({"auth", "users", "mfa_totp_secret", "id"})) {
        spdlog::error(
            "AuthDB: failed to register mfa_totp_secret as a secret column — auth store disabled");
        return;
    }

    if (!impl_->secret_codec.register_secret_column(
            {"auth", "device_cookie_keys", "secret", "id"})) {
        spdlog::error("AuthDB: failed to register device_cookie_keys.secret as a secret column — "
                      "auth store disabled");
        return;
    }

    impl_->open = true;
    spdlog::info("AuthDB: opened (schema {})", kStoreName);

    if (impl_->cleanup_interval_secs <= 0) {
        spdlog::info("AuthDB: cleanup thread disabled (interval={})", impl_->cleanup_interval_secs);
        return;
    }

    YUZU_ASSERT_BACKGROUND_JOB("auth_db.cleanup_provisional_mfa"); // WS-10 ReplicaSafe (idempotent)
#ifdef __cpp_lib_jthread
    impl_->cleanup_thread = std::jthread([this, interval = impl_->cleanup_interval_secs](
                                             std::stop_token stop) {
        while (!stop.stop_requested()) {
            for (int i = 0; i < interval && !stop.stop_requested(); ++i) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
            if (stop.stop_requested())
                break;
            auto mfa_result = cleanup_provisional_mfa();
            if (!mfa_result) {
                spdlog::warn("AuthDB: periodic provisional-MFA cleanup failed: error={}",
                             static_cast<int>(mfa_result.error()));
            } else if (*mfa_result > 0) {
                spdlog::info("AuthDB: reaped {} stale provisional MFA enrollments", *mfa_result);
            }
        }
    });
#else
    impl_->cleanup_thread = std::thread([this, interval = impl_->cleanup_interval_secs]() {
        while (!impl_->stop_cleanup.load()) {
            for (int i = 0; i < interval && !impl_->stop_cleanup.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
            if (impl_->stop_cleanup.load())
                break;
            auto mfa_result = cleanup_provisional_mfa();
            if (!mfa_result) {
                spdlog::warn("AuthDB: periodic provisional-MFA cleanup failed: error={}",
                             static_cast<int>(mfa_result.error()));
            } else if (*mfa_result > 0) {
                spdlog::info("AuthDB: reaped {} stale provisional MFA enrollments", *mfa_result);
            }
        }
    });
#endif
}

AuthDB::~AuthDB() = default;

void AuthDB::request_stop() noexcept {
    // Signal-only: request the reaper to exit but do NOT join here (the join
    // stays in ~Impl). Idempotent — safe to call before destruction and safe
    // to call more than once. The reaper checks this each 1s of its sleep, so
    // an early call lets it wind down concurrently with the rest of shutdown.
    if (!impl_)
        return;
#ifdef __cpp_lib_jthread
    impl_->cleanup_thread.request_stop();
#else
    impl_->stop_cleanup.store(true);
#endif
}

bool AuthDB::is_ready() const noexcept { return impl_ && impl_->open; }
bool AuthDB::is_open() const noexcept { return is_ready(); }

void AuthDB::set_commit_ack_lost_for_test(bool lost) noexcept {
    if (impl_)
        impl_->commit_ack_lost.store(lost, std::memory_order_release);
}

void AuthDB::set_binding_check_unknown_for_test(bool unknown) noexcept {
    if (!impl_)
        return;
    impl_->force_binding_unknown.store(unknown, std::memory_order_release);
    impl_->binding_next_check_ns.store(0); // due now
}

void AuthDB::set_binding_check_hook_for_test(std::function<void()> hook) {
    if (!impl_)
        return;
    std::lock_guard lk(impl_->hook_mu);
    impl_->binding_check_hook = std::move(hook);
}

void AuthDB::set_enrolment_pre_txn_hook_for_test(std::function<void()> hook) {
    if (!impl_)
        return;
    std::lock_guard lk(impl_->hook_mu);
    impl_->enrolment_pre_txn_hook = std::move(hook);
}

bool AuthDB::mfa_binding_enforced() const noexcept {
    return impl_ && impl_->binding_ok.load(std::memory_order_acquire);
}

void AuthDB::set_binding_validation_memo_for_test(std::chrono::milliseconds memo) noexcept {
    if (!impl_)
        return;
    impl_->binding_memo_ns.store(
        std::chrono::duration_cast<std::chrono::nanoseconds>(memo).count());
    impl_->binding_next_check_ns.store(0); // due now: the next mfa_status re-validates
}

// ── User Operations ──────────────────────────────────────────────────────────

std::expected<void, AuthDBError> AuthDB::upsert_user(const std::string& username,
                                                     const std::string& password_hash,
                                                     const std::string& salt_hex, auth::Role role) {
    if (!is_valid_username(username)) {
        spdlog::warn("upsert_user rejected invalid username: '{}'", ::yuzu::log_key_token(username));
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    std::string role_str = (role == auth::Role::admin) ? "admin" : "user";

    // INSERT ... ON CONFLICT DO NOTHING (never DO UPDATE) — prevents the
    // TOCTOU race where two concurrent requests could both pass
    // user_exists(), then one overwrites the other's credentials. Callers
    // use update_role() for role changes.
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "INSERT INTO auth.users (username, password_hash, salt_hex, role, updated_at) "
        "VALUES ($1,$2,$3,$4,now()) ON CONFLICT (username) DO NOTHING RETURNING id",
        std::vector<std::string>{username, password_hash, salt_hex, role_str});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0) {
        spdlog::warn("upsert_user: user already exists, not overwriting: '{}'", username);
        return std::unexpected(AuthDBError::UserAlreadyExists);
    }
    spdlog::info("User upserted: {} (role={})", username, role_str);
    return {};
}

std::expected<bool, AuthDBError> AuthDB::seed_admin_if_empty(const std::string& username,
                                                              const std::string& password_hash,
                                                              const std::string& salt_hex) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Advisory-lock-guarded transaction (governance hardening round, unhappy
    // F2): the `INSERT ... SELECT ... WHERE NOT EXISTS` statement alone is
    // NOT race-free under READ COMMITTED — see kSeedAdminLockSql's doc
    // comment. Taking `pg_advisory_xact_lock` first serializes two processes
    // racing first boot so only one ever inserts.
    bool seeded = false;
    const bool ok = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult lock_res{PQexec(conn, kSeedAdminLockSql)};
        if (lock_res.status() != PGRES_TUPLES_OK)
            return false;
        pg::PgResult res = pg::exec_params(
            conn,
            "INSERT INTO auth.users (username, password_hash, salt_hex, role) "
            "SELECT $1, $2, $3, 'admin' WHERE NOT EXISTS (SELECT 1 FROM auth.users) RETURNING id",
            std::vector<std::string>{username, password_hash, salt_hex});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        seeded = PQntuples(res.get()) > 0;
        return true;
    });
    if (!ok)
        return std::unexpected(AuthDBError::WriteFailed);
    if (seeded)
        spdlog::info("AuthDB: seeded first admin user '{}'", username);
    return seeded;
}

std::expected<auth::SsoAdminFactChange, AuthDBError>
AuthDB::upsert_sso_identity(const std::string& principal, const std::string& iss,
                            const std::string& sub, const std::string& display_name,
                            const std::string& source, const std::string& idp_admin_group) {
    if (principal.starts_with(kEngineReservedPrefix)) {
        spdlog::warn("upsert_sso_identity rejected reserved 'engine:' principal: '{}'",
                     ::yuzu::log_key_token(principal));
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    if (!is_valid_principal(principal)) {
        spdlog::warn("upsert_sso_identity rejected invalid principal: '{}'",
                     ::yuzu::log_key_token(principal));
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // ★ SECURITY (security-guardian LOW): reject an embedded NUL in any of the
    // identity-matching fields and in the group fact before they ever reach exec_params, see
    // has_embedded_nul's doc comment. `iss`/`sub` are the re-login match key and the group
    // fact is authority material, so none may be silently truncated.
    if (has_embedded_nul(iss) || has_embedded_nul(sub) || has_embedded_nul(principal) ||
        has_embedded_nul(idp_admin_group)) {
        spdlog::warn("upsert_sso_identity rejected embedded NUL in a text field");
        return std::unexpected(AuthDBError::WriteFailed);
    }
    // `display_name` is an operator-facing label the IdP controls (an OIDC `name` claim may
    // carry a NUL). It matches nothing and authorises nothing, so a NUL byte is dropped from a
    // local copy and the sign-in proceeds: the group fact below must still be written.
    std::string display = display_name;
    std::erase(display, '\0');

    // password_hash/salt_hex are '' — never resolvable on the local login
    // path. role='user' on first insert only; the ON CONFLICT arm
    // deliberately omits role/elevation_eligible/is_active so a standing
    // grant, JIT eligibility, and a deprovisioning-sweep soft-delete all
    // survive re-login (#1852 CRITICAL invariant / governance round).
    //
    // The administrator-group fact (#5182) is written on EVERY sign-in, in both arms, from the
    // one decision the session was minted with: a non-empty `idp_admin_group` records it with
    // the database clock, an empty one stores NULL (a sign-in that did not resolve admin, for
    // any reason, leaves nothing attested), so a demoting sign-in clears an earlier assertion.
    // Two cases in the ON CONFLICT arm do not take a new assertion:
    //   - an inactive row holds no fact: both columns are NULL, so a deactivated account that
    //     retries sign-in cannot refresh the timestamp;
    //   - an ASSERTING sign-in whose transaction began before the one that last wrote the row
    //     (`last_seen_at > now()`) keeps the newer sign-in's fact. A clearing sign-in is not
    //     subject to this: removing the fact always applies, so a database clock that steps
    //     back cannot hold off a demotion. `last_seen_at` never moves back (GREATEST), or a
    //     third sign-in could overtake the newest one.
    //
    // The transaction first takes a per-principal advisory lock, so the pre-image read below is
    // the value this write replaces, including when two first sign-ins race to INSERT the row.
    //
    // The upsert runs in one short transaction whose lock wait is bounded by `SET LOCAL
    // lock_timeout` (set_config(..., true), a bound parameter, as recheck_role_locked does) at
    // kWriteTimeout. Without it the wait on a contended auth.users row falls to the pool's
    // per-connection lock_timeout and statement_timeout, pinning an httplib worker, and a failed
    // write refuses the sign-in so the user retries. A lock_timeout expiry (SQLSTATE 55P03) is
    // an ordinary failed statement: the txn rolls back and the caller counts WriteFailed. A
    // lost COMMIT acknowledgement is indeterminate and also reads WriteFailed.
    std::string sqlstate; // of the failed statement; empty when none (zero rows, BEGIN, COMMIT)
    auth::SsoAdminFactChange change;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult set_lt = pg::exec_params(
            conn, "SELECT set_config('lock_timeout', $1, true)",
            std::vector<std::string>{std::to_string(kWriteTimeout.count()) + "ms"});
        if (set_lt.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(set_lt);
            return false;
        }
        pg::PgResult serial = pg::exec_params(
            conn,
            "SELECT pg_advisory_xact_lock(hashtextextended('auth.sso_identity:' || $1::text, 0))",
            std::vector<std::string>{principal});
        if (serial.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(serial);
            return false;
        }
        pg::PgResult prior = pg::exec_params(
            conn,
            "SELECT COALESCE(idp_admin_group, '') FROM auth.users WHERE username = $1 "
            "FOR NO KEY UPDATE",
            std::vector<std::string>{principal});
        if (prior.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(prior);
            return false;
        }
        if (PQntuples(prior.get()) != 0)
            change.previous_group = col_str(prior.get(), 0, 0);
        pg::PgResult res = pg::exec_params(
            conn,
            "INSERT INTO auth.users(username, password_hash, salt_hex, role, identity_source, "
            "                       external_iss, external_sub, display_name, last_seen_at, "
            "                       idp_admin_group, idp_admin_asserted_at) "
            "VALUES ($1, '', '', 'user', $2, $3, $4, $5, now(), NULLIF($6::text, ''), "
            "        CASE WHEN $6::text <> '' THEN now() END) "
            "ON CONFLICT (username) DO UPDATE SET "
            "  display_name = excluded.display_name, "
            "  last_seen_at = GREATEST(users.last_seen_at, now()), "
            "  idp_admin_group = CASE WHEN NOT users.is_active THEN NULL "
            "       WHEN excluded.idp_admin_group IS NULL THEN NULL "
            "       WHEN users.last_seen_at > now() THEN users.idp_admin_group "
            "       ELSE excluded.idp_admin_group END, "
            "  idp_admin_asserted_at = CASE WHEN NOT users.is_active THEN NULL "
            "       WHEN excluded.idp_admin_asserted_at IS NULL THEN NULL "
            "       WHEN users.last_seen_at > now() THEN users.idp_admin_asserted_at "
            "       ELSE excluded.idp_admin_asserted_at END "
            "RETURNING COALESCE(idp_admin_group, '')",
            std::vector<std::string>{principal, source, iss, sub, display, idp_admin_group});
        if (res.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(res);
            return false;
        }
        if (PQntuples(res.get()) == 0)
            return false;
        change.stored_group = col_str(res.get(), 0, 0);
        return true;
    });
    if (!committed) {
        spdlog::error("upsert_sso_identity failed for '{}' (sqlstate {})",
                      ::yuzu::log_key_token(principal),
                      sqlstate.empty() ? std::string_view{"none"} : std::string_view{sqlstate});
        return std::unexpected(AuthDBError::WriteFailed);
    }
    return change;
}

std::expected<auth::SsoAdminFactChange, AuthDBError>
AuthDB::clear_sso_admin_fact(const std::string& principal) {
    if (!is_valid_principal(principal) || has_embedded_nul(principal))
        return std::unexpected(AuthDBError::InvalidUsername);
    std::string sqlstate;
    auth::SsoAdminFactChange change;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult set_lt = pg::exec_params(
            conn, "SELECT set_config('lock_timeout', $1, true)",
            std::vector<std::string>{std::to_string(kWriteTimeout.count()) + "ms"});
        if (set_lt.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(set_lt);
            return false;
        }
        pg::PgResult serial = pg::exec_params(
            conn,
            "SELECT pg_advisory_xact_lock(hashtextextended('auth.sso_identity:' || $1::text, 0))",
            std::vector<std::string>{principal});
        if (serial.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(serial);
            return false;
        }
        pg::PgResult prior = pg::exec_params(
            conn,
            "SELECT COALESCE(idp_admin_group, '') FROM auth.users "
            "WHERE username = $1 AND identity_source = 'oidc' FOR NO KEY UPDATE",
            std::vector<std::string>{principal});
        if (prior.status() != PGRES_TUPLES_OK) {
            sqlstate = sqlstate_of(prior);
            return false;
        }
        if (PQntuples(prior.get()) == 0)
            return true;
        change.previous_group = col_str(prior.get(), 0, 0);
        if (change.previous_group.empty())
            return true;
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE auth.users SET idp_admin_group = NULL, idp_admin_asserted_at = NULL, "
            "  last_seen_at = GREATEST(last_seen_at, now()) "
            "WHERE username = $1 AND identity_source = 'oidc'",
            std::vector<std::string>{principal});
        if (res.status() != PGRES_COMMAND_OK) {
            sqlstate = sqlstate_of(res);
            return false;
        }
        return true;
    });
    if (!committed) {
        spdlog::error("clear_sso_admin_fact failed for '{}' (sqlstate {})",
                      ::yuzu::log_key_token(principal),
                      sqlstate.empty() ? std::string_view{"none"} : std::string_view{sqlstate});
        return std::unexpected(AuthDBError::WriteFailed);
    }
    return change;
}

std::expected<auth::UserEntry, AuthDBError> AuthDB::get_user(const std::string& username) {
    // Gate 4 governance BLOCKING finding (unhappy-path): unlike ~20 sibling
    // AuthDB methods, this READ path never validated `username` at all before
    // handing it to PQexecParams. PQexecParams is called with paramLengths=
    // nullptr (pg_exec.hpp), so libpq reads every text-format parameter as a
    // NUL-terminated C string — an embedded NUL in `username` (trivially
    // produced by URL-decoding a request body's "username=admin%00<garbage>")
    // makes the SQL query match the TRUNCATED prefix ("admin") while the
    // FULL raw C++ string (NUL and garbage suffix included) is what callers
    // use as an in-memory map/session key. #4020 made this function newly
    // reachable, unauthenticated, from POST /login's raw form field (via
    // find_user_or_hydrate -> verify_password/authenticate), where the
    // returned row was then try_emplace'd into AuthManager::users_ keyed by
    // the FULL mangled string — every distinct garbage suffix an attacker
    // sends for the SAME real username creates a new, permanent, unevictable
    // cache entry (unauthenticated, unbounded memory growth) and, if the
    // attacker also holds the real password, mints a session whose
    // `Session::username` (the same mangled string) never matches the
    // canonical name compared during remove_user()/update_role()'s session
    // sweep — surviving a demotion or removal. Both closed at the source:
    // reject here, before any query or any caller ever sees a successful
    // result to cache.
    //
    // `is_valid_principal`, NOT `is_valid_username`: `auth.users.username`
    // legitimately holds SSO principal strings too (upsert_sso_identity
    // stores an "oidc:"/"saml:"/"ad:"-prefixed principal directly as this
    // column, validated there via this SAME wider function) — and this
    // function IS called with such a principal today, via
    // get_user_role(api_token.principal_id) at auth_routes.cpp's legacy
    // API-token session synthesis for an SSO-authenticated human's token.
    // is_valid_username() would reject the ':' every SSO-prefixed principal
    // contains, silently demoting every such token to Role::user
    // (auth_routes.cpp's own .value_or(Role::user)) — a regression nearly as
    // bad as the vulnerability this fixes. is_valid_principal() still closes
    // the NUL-byte attack: its non-prefixed branch delegates to
    // is_valid_username's own alnum/./_/- allowlist (NUL is none of those),
    // and its reserved-prefix branch explicitly rejects every byte < 0x20
    // (NUL included) plus a control/shell-metacharacter set.
    if (!is_valid_principal(username)) {
        spdlog::warn("get_user rejected invalid username/principal: '{}'",
                     ::yuzu::log_key_token(username));
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT username, role, password_hash, salt_hex, identity_source "
        "FROM auth.users WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);

    auth::UserEntry entry;
    entry.username = col_str(res.get(), 0, 0);
    entry.role = auth::string_to_role(col_str(res.get(), 0, 1));
    entry.hash_hex = col_str(res.get(), 0, 2);
    entry.salt_hex = col_str(res.get(), 0, 3);
    entry.identity_source = col_str(res.get(), 0, 4);
    return entry;
}

std::expected<std::vector<auth::UserEntry>, AuthDBError> AuthDB::list_users() {
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res =
        pg::exec_params(lease.get(),
                        "SELECT username, role, identity_source FROM auth.users "
                        "WHERE is_active = TRUE ORDER BY username",
                        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);

    std::vector<auth::UserEntry> users;
    const int rows = PQntuples(res.get());
    users.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        auth::UserEntry entry;
        entry.username = col_str(res.get(), i, 0);
        entry.role = auth::string_to_role(col_str(res.get(), i, 1));
        entry.identity_source = col_str(res.get(), i, 2);
        users.push_back(std::move(entry));
    }
    return users;
}

std::expected<std::vector<UserWithStatus>, AuthDBError> AuthDB::list_users_including_inactive() {
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res =
        pg::exec_params(lease.get(),
                        "SELECT username, role, identity_source, is_active FROM auth.users "
                        "ORDER BY username",
                        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);

    std::vector<UserWithStatus> users;
    const int rows = PQntuples(res.get());
    users.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        UserWithStatus entry;
        entry.username = col_str(res.get(), i, 0);
        entry.role = auth::string_to_role(col_str(res.get(), i, 1));
        entry.identity_source = col_str(res.get(), i, 2);
        entry.is_active = to_bool(col(res.get(), i, 3));
        users.push_back(std::move(entry));
    }
    return users;
}

std::optional<std::vector<std::string>> AuthDB::find_reserved_prefix_users(const std::string& prefix) {
    // `prefix` is code-controlled (e.g. "engine:"), never user input — fail
    // closed (nullopt = cannot verify) rather than trust the caller if it ever
    // carries a LIKE metacharacter.
    if (prefix.empty() || prefix.find_first_of("%_\\") != std::string::npos)
        return std::nullopt;

    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::nullopt;
    std::string pattern = prefix + "%";
    pg::PgResult res = pg::exec_params(lease.get(), "SELECT username FROM auth.users WHERE username LIKE $1",
                                       std::vector<std::string>{pattern});
    if (res.status() != PGRES_TUPLES_OK)
        return std::nullopt; // scan error → fail closed, never "no collision"

    std::vector<std::string> result;
    const int rows = PQntuples(res.get());
    result.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        result.push_back(col_str(res.get(), i, 0));
    return result;
}

void AuthDB::touch_last_login(const std::string& username) {
    if (!is_valid_username(username))
        return;
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return;
    pg::PgResult res = pg::exec_params(
        lease.get(), "UPDATE auth.users SET last_login_at = now() WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_COMMAND_OK)
        spdlog::warn("touch_last_login failed for '{}'", username);
}

std::expected<bool, AuthDBError> AuthDB::remove_user(const std::string& username) {
    // SOC 2 CC6.8 — credential revocation on termination. Soft-delete +
    // wipe MFA enrollment material atomically (a returning/reactivated user
    // must never silently inherit a stale secret). No session-invalidation
    // side effect here — AuthDB carries no session surface at all (see the
    // .hpp header note); AuthManager wipes its own in-memory map.
    bool removed = false;
    std::string sql_err;
    const bool ok = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // The soft-delete statement pair lives ONCE in auth_db_sql_helpers.hpp, shared with the
        // last-Administrator-guarded owner path (#4966); see there for the idempotent-false
        // contract on an already-inactive user.
        const auto soft_deleted = auth_sql::soft_delete_user_in_txn(conn, username, sql_err);
        if (!soft_deleted)
            return false;
        removed = *soft_deleted; // false: user not found is not a write failure, commit a no-op
        return true;
    });
    if (!ok) {
        if (!sql_err.empty())
            spdlog::error("AuthDB::remove_user failed for '{}': {}", username, sql_err);
        return std::unexpected(AuthDBError::WriteFailed);
    }

    if (removed) {
        spdlog::info("User removed (MFA state cleared): {}", username);
    } else {
        spdlog::warn("User not found for removal: {}", username);
    }
    return removed;
}

std::expected<bool, AuthDBError> AuthDB::user_exists(const std::string& username) {
    // Contract (see .hpp): "active only" — a soft-deleted row must read as
    // absent, matching get_user()'s is_active filter (Postgres-port fix:
    // the initial port dropped this filter, so a removed user still read
    // as existing).
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(), "SELECT COUNT(*) FROM auth.users WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    return to_i64(col(res.get(), 0, 0)) > 0;
}

// ── Role Update (C1 FIX — Separate from upsert_user to avoid password overwrite) ──

std::expected<void, AuthDBError> AuthDB::update_role(const std::string& username,
                                                     auth::Role new_role) {
    if (!is_valid_username(username)) {
        spdlog::warn("update_role rejected invalid username: '{}'", ::yuzu::log_key_token(username));
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    std::string role_str = (new_role == auth::Role::admin) ? "admin" : "user";

    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    std::string sql_err;
    const auto written = auth_sql::set_role_in_txn(lease.get(), username, role_str,
                                                   /*match_inactive=*/false, sql_err);
    if (!written) {
        spdlog::error("AuthDB::update_role failed for '{}': {}", username, sql_err);
        return std::unexpected(AuthDBError::WriteFailed);
    }
    if (!*written) {
        spdlog::warn("update_role: user not found or inactive: '{}'", username);
        return std::unexpected(AuthDBError::UserNotFound);
    }
    spdlog::info("User role updated: {} -> {}", username, role_str);
    return {};
}

std::expected<void, AuthDBError>
AuthDB::recheck_role_locked(const std::string& username,
                            const std::function<void(auth::Role, const std::string& password_hash,
                                                     std::int64_t factor_gen)>& under_row_lock) {
    // is_valid_principal, NOT is_valid_username: this is called on the exact
    // same path as get_user() (via AuthManager::recheck_role_after_credential_
    // check, reachable with an SSO-prefixed principal) - see get_user()'s own
    // header comment for the full rationale.
    if (!is_valid_principal(username))
        return std::unexpected(AuthDBError::InvalidUsername);

    // #4107: SELECT ... FOR UPDATE serializes this read against any
    // concurrent update_role()/reactivate_user() write - same technique as
    // mfa_verify_login_code's replay guard above. kWriteTimeout (not
    // kReadTimeout) because FOR UPDATE takes a write-class lock, matching
    // that precedent. with_txn_for does a SINGLE bounded try_acquire_for (no
    // #2396 retry loop), matching the acquire-shape discipline of this
    // file's lockout reserve / refund.
    //
    // Safety argument: this critical section (one SELECT, one fast/uncontended
    // mu_ map write, one COMMIT) is microseconds, not anywhere near
    // kWriteTimeout's ceiling, so N concurrent same-username rechecks drain in
    // roughly N x low-single-digit-ms. The row lock's own bounded hold time is
    // what keeps this safe on the shared connection pool. The password
    // lockout's reserve (`reserve_password_attempt`) takes the same row lock
    // for one statement, so a same-name flood queues behind these short
    // holds, each wait bounded by that statement's own lock_timeout.
    //
    // authdb Gate 8 finding: kWriteTimeout only bounds the connection
    // ACQUIRE (with_txn_for's try_acquire_for). Once inside the txn, the
    // FOR UPDATE's own row-lock WAIT is bounded by PgPool::connect_one's
    // per-connection `lock_timeout` (10000ms default, pg_pool.hpp) unless
    // overridden - a contended lock could otherwise block ~5x longer than
    // this call's own acquire bound. The set_config() call below closes
    // that: it scopes to this transaction only (no leak back to the pooled
    // connection) and matches the wait bound to kWriteTimeout itself, so a
    // genuinely stuck writer fails this call closed (QueryFailed, via the
    // SQLSTATE 55P03 lock_timeout error surfacing as a non-PGRES_COMMAND_OK/
    // TUPLES_OK status) well inside the caller's own expectations.
    std::optional<AuthDBError> err;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // Bound parameter, not string interpolation (authdb review contract,
        // .claude/agents/authdb.md: "zero string interpolation", SQL string
        // interpolation grades HIGH/block-merge - fjarvis PR #4076 re-review
        // caught the prior version building this via std::to_string +
        // concatenation, even though the value was a trusted compile-time
        // constant). set_config('lock_timeout', $1, true) is the
        // parameterized equivalent of `SET LOCAL lock_timeout = $1` - the
        // third argument (is_local=true) scopes it to this transaction only,
        // identically to SET LOCAL.
        pg::PgResult set_lt = pg::exec_params(
            conn, "SELECT set_config('lock_timeout', $1, true)",
            std::vector<std::string>{std::to_string(kWriteTimeout.count()) + "ms"});
        if (set_lt.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed;
            return false;
        }
        // #5274: password_hash is read under the SAME row lock so the caller
        // can deny a credential check whose verified hash a concurrent
        // credential change (CredentialChangeOwner, #5342) already replaced
        // (see the header doc).
        pg::PgResult sel = pg::exec_params(
            conn,
            "SELECT role, password_hash, mfa_factor_gen FROM auth.users WHERE username = $1 "
            "AND is_active = TRUE FOR UPDATE",
            std::vector<std::string>{username});
        if (sel.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed;
            return false;
        }
        if (PQntuples(sel.get()) == 0) {
            // No active row - either never existed, or a concurrent
            // soft delete (the owner's `deactivate_account`, #4966) already
            // committed (its UPDATE took this SAME row lock for its own
            // transaction, so this SELECT either saw it directly or waited
            // for it) before this SELECT ran.
            err = AuthDBError::UserNotFound;
            return false;
        }
        // under_row_lock runs here, still holding the row lock - see the
        // header doc: fast, local, in-process work only, no further DB I/O.
        // #6079: the factor generation is read under the SAME lock, for the same reason as the
        // credential hash: a clear + re-enrol cannot commit between this read and the callback.
        under_row_lock(auth::string_to_role(col_str(sel.get(), 0, 0)), col_str(sel.get(), 0, 1),
                       to_i64(col(sel.get(), 0, 2)));
        return true; // commit - releases the row lock; no DB mutation to persist
    });
    if (err)
        return std::unexpected(*err);
    if (!committed)
        return std::unexpected(AuthDBError::QueryFailed);
    return {};
}

std::expected<void, AuthDBError> AuthDB::set_elevation_eligible(const std::string& username,
                                                               bool eligible) {
    if (!is_valid_principal(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET elevation_eligible = $1::boolean, updated_at = now() "
        "WHERE username = $2 AND is_active = TRUE RETURNING elevation_eligible",
        std::vector<std::string>{eligible ? "true" : "false", username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    return {};
}

std::expected<bool, AuthDBError> AuthDB::is_elevation_eligible(const std::string& username) {
    if (!is_valid_principal(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res =
        pg::exec_params(lease.get(),
                        "SELECT elevation_eligible FROM auth.users WHERE username = $1 AND is_active = TRUE",
                        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return false; // no active row → fail-closed (not eligible)
    return to_bool(col(res.get(), 0, 0));
}

std::expected<void, AuthDBError> AuthDB::set_provisioning_source(const std::string& username,
                                                                  const std::string& source) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET provisioning_source = $1, updated_at = now() "
        "WHERE username = $2 AND is_active = TRUE RETURNING provisioning_source",
        std::vector<std::string>{source, username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    return {};
}

std::expected<std::string, AuthDBError>
AuthDB::get_provisioning_source(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Deliberately NO `is_active = TRUE` filter — see the .hpp doc comment:
    // the SCIM provenance guard must read a soft-deleted row too.
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT provisioning_source FROM auth.users WHERE username = $1",
                                       std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    return col_str(res.get(), 0, 0);
}

std::expected<auth::Role, AuthDBError>
AuthDB::get_role_including_inactive(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Deliberately NO `is_active = TRUE` filter: see the .hpp doc comment.
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::QueryFailed);
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT role FROM auth.users WHERE username = $1",
                                       std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    return auth::string_to_role(col_str(res.get(), 0, 0));
}

std::expected<void, AuthDBError> AuthDB::set_identity_source(const std::string& username,
                                                              const std::string& source) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET identity_source = $1, updated_at = now() "
        "WHERE username = $2 AND is_active = TRUE RETURNING identity_source",
        std::vector<std::string>{source, username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    return {};
}

// ── The users row lock of the password-attempt writes (#8215, #10879) ────────

namespace {
/// The row-lock wait of the password reserve / refund. SHORT on purpose: the pool's per-connection
/// `lock_timeout` is 10 s, and a long wait on a contended `auth.users` row pins a PBKDF2 slot AND
/// an httplib worker for that long. Healthy holders keep the row for a few short statements; a
/// stalled writer, or enough concurrent attempts on one name queueing behind each other, can
/// reach 150 ms. It is transaction-local (set_config, true).
constexpr std::chrono::milliseconds kPasswordAttemptLockWait{150};

bool set_password_lock_wait(PGconn* conn) {
    pg::PgResult r = pg::exec_params(
        conn, "SELECT set_config('lock_timeout', $1, true)",
        std::vector<std::string>{std::to_string(kPasswordAttemptLockWait.count()) + "ms"});
    return r.status() == PGRES_TUPLES_OK;
}

AuthDBError lock_wait_error(const pg::PgResult& res) {
    return sqlstate_of(res) == "55P03" ? AuthDBError::RowLockTimeout : AuthDBError::WriteFailed;
}

/// Bound the lock wait and lock the account's row. `nullopt`: failed (`err` set). An empty
/// string: no such active account, or `pinned_hash` is no longer its password hash.
std::optional<std::string> lock_user_row(PGconn* conn, const std::string& username,
                                         AuthDBError& err, const std::string* pinned_hash = nullptr) {
    if (!set_password_lock_wait(conn)) {
        err = AuthDBError::WriteFailed;
        return std::nullopt;
    }
    pg::PgResult res =
        pinned_hash ? pg::exec_params(conn, auth_sql::kLockUserRowByHashSql,
                                      std::vector<std::string>{username, *pinned_hash})
                    : pg::exec_params(conn, auth_sql::kLockUserRowSql,
                                      std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK) {
        err = lock_wait_error(res);
        return std::nullopt;
    }
    return PQntuples(res.get()) > 0 ? col_str(res.get(), 0, 0) : std::string{};
}
} // namespace

std::expected<void, AuthDBError> AuthDB::reactivate_user(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // No `is_active = TRUE` filter — this is the ONLY writer that revives a
    // soft-deleted row. See the .hpp doc comment for the full semantics
    // contract (clears lockout state; leaves MFA/provisioning_source/role
    // untouched).
    AuthDBError err = AuthDBError::WriteFailed;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // The UPDATE takes the users row lock the source-row delete needs.
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE auth.users SET is_active = TRUE, updated_at = now(), failed_login_count = 0, "
            "last_failed_login_at = NULL, locked_until = NULL, mfa_failed_count = 0, "
            "mfa_locked_until = NULL, mfa_last_attempt_at = NULL WHERE username = $1 RETURNING id",
            std::vector<std::string>{username});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(res.get()) == 0) {
            err = AuthDBError::UserNotFound;
            return false;
        }
        std::string msg;
        return auth_sql::delete_source_rows_in_txn(conn, username, msg).has_value();
    });
    if (!committed)
        return std::unexpected(err);
    spdlog::info("User reactivated: {}", username);
    return {};
}

std::expected<int, AuthDBError>
AuthDB::cleanup_provisional_mfa(std::chrono::seconds older_than) {
    auto secs = older_than.count();
    if (secs < 60)
        secs = 60; // never clear a row still inside the enrollment UX window
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET mfa_totp_secret = NULL, mfa_last_counter = 0, updated_at = now() "
        "WHERE mfa_enrolled_at IS NULL AND mfa_totp_secret IS NOT NULL "
        "AND updated_at < now() - make_interval(secs => $1::int) RETURNING id",
        std::vector<std::string>{std::to_string(secs)});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    return PQntuples(res.get());
}

// ── Account-lockout Operations ────────────────────────────────────────────────

std::expected<AuthDB::LockoutStatus, AuthDBError>
AuthDB::lockout_status(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Plain single acquire: #2396's bounded RETRY is deliberately NOT applied
    // here (nor in the lockout reserve / refund): a retry would sleep while the
    // request holds a PBKDF2 slot and a worker, amplifying an outage into
    // worker-pool starvation (see acquire_with_retry). This read has no route
    // caller since #8215 (the reserve replaced it); it remains for tests. An empty lease still reports StoreBusy (empty lease
    // == StoreBusy, retry or not), so a pool-acquire timeout stays correctly
    // labelled; lockout_status fails OPEN at the caller regardless.
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT failed_login_count, COALESCE((locked_until AT TIME ZONE 'UTC')::text, ''), "
        "(locked_until IS NOT NULL AND locked_until > now()) "
        "FROM auth.users WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    LockoutStatus out;
    if (PQntuples(res.get()) > 0) {
        out.failed_count = static_cast<int>(to_i64(col(res.get(), 0, 0)));
        out.locked_until = col_str(res.get(), 0, 1);
        out.locked = to_bool(col(res.get(), 0, 2));
        pg::PgResult src = pg::exec_params(
            lease.get(),
            "SELECT s.source FROM auth.login_source_attempts s JOIN auth.users u "
            "ON u.id = s.user_id WHERE u.username = $1 AND u.is_active = TRUE "
            "AND s.locked_until > now() ORDER BY s.source",
            std::vector<std::string>{username});
        if (src.status() != PGRES_TUPLES_OK)
            return std::unexpected(AuthDBError::QueryFailed);
        for (int i = 0; i < PQntuples(src.get()); ++i)
            out.locked_sources.push_back(col_str(src.get(), i, 0));
    }
    // No active row → zero-initialised (not-locked) status; anti-enumeration.
    return out;
}

std::expected<AuthDB::LockoutRecord, AuthDBError>
AuthDB::record_failed_login(const std::string& username, int threshold, int window_secs) {
    LockoutRecord out;
    if (threshold <= 0) {
        return out; // feature disabled — pure no-op
    }
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // No clamp on window_secs: a negative window (already-expired lock) is a
    // legitimate, deliberate caller shape — the account-lockout test suite
    // synthesizes an already-expired lock this way (same SQLite-era
    // contract), and `make_interval(secs => ...)` handles negative values
    // correctly (a past `locked_until`). Production callers always pass a
    // positive operator-configured window; there is nothing to defend here.

    // Plain single acquire: no #2396 retry (see acquire_with_retry SCOPE).
    // No route calls this since #8215 (`reserve_password_attempt` counts the
    // attempt BEFORE the verify); it remains as the pre-reservation recorder
    // the lockout tests drive directly.
    // An empty lease reports StoreBusy so this fail-closed 503's degrade metric
    // labels a pool-acquire timeout as pool_acquire_timeout, not query_error.
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users "
        "SET failed_login_count = CASE "
        "        WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1 "
        "        ELSE failed_login_count + 1 "
        "    END, "
        "    last_failed_login_at = now(), "
        "    locked_until = CASE "
        "        WHEN locked_until IS NOT NULL AND locked_until <= now() "
        "            THEN CASE WHEN 1 >= $1::int THEN now() + make_interval(secs => $2::int) ELSE NULL END "
        "        ELSE CASE WHEN failed_login_count + 1 >= $1::int "
        "                  THEN now() + make_interval(secs => $2::int) "
        "                  ELSE locked_until END "
        "    END "
        "WHERE username = $3 AND is_active = TRUE "
        "RETURNING failed_login_count, COALESCE((locked_until AT TIME ZONE 'UTC')::text, ''), "
        "          (locked_until IS NOT NULL AND locked_until > now())",
        std::vector<std::string>{std::to_string(threshold), std::to_string(window_secs), username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return out; // no such active user → clean not-locked state
    out.failed_count = static_cast<int>(to_i64(col(res.get(), 0, 0)));
    out.locked_until = col_str(res.get(), 0, 1);
    out.locked = to_bool(col(res.get(), 0, 2));
    out.just_locked = out.locked && (out.failed_count == threshold);
    return out;
}

// ── Known-device cookie key (#8307) ──────────────────────────────────────────

std::expected<AuthDB::DeviceCookieKey, AuthDBError> AuthDB::load_or_create_device_cookie_key() {
    if (!is_ready())
        return std::unexpected(AuthDBError::QueryFailed);
    const auto secret_id = [](std::int64_t id) {
        return pg::SecretCodec::SecretId{"auth", "device_cookie_keys", "secret",
                                         pg::SecretCodec::encode_bigint_pk(id)};
    };
    const char* const kRead = "SELECT id, encode(secret, 'hex') FROM auth.device_cookie_keys "
                              "ORDER BY id DESC LIMIT 1";
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult row = pg::exec_params(lease.get(), kRead, std::vector<std::string>{});
    if (row.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(row.get()) == 0) {
        SecureBuffer fresh(32);
        try {
            auth::AuthManager::random_fill(fresh.span());
        } catch (const std::exception& e) {
            spdlog::warn("known-device cookie key: CSPRNG failure ({})", e.what());
            return std::unexpected(AuthDBError::EntropyUnavailable);
        }
        auto blob = impl_->secret_codec.encrypt(secret_id(1), fresh.span());
        if (!blob)
            return std::unexpected(AuthDBError::SecretUnavailable);
        // Another replica may win the insert: the read below returns whichever row is stored.
        pg::PgResult ins = pg::exec_params(
            lease.get(),
            "INSERT INTO auth.device_cookie_keys (id, secret) VALUES (1, decode($1, 'hex')) "
            "ON CONFLICT (id) DO NOTHING",
            std::vector<std::string>{auth::AuthManager::bytes_to_hex(*blob)});
        if (ins.status() != PGRES_COMMAND_OK)
            return std::unexpected(AuthDBError::WriteFailed);
        if (std::string_view(PQcmdTuples(ins.get())) == "1")
            spdlog::info("known-device cookie key created");
        row = pg::exec_params(lease.get(), kRead, std::vector<std::string>{});
        if (row.status() != PGRES_TUPLES_OK || PQntuples(row.get()) != 1)
            return std::unexpected(AuthDBError::QueryFailed);
    }
    DeviceCookieKey key;
    key.id = to_i64(col(row.get(), 0, 0));
    const auto blob = auth::AuthManager::hex_to_bytes(col_str(row.get(), 0, 1));
    lease.reset();
    auto plain = impl_->secret_codec.decrypt(secret_id(key.id), blob);
    if (!plain || plain->size() != 32)
        return std::unexpected(AuthDBError::SecretUnavailable);
    key.secret = std::move(*plain);
    return key;
}

std::expected<std::optional<AuthDB::DeviceAccount>, AuthDBError>
AuthDB::device_account(const std::string& username) {
    if (!is_valid_username(username))
        return std::optional<DeviceAccount>{};
    if (!is_ready())
        return std::unexpected(AuthDBError::QueryFailed);
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT id, password_hash FROM auth.users "
                                       "WHERE username = $1 AND is_active AND password_hash <> ''",
                                       std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::optional<DeviceAccount>{};
    return std::optional<DeviceAccount>{
        DeviceAccount{to_i64(col(res.get(), 0, 0)), col_str(res.get(), 0, 1)}};
}

// ── Password attempt reservation (#8215, #10879) ─────────────────────────────

std::expected<AuthDB::PasswordReservation, AuthDBError>
AuthDB::reserve_password_attempt(const std::string& username, const std::string& source,
                                 const PasswordLockoutPolicy& policy) {
    if (policy.source_threshold <= 0 || policy.window_secs <= 0 ||
        policy.account_threshold < policy.source_threshold || source.empty())
        return std::unexpected(AuthDBError::WriteFailed); // misconfigured: refuse, never fail open
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    // The users row lock serialises every reservation for one account (across replicas too), and
    // the one statement that follows it decides from the state read under that lock. A single
    // un-retried bounded acquire, so nothing here retries. An empty lease is StoreBusy; a
    // lock_timeout expiry (SQLSTATE 55P03) is RowLockTimeout, so the 503's degrade label tells a
    // stalled row from an exhausted pool. Both fail the login CLOSED.
    AuthDBError err = AuthDBError::StoreBusy;
    std::optional<PasswordReservation> got;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        const auto user_id = lock_user_row(conn, username, err);
        if (!user_id)
            return false;
        PasswordReservation r;
        if (!user_id->empty()) { // no such active user: nothing to spend, nothing written
            pg::PgResult res = pg::exec_params(
                conn, auth_sql::kReservePasswordAttemptSql,
                std::vector<std::string>{*user_id, source,
                                         std::to_string(policy.source_threshold),
                                         std::to_string(policy.account_threshold),
                                         std::to_string(policy.window_secs),
                                         std::to_string(kKnownSourceLifeDays)});
            if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
                err = lock_wait_error(res);
                return false;
            }
            r.failed_count = static_cast<int>(to_i64(col(res.get(), 0, 0)));
            r.account_count = static_cast<int>(to_i64(col(res.get(), 0, 1)));
            r.reserved = to_bool(col(res.get(), 0, 2));
            if (!r.reserved)
                r.refused = to_bool(col(res.get(), 0, 3)) ? LockScope::kSource : LockScope::kAccount;
            r.source_armed = to_bool(col(res.get(), 0, 4));
            r.account_armed = to_bool(col(res.get(), 0, 5));
        }
        got = r;
        return true;
    });
    if (!committed || !got) {
        // A lost COMMIT acknowledgement is indeterminate: the count may or may not have been
        // taken. The caller fails closed either way.
        return std::unexpected(committed ? AuthDBError::WriteFailed : err);
    }
    return *got;
}

std::expected<AuthDB::PasswordRefund, AuthDBError>
AuthDB::refund_password_attempt(const std::string& username, const std::string& source, int count,
                                const PasswordLockoutPolicy& policy) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    PasswordRefund out;
    if (count <= 0 || policy.source_threshold <= 0)
        return out; // nothing was reserved (unknown name) or lockout is off
    AuthDBError err = AuthDBError::StoreBusy;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        const auto user_id = lock_user_row(conn, username, err);
        if (!user_id)
            return false;
        if (user_id->empty())
            return true;
        pg::PgResult res = pg::exec_params(
            conn, auth_sql::kRefundPasswordAttemptSql,
            std::vector<std::string>{*user_id, source, std::to_string(count),
                                     std::to_string(policy.source_threshold),
                                     std::to_string(policy.account_threshold)});
        if (res.status() != PGRES_TUPLES_OK || PQntuples(res.get()) != 1) {
            err = lock_wait_error(res);
            return false;
        }
        out.source_locked = to_bool(col(res.get(), 0, 0));
        out.account_locked = to_bool(col(res.get(), 0, 1));
        return true;
    });
    if (!committed)
        return std::unexpected(err);
    return out;
}

std::expected<void, AuthDBError> AuthDB::mark_source_known(const std::string& username,
                                                           const std::string& source,
                                                           const std::string& verified_hash_hex) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    // `unattributed` is one key shared by every request whose address could not be resolved.
    if (source.empty() || source == client_key::kUnattributed)
        return {};
    AuthDBError err = AuthDBError::StoreBusy;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        const auto user_id = lock_user_row(conn, username, err, &verified_hash_hex);
        if (!user_id)
            return false;
        if (user_id->empty())
            return true;
        err = AuthDBError::WriteFailed;
        pg::PgResult mark = pg::exec_params(conn, auth_sql::kMarkKnownSourceSql,
                                            std::vector<std::string>{*user_id, source});
        if (mark.status() != PGRES_COMMAND_OK)
            return false;
        pg::PgResult trim = pg::exec_params(
            conn, auth_sql::kTrimKnownSourcesSql,
            std::vector<std::string>{*user_id, std::to_string(kKnownSourcesPerUser)});
        return trim.status() == PGRES_COMMAND_OK;
    });
    if (!committed)
        return std::unexpected(err);
    return {};
}

std::expected<void, AuthDBError> AuthDB::clear_failed_logins(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Plain single acquire: no #2396 retry (see
    // acquire_with_retry SCOPE).
    AuthDBError err = AuthDBError::StoreBusy;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        err = AuthDBError::WriteFailed;
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE auth.users SET failed_login_count = 0, last_failed_login_at = NULL, "
            "locked_until = NULL WHERE username = $1 AND is_active = TRUE",
            std::vector<std::string>{username});
        std::string msg;
        return res.status() == PGRES_COMMAND_OK &&
               auth_sql::unlock_source_rows_in_txn(conn, username, msg);
    });
    if (!committed)
        return std::unexpected(err);
    return {};
}

// ── Per-account MFA failure budget (WP03 F8/F15) ─────────────────────────────

std::expected<AuthDB::LockoutStatus, AuthDBError>
AuthDB::mfa_lockout_status(const std::string& username) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT mfa_failed_count, COALESCE((mfa_locked_until AT TIME ZONE 'UTC')::text, ''), "
        "(mfa_locked_until IS NOT NULL AND mfa_locked_until > now()) "
        "FROM auth.users WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    LockoutStatus out;
    if (PQntuples(res.get()) > 0) {
        out.failed_count = static_cast<int>(to_i64(col(res.get(), 0, 0)));
        out.locked_until = col_str(res.get(), 0, 1);
        out.locked = to_bool(col(res.get(), 0, 2));
    }
    return out;
}

std::expected<AuthDB::MfaReservation, AuthDBError>
AuthDB::reserve_mfa_attempt(const std::string& username, int threshold, int window_secs) {
    MfaReservation out;
    if (threshold <= 0 || window_secs <= 0)
        return std::unexpected(AuthDBError::WriteFailed); // misconfigured: refuse, never fail open
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    // ONE statement is the authority (kReserveMfaAttemptSql): the row lock serialises concurrent
    // reservations (across replicas too) and `reserved` comes from the PRE-update state
    // read under that lock, never from comparing timestamps.
    pg::PgResult res = pg::exec_params(
        lease.get(), auth_sql::kReserveMfaAttemptSql,
        std::vector<std::string>{std::to_string(threshold), std::to_string(window_secs), username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return out; // no such active user: no budget to spend (reserved stays true, count 0)
    out.failed_count = static_cast<int>(to_i64(col(res.get(), 0, 0)));
    out.reserved = to_bool(col(res.get(), 0, 1));
    out.locked = to_bool(col(res.get(), 0, 2));
    out.just_locked = out.reserved && out.locked; // armed by THIS statement; the SQL arms on >=
    return out;
}

std::expected<void, AuthDBError> AuthDB::refund_mfa_attempt(const std::string& username,
                                                             int threshold) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    // Give back exactly ONE reservation (never a reset: concurrent failures stay counted) and
    // lift the lock only if the count falls back under the threshold.
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET mfa_failed_count = GREATEST(mfa_failed_count - 1, 0), "
        "mfa_locked_until = CASE WHEN GREATEST(mfa_failed_count - 1, 0) < $1::int "
        "    THEN NULL ELSE mfa_locked_until END "
        "WHERE username = $2 AND is_active = TRUE",
        std::vector<std::string>{std::to_string(threshold), username});
    if (res.status() != PGRES_COMMAND_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    return {};
}

std::expected<void, AuthDBError> AuthDB::clear_account_lockouts(const std::string& username) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    AuthDBError err = AuthDBError::StoreBusy;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        err = AuthDBError::WriteFailed;
        // The users UPDATE takes the row lock the source-row write needs. Recognised addresses
        // are kept: an unlock is not a credential change.
        pg::PgResult res = pg::exec_params(
            conn,
            "UPDATE auth.users SET failed_login_count = 0, last_failed_login_at = NULL, "
            "locked_until = NULL, mfa_failed_count = 0, mfa_locked_until = NULL, "
            "mfa_last_attempt_at = NULL WHERE username = $1 AND is_active = TRUE",
            std::vector<std::string>{username});
        std::string msg;
        return res.status() == PGRES_COMMAND_OK &&
               auth_sql::unlock_source_rows_in_txn(conn, username, msg);
    });
    if (!committed)
        return std::unexpected(err);
    return {};
}

std::expected<void, AuthDBError> AuthDB::clear_mfa_failures(const std::string& username) {
    if (!is_valid_username(username))
        return std::unexpected(AuthDBError::InvalidUsername);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET mfa_failed_count = 0, mfa_locked_until = NULL, "
        "mfa_last_attempt_at = NULL WHERE username = $1 AND is_active = TRUE",
        std::vector<std::string>{username});
    if (res.status() != PGRES_COMMAND_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    return {};
}

// ── Break-glass arming (hardened mode) ───────────────────────────────────────

std::expected<AuthDB::BreakGlassStatus, AuthDBError>
AuthDB::break_glass_status(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // Bounded in time on every axis a reachable database can stall (the caller is the sso-only
    // login gate, run for EVERY sso-only /login request whatever name it submits): the pool
    // acquire (1.5 s), the table-lock wait (1 s) and the statement (1 s) are each capped, so a
    // stuck read surfaces as a failed statement (QueryFailed -> the gate fails CLOSED). The libpq
    // calls themselves have no client-side timeout: on a dark network path the thread waits at
    // most the pool's tcp_user_timeout (10 s default, Linux; a no-op on macOS), and a backend that
    // ACKs but never answers is bounded by nothing here (pool-wide, shared by every store).
    std::optional<BreakGlassStatus> out;
    const bool ok = impl_->pool.with_txn_for(kReadTimeout, [&](PGconn* conn) -> bool {
        for (const char* guc : {"lock_timeout", "statement_timeout"}) {
            pg::PgResult set = pg::exec_params(conn, "SELECT set_config($1, '1000', true)",
                                               std::vector<std::string>{guc});
            if (set.status() != PGRES_TUPLES_OK)
                return false;
        }
        pg::PgResult res = pg::exec_params(
            conn,
            "SELECT COALESCE((break_glass_armed_until AT TIME ZONE 'UTC')::text, ''), "
            "(break_glass_armed_until IS NOT NULL AND break_glass_armed_until > now()), "
            "COALESCE(GREATEST(0, (EXTRACT(EPOCH FROM (break_glass_armed_until - now())) * 1000)"
            "::bigint), 0) "
            "FROM auth.users WHERE username = $1 AND is_active = TRUE",
            std::vector<std::string>{username});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        BreakGlassStatus st;
        if (PQntuples(res.get()) > 0) {
            st.armed_until = col_str(res.get(), 0, 0);
            st.armed = to_bool(col(res.get(), 0, 1));
            st.remaining_ms = st.armed ? to_i64(col(res.get(), 0, 2)) : 0;
        }
        out = st;
        return true;
    });
    if (!ok || !out)
        return std::unexpected(AuthDBError::QueryFailed);
    return *out;
}

std::expected<AuthDB::BreakGlassStatus, AuthDBError>
AuthDB::arm_break_glass(const std::string& username, int window_secs) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    if (window_secs < 1) {
        window_secs = 1;
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.users SET break_glass_armed_until = now() + make_interval(secs => $1::int), "
        // Out-of-band recovery: arming also lifts any MFA failure lock, so a password-holder's
        // guessing cannot keep the break-glass account's second factor wedged (WP03).
        "mfa_failed_count = 0, mfa_locked_until = NULL, mfa_last_attempt_at = NULL "
        "WHERE username = $2 AND is_active = TRUE "
        "RETURNING COALESCE((break_glass_armed_until AT TIME ZONE 'UTC')::text, ''), "
        "          (break_glass_armed_until IS NOT NULL AND break_glass_armed_until > now())",
        std::vector<std::string>{std::to_string(window_secs), username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);
    BreakGlassStatus out;
    out.armed_until = col_str(res.get(), 0, 0);
    out.armed = to_bool(col(res.get(), 0, 1));
    return out;
}

std::expected<void, AuthDBError> AuthDB::disarm_break_glass(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(AuthDBError::WriteFailed);
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "UPDATE auth.users SET break_glass_armed_until = NULL WHERE username = $1",
                                       std::vector<std::string>{username});
    if (res.status() != PGRES_COMMAND_OK)
        return std::unexpected(AuthDBError::WriteFailed);
    return {};
}

std::optional<std::string> break_glass_account_problem(AuthDB& db, const std::string& username) {
    if (!is_valid_username(username)) {
        return "not a valid username";
    }
    auto exists = db.user_exists(username);
    if (!exists) {
        return "auth store error while checking the account";
    }
    if (!*exists) {
        return "account does not exist";
    }
    auto mfa = db.mfa_status(username);
    if (!mfa) {
        return "auth store error while checking MFA enrollment";
    }
    if (!mfa->enrolled) {
        return "account has no MFA enrolled, or the account is deactivated (a break-glass account "
               "must be active and carry a second factor)";
    }
    return std::nullopt;
}

// ── MFA / TOTP Operations ────────────────────────────────────────────────────

std::expected<AuthDB::MfaStatus, AuthDBError> AuthDB::mfa_status(const std::string& username) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }

    auto lease = acquire_with_retry(impl_->pool, kReadTimeout); // #2396 transient-blip ride-out
    if (!lease)
        return std::unexpected(AuthDBError::StoreBusy);
    pg::PgResult res =
        pg::exec_params(lease.get(),
                        "SELECT id, encode(mfa_totp_secret, 'hex'), (mfa_enrolled_at IS NOT NULL), "
                        "COALESCE((mfa_enrolled_at AT TIME ZONE 'UTC')::text, ''), "
                        "COALESCE((mfa_disabled_at AT TIME ZONE 'UTC')::text, ''), "
                        "mfa_factor_gen, (extract(epoch from now())*1000)::bigint "
                        "FROM auth.users WHERE username = $1 AND is_active = TRUE",
                        std::vector<std::string>{username});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(AuthDBError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::unexpected(AuthDBError::UserNotFound);

    const int64_t user_id = to_i64(col(res.get(), 0, 0));
    const bool has_secret = !PQgetisnull(res.get(), 0, 1);
    const bool enrolled_flag = to_bool(col(res.get(), 0, 2));

    MfaStatus status;
    status.disabled_at = col_str(res.get(), 0, 4);
    // #6079: read for an un-enrolled account too (0 never enrolled; otherwise the random value the
    // trigger last assigned, which is never ordered or counted).
    status.factor_gen = to_i64(col(res.get(), 0, 5));
    status.db_now_ms = to_i64(col(res.get(), 0, 6));

    if (!enrolled_flag) {
        // Genuinely not enrolled — a provisional secret, if any, does not
        // count (matches the SQLite-era contract).
        status.enrolled = false;
    } else {
        // ★ Enrolled: the secret MUST decrypt, or this is SecretUnavailable —
        // never silently "not enrolled". See AuthDBError::SecretUnavailable.
        if (!has_secret)
            return std::unexpected(AuthDBError::SecretUnavailable);
        LoadedMfaRow row;
        row.id = user_id;
        row.secret_blob = auth::AuthManager::hex_to_bytes(col_str(res.get(), 0, 1));
        auto dec = decrypt_mfa_secret(impl_->secret_codec, row);
        if (!dec.has_value())
            return std::unexpected(dec.error());
        status.enrolled = true;
        status.enrolled_at = col_str(res.get(), 0, 3);
    }

    // Recovery-code count is best-effort display metadata (matches the
    // SQLite-era contract — a failure here does not fail the whole read).
    //
    // Reuses the lease already held above. It must NEVER acquire a second one
    // while this one is live: the pre-routing MFA step-up chokepoint calls
    // mfa_status on every gated request, so N concurrent requests each holding
    // one pooled connection while waiting for another exhaust the pool (the
    // waits surface as StoreBusy, which the gate answers 503 "authentication store is
    // temporarily unavailable"). One connection,
    // two sequential statements.
    pg::PgResult cres = pg::exec_params(
        lease.get(), "SELECT COUNT(*) FROM auth.mfa_recovery_codes WHERE username = $1 AND consumed_at IS NULL",
        std::vector<std::string>{username});
    if (cres.status() == PGRES_TUPLES_OK && PQntuples(cres.get()) > 0)
        status.recovery_codes_remaining = static_cast<int>(to_i64(col(cres.get(), 0, 0)));

    // #6079: re-validate the generation trigger behind a steady-clock memo, on the lease already
    // held (never a second one, see above). Request-driven only: the cleanup cadence plays no
    // part. A query that RAN and found the trigger not in force flips the STICKY flag; a query
    // that could not run latches `binding_inconclusive` (every read reports "not enforced" until a
    // later check returns Valid) and leaves the memo lapsed, so a transient blip neither poisons
    // the process nor reads as enforced.
    if (impl_->binding_ok.load(std::memory_order_acquire)) {
        const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
        auto due = impl_->binding_next_check_ns.load(std::memory_order_acquire);
        // compare_exchange: one caller per expiry runs the catalog query.
        if (now_ns >= due &&
            impl_->binding_next_check_ns.compare_exchange_strong(
                due, now_ns + impl_->binding_memo_ns.load(std::memory_order_relaxed))) {
            BindingCheck checked = BindingCheck::Unknown;
            if (impl_->force_binding_unknown.load(std::memory_order_acquire)) {
                std::function<void()> hook;
                {
                    std::lock_guard lk(impl_->hook_mu);
                    hook = impl_->binding_check_hook;
                }
                if (hook)
                    hook(); // test seam: hold the winner mid-check
            } else {
                checked = check_factor_trigger(lease.get());
            }
            switch (checked) {
            case BindingCheck::Valid:
                impl_->binding_inconclusive.store(false, std::memory_order_release);
                break;
            case BindingCheck::Invalid:
                impl_->binding_ok.store(false, std::memory_order_release);
                spdlog::error("AuthDB: the MFA factor-generation trigger is no longer in force "
                              "(missing, not ENABLE ALWAYS, or altered): factor-bound MFA "
                              "decisions fail closed until the server restarts");
                break;
            case BindingCheck::Unknown:
                // One warning per episode (not per read): the gauge reads 1 during this latch, so
                // the log line and the step-up refusal counters are the operator's signal.
                if (!impl_->binding_inconclusive.exchange(true, std::memory_order_acq_rel)) {
                    spdlog::warn("AuthDB: the MFA factor-generation trigger validation could not "
                                 "run (catalog query failed); factor-bound MFA decisions refuse "
                                 "until a later validation succeeds");
                }
                impl_->binding_next_check_ns.store(0, std::memory_order_release); // retry next read
                break;
            }
        }
    }
    if (!impl_->binding_ok.load(std::memory_order_acquire) ||
        impl_->binding_inconclusive.load(std::memory_order_acquire))
        status.binding_enforced = false;
    return status;
}

std::expected<AuthDB::MfaEnrollmentInit, AuthDBError>
AuthDB::mfa_init_enrollment(const std::string& username, std::string_view issuer,
                            const std::optional<std::string>& expected_password_hash_hex) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }

    auto status = mfa_status(username);
    if (!status)
        return std::unexpected(status.error());
    if (status->enrolled) {
        spdlog::warn("mfa_init_enrollment: already enrolled: {}", username);
        return std::unexpected(AuthDBError::MfaAlreadyEnrolled);
    }

    // #5342 Gate 8 (F4): the CREDENTIAL ANCHOR every write and reveal below is
    // bound to. The login bootstrap passes the hash its password was PROVEN
    // against; Settings passes none and anchors to the hash read by the first
    // reuse-load below (the same statement that reads the MFA columns). Fixed
    // for the whole call, including the one re-run, so nothing below ever
    // honours a credential the call did not start with.
    std::optional<std::string> anchor = expected_password_hash_hex;

    // At most TWO passes: the second runs only when the guarded mint below lost
    // to a concurrent init that wrote a provisional secret first — the re-run
    // then reveals THAT secret (reuse, not rotate) under the same anchor rule.
    for (int pass = 0; pass < 2; ++pass) {
        // Reuse, don't rotate (#1227). A provisional secret (not yet enrolled —
        // just checked above — but a secret blob present) is re-revealed rather
        // than replaced, so re-initialising mid-enrollment (two tabs, a retried
        // bootstrap) doesn't invalidate a QR the operator already scanned.
        //
        // ★ SECURITY (security-guardian LOW, governance hardening round; widened
        // by the 2026-07-25 review's HIGH #2): a store outage on this reuse-load
        // is NOT "no provisional secret" — falling through to mint-fresh below
        // during a transient failure would silently invalidate an in-progress
        // enrollment the caller merely couldn't currently read. `load_mfa_row`
        // reports BOTH outage shapes as store-unavailable — a lease-acquire
        // timeout (`StoreBusy` after the #2396 bounded retry is exhausted) and a
        // non-TUPLES_OK result (`QueryFailed`) — so the actual error is returned
        // (never flattened to WriteFailed — the enroll-init 503's degrade metric
        // labels its reason from it, #2396 adv-review CDX-P2-03/K1). This row is
        // also the mint's source of the user id (the SecretId AAD) — no second
        // id read.
        auto existing = load_mfa_row(impl_->pool, username);
        if (!existing) {
            if (is_store_unavailable(existing.error()))
                spdlog::error("mfa_init_enrollment: reuse-load failed for '{}' (store outage) — "
                              "refusing to mint a fresh secret over a possibly-existing "
                              "provisional one",
                              username);
            return std::unexpected(existing.error()); // UserNotFound passes through
        }
        // TOCTOU re-check: load_mfa_row's SELECT is a separate statement from
        // mfa_status's — a concurrent mfa_verify_enrollment could have stamped
        // enrolled between the two.
        if (existing->enrolled) {
            spdlog::warn("mfa_init_enrollment: enrolled between status-check and reuse-load "
                         "(concurrent verify) — refusing to re-reveal or mint: {}",
                         username);
            return std::unexpected(AuthDBError::MfaAlreadyEnrolled);
        }
        if (!anchor)
            anchor = existing->password_hash_hex;
        // F4: a credential that is no longer the stored one is refused BEFORE
        // the reuse reveal and before any mint. A server-held hash compared to a
        // server-held hash (no secret-dependent timing), constant-time anyway to
        // keep the idiom uniform.
        if (!auth::AuthManager::constant_time_compare(existing->password_hash_hex, *anchor)) {
            spdlog::warn("mfa_init_enrollment: credential for '{}' changed since it was "
                         "established — refusing to reveal or mint",
                         username);
            return std::unexpected(AuthDBError::CredentialChanged);
        }
        if (!existing->secret_blob.empty()) {
            // ★ Decrypt failure here means fail closed — NEVER mint a fresh
            // secret over a provisional one that merely failed to decrypt (that
            // would silently invalidate an in-progress enrollment).
            auto dec = decrypt_mfa_secret(impl_->secret_codec, *existing);
            if (!dec.has_value())
                return std::unexpected(dec.error());
            auto secret_view =
                std::string_view(reinterpret_cast<const char*>(dec->data()), dec->size());
            auto secret_b32 = mfa::base32_encode(secret_view);
            auto uri = mfa::otpauth_uri(issuer, username, secret_b32);
            return MfaEnrollmentInit{std::move(secret_b32), std::move(uri)};
        }
        if (pass > 0) {
            // The re-run found no secret after the classifier saw one: a
            // disable/reset raced the re-run. Fail closed rather than loop.
            spdlog::error("mfa_init_enrollment: provisional secret for '{}' vanished between the "
                          "lost mint and its re-run — refusing",
                          username);
            return std::unexpected(AuthDBError::WriteFailed);
        }

        // Fresh secret, encrypted under this row's id (the SecretId AAD).
        auto minted_secret = mfa::random_secret();
        if (!minted_secret.has_value()) {
            // #4763: CSPRNG failure — never enroll a zero/partial secret. Nothing
            // has been encrypted or written at this point.
            spdlog::error("mfa_init_enrollment: CSPRNG failure minting TOTP secret for '{}' — "
                          "refusing enrollment",
                          username);
            return std::unexpected(AuthDBError::EntropyUnavailable); // #6995: not a store fault
        }
        auto secret_bytes = std::move(*minted_secret);
        auto secret_view = std::string_view(reinterpret_cast<const char*>(secret_bytes.data()),
                                            secret_bytes.size());
        auto secret_b32 = mfa::base32_encode(secret_view);
        auto uri = mfa::otpauth_uri(issuer, username, secret_b32);

        auto pk = pg::SecretCodec::encode_bigint_pk(existing->id);
        auto enc = impl_->secret_codec.encrypt(
            pg::SecretCodec::SecretId{"auth", "users", "mfa_totp_secret", pk},
            std::span<const std::uint8_t>{secret_bytes});
        if (!enc.has_value()) {
            // Encrypt failure aborts here — never write plaintext, never write
            // anything at all.
            spdlog::error("mfa_init_enrollment: secret encrypt failed for '{}'", username);
            return std::unexpected(AuthDBError::WriteFailed);
        }

        auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
        if (!lease)
            return std::unexpected(AuthDBError::WriteFailed);
        // ★ F4 guarded mint (#5342 Gate 8). The pre-reads above are separate
        // statements, so this UPDATE re-states every precondition it relies on;
        // under READ COMMITTED a mint that waited on a credential change's row
        // lock re-evaluates them against the committed row:
        //   * `password_hash = $3` — the anchor. A password change/reset that
        //     committed after the reads (the owner wipes the provisional secret
        //     too) makes this 0 rows → CredentialChanged, so no secret is ever
        //     minted over a credential the caller did not prove.
        //   * `mfa_totp_secret IS NULL AND mfa_enrolled_at IS NULL` — never
        //     overwrite a provisional secret a concurrent init just wrote (and
        //     may already have revealed), nor a just-enrolled one.
        // LOAD-BEARING: dropping the anchor reopens the post-change mint (chaos
        // R4b); dropping the IS NULL pair reopens "a slow init overwrites a
        // just-enrolled secret".
        pg::PgResult res = pg::exec_params(
            lease.get(),
            "UPDATE auth.users SET mfa_totp_secret = decode($1,'hex'), mfa_last_counter = 0, "
            "mfa_disabled_at = NULL, updated_at = now() WHERE username = $2 AND is_active = TRUE "
            "AND mfa_totp_secret IS NULL AND mfa_enrolled_at IS NULL AND password_hash = $3 "
            "RETURNING id",
            std::vector<std::string>{auth::AuthManager::bytes_to_hex(*enc), username, *anchor});
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected(AuthDBError::WriteFailed);
        if (PQntuples(res.get()) == 1)
            return MfaEnrollmentInit{std::move(secret_b32), std::move(uri)};

        // 0 rows: classify in ONE statement (same shape as the verify
        // classifier) so the reasons cannot disagree with each other.
        pg::PgResult cls = pg::exec_params(
            lease.get(),
            "SELECT is_active, (mfa_enrolled_at IS NOT NULL), (password_hash IS DISTINCT FROM $2), "
            "(mfa_totp_secret IS NOT NULL) FROM auth.users WHERE username = $1",
            std::vector<std::string>{username, *anchor});
        if (cls.status() != PGRES_TUPLES_OK)
            return std::unexpected(AuthDBError::WriteFailed);
        if (PQntuples(cls.get()) != 1 || !to_bool(col(cls.get(), 0, 0)))
            return std::unexpected(AuthDBError::UserNotFound);
        if (to_bool(col(cls.get(), 0, 1)))
            return std::unexpected(AuthDBError::MfaAlreadyEnrolled);
        if (to_bool(col(cls.get(), 0, 2))) {
            spdlog::warn("mfa_init_enrollment: credential for '{}' changed while the mint waited "
                         "— no secret written",
                         username);
            return std::unexpected(AuthDBError::CredentialChanged);
        }
        if (!to_bool(col(cls.get(), 0, 3))) {
            // Active, un-enrolled, same credential, still no secret — a concurrent
            // init plus an MFA disable between the statements can explain the 0
            // rows; fail closed either way (503), never a silent success.
            return std::unexpected(AuthDBError::WriteFailed);
        }
        // A concurrent init won the mint: loop once to reveal ITS secret.
    }
    return std::unexpected(AuthDBError::WriteFailed); // unreachable: pass 1 always returns
}

std::expected<AuthDB::MfaEnrolment, AuthDBError>
AuthDB::mfa_verify_enrollment(const std::string& username, std::string_view code,
                              const std::optional<std::string>& expected_password_hash_hex) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }

    auto status = mfa_status(username);
    if (!status)
        return std::unexpected(status.error());
    if (status->enrolled) {
        return std::unexpected(AuthDBError::MfaAlreadyEnrolled);
    }

    // Store outage (lease timeout OR failed statement) → fail closed (503),
    // never "no provisional secret". UserNotFound passes through unchanged.
    auto row = load_mfa_row(impl_->pool, username);
    if (!row)
        return std::unexpected(row.error());
    if (row->secret_blob.empty()) {
        // No provisional secret — caller must call mfa_init_enrollment first.
        return std::unexpected(AuthDBError::UserNotFound);
    }
    auto dec = decrypt_mfa_secret(impl_->secret_codec, *row);
    if (!dec.has_value())
        return std::unexpected(dec.error());
    // #5342 Gate 8 (F4): the credential anchor, always bound in the guarded
    // UPDATE below — the caller's proven hash, else the hash read above.
    const std::string anchor = expected_password_hash_hex.value_or(row->password_hash_hex);
    // The ENCRYPTED envelope blob (never the plaintext secret), hex-encoded once: the guarded UPDATE
    // and, on a 0-row miss, the classify SELECT both bind it.
    const std::string secret_hex = auth::AuthManager::bytes_to_hex(row->secret_blob);

    auto secret_view = std::string_view(reinterpret_cast<const char*>(dec->data()), dec->size());
    auto current = mfa::current_counter(std::chrono::system_clock::now());
    auto matched = mfa::verify_window(secret_view, code, current, -1);
    if (!matched) {
        return std::unexpected(AuthDBError::InvalidCredentials);
    }

    // #6079 test seam: a pause between the cryptographic check above and the transaction below.
    // The verification instant was captured by `load_mfa_row`, BEFORE the check, so whatever
    // happens here counts as proof age.
    {
        std::function<void()> hook;
        {
            std::lock_guard lk(impl_->hook_mu);
            hook = impl_->enrolment_pre_txn_hook;
        }
        if (hook)
            hook();
    }

    // Stamp enrolled_at + generate recovery codes ATOMICALLY — a code-gen
    // failure must roll the stamp back too (the user stays provisional and
    // can simply retry, rather than landing in a permanent
    // MfaAlreadyEnrolled-with-zero-recovery-codes lockout).
    std::vector<std::string> raw_codes;
    std::int64_t enrolled_gen = 0;
    AuthDBError txn_error = AuthDBError::WriteFailed;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // ★ TOCTOU guard (#3762): the WHERE predicate makes the provisional→enrolled
        // commit atomic with its own preconditions, exactly as `mfa_consume_recovery_code`
        // guards on `consumed_at IS NULL` (docs/auth-mfa-design.md "Recovery codes",
        // "race-safe without an explicit transaction"). The pre-txn `mfa_status()` /
        // `load_mfa_row` reads above are separate pooled statements, so two concurrency
        // hazards exist that this one guarded UPDATE closes under READ COMMITTED (the
        // loser blocks on the row lock and re-evaluates its WHERE against the committed
        // row):
        //   (a) `mfa_enrolled_at IS NULL` — two concurrent verifies of one code would
        //       otherwise BOTH stamp enrolled_at and BOTH run
        //       regenerate_recovery_codes_locked (DELETE-all + INSERT), the loser deleting
        //       the winner's just-issued codes and orphaning the set the winner was handed.
        //   (b) `mfa_totp_secret = decode($3,'hex')` binds the commit to the EXACT encrypted
        //       secret blob that was loaded, decrypted, and TOTP-verified pre-txn (`row.
        //       secret_blob`). The secret verified against must still be the stored secret,
        //       upholding the "mfa_disable is atomic against in-flight verifies" hard
        //       invariant (docs/auth-mfa-design.md §Hard invariants item 3: a concurrent
        //       verify sees the old state and matches, OR the new state and FAILS). It is
        //       IDENTITY, not mere presence: a concurrent `mfa_disable` NULLs the secret
        //       (NULL ≠ loaded blob → 0 rows), AND a concurrent `mfa_disable`+`mfa_init`
        //       that rotates to a DIFFERENT provisional secret B likewise fails (B ≠ the
        //       loaded A → 0 rows) — a bare `IS NOT NULL` would have MATCHED B and enrolled
        //       the account against a secret whose code was never verified (#3781 review).
        //       Either way nothing is enrolled (fail-closed, no half-enrolled state); the
        //       0-row classify below grades it `MfaEnrollmentCancelled` (#3808), a benign
        //       cancel, rather than a store outage.
        // LOAD-BEARING: dropping (a) reopens the double-regen; weakening (b) from the exact
        // blob to `IS NOT NULL` reopens the enrol-over-a-rotated-secret race. Neither wedges
        // a legitimate enroll: an uninterrupted verify's loaded secret is still the stored
        // one, and a post-disable re-enroll re-inits a fresh secret and verifies a code of
        // THAT secret, so its own loaded blob matches.
        //   (c) #5342 Gate 8 (F2/F4): `password_hash = $4` binds the enrolment to
        //       the credential ANCHOR, always bound: the login bootstrap passes the
        //       pending login's verified hash; Settings passes none and anchors to
        //       the hash read in this call (`row->password_hash_hex`, the same
        //       statement that loaded the secret). A password change/reset
        //       committed after the anchor was established makes this 0 rows →
        //       `CredentialChanged` below, so an enrolment begun under a retired
        //       password can never complete. The credential change holds this
        //       row's lock for its whole transaction, so this UPDATE either sees
        //       its committed hash or waits for it — and a Settings verify that
        //       waited lands as CredentialChanged, never as an enrolment.
        pg::PgResult r = pg::exec_params(
            conn,
            "UPDATE auth.users SET mfa_enrolled_at = now(), mfa_last_counter = $1, updated_at = "
            "now() "
            "WHERE username = $2 AND is_active = TRUE AND mfa_enrolled_at IS NULL "
            "AND mfa_totp_secret = decode($3, 'hex') "
            "AND password_hash = $4 RETURNING id, mfa_factor_gen",
            std::vector<std::string>{std::to_string(*matched), username, secret_hex, anchor});
        if (r.status() != PGRES_TUPLES_OK)
            return false; // write outage → fail closed (WriteFailed → 503)
        if (PQntuples(r.get()) == 0) {
            // 0 rows = the user was deactivated/deleted mid-request, OR a concurrent
            // verify already enrolled them, OR the provisional secret this verify
            // loaded is no longer the stored one (#3808: a disable, a re-init, the
            // stale-provisional sweep, `--mfa-reset` or a KEK rewrap — not
            // distinguishable here, so no caller may name a cause). Classify so
            // each benign race is graded by its own business outcome — NOT WriteFailed,
            // which `is_store_unavailable()` routes to a false 503 + a
            // secret-unavailable degrade metric + a kCritical "store unavailable" audit.
            // A genuinely deactivated/deleted user, or a miss nothing explains, keeps
            // the fail-closed WriteFailed/503 (unchanged).
            // #5342 Gate 8 (F2/F4): an active, still un-enrolled row whose hash
            // is no longer the anchor → CredentialChanged (a refusal, not a
            // store fault); it outranks the cancel because a password reset also wipes
            // the provisional secret. All four facts come from the SAME statement so
            // they cannot disagree; the precedence is the pure
            // `detail::classify_enroll_verify_miss`.
            pg::PgResult cls = pg::exec_params(
                conn,
                "SELECT is_active, (mfa_enrolled_at IS NOT NULL), "
                "(password_hash IS DISTINCT FROM $2), "
                "(mfa_totp_secret IS DISTINCT FROM decode($3, 'hex')) "
                "FROM auth.users WHERE username = $1",
                std::vector<std::string>{username, anchor,
                                         secret_hex});
            if (cls.status() == PGRES_TUPLES_OK && PQntuples(cls.get()) == 1) {
                txn_error = detail::classify_enroll_verify_miss(
                    to_bool(col(cls.get(), 0, 0)), to_bool(col(cls.get(), 0, 1)),
                    to_bool(col(cls.get(), 0, 2)), to_bool(col(cls.get(), 0, 3)));
            }
            return false;
        }

        // The generation the BEFORE trigger produced for this very UPDATE (RETURNING reads the
        // post-trigger row), under the row lock this UPDATE holds until COMMIT.
        enrolled_gen = to_i64(col(r.get(), 0, 1));

        auto codes = regenerate_recovery_codes_locked(conn, username);
        if (!codes) {
            txn_error = codes.error();
            return false;
        }
        raw_codes = std::move(*codes);
        return true;
    });
    // Published only as a COMMITTED fact: a lost acknowledgement (or the test seam standing in for
    // one) is WriteFailed, and the codes of an enrolment the caller cannot confirm are never
    // revealed.
    if (!committed || impl_->commit_ack_lost.load(std::memory_order_acquire))
        return std::unexpected(txn_error);
    return MfaEnrolment{std::move(raw_codes), enrolled_gen, row->load_ms};
}

std::expected<AuthDB::MfaVerification, AuthDBError>
AuthDB::mfa_verify_login_code(const std::string& username, std::string_view code) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }

    // ★ HIGH (Hermes p2 — MFA replay): the SELECT-verify-UPDATE must be ONE
    // row-locked transaction. SQLite's single FULLMUTEX connection implicitly
    // serialized these steps; the Postgres pool does NOT, so two concurrent
    // verifies of the same still-valid code on different connections could both
    // pass and both bump the counter → a TOTP code consumed twice (replay).
    // `SELECT ... FOR UPDATE` serializes them: the second waiter reads the
    // just-advanced counter and the monotonic window check rejects the replay.
    //
    // #6079: the same statement that locks the row also reads the factor generation and the
    // database instant (`now()` is the transaction start, so a lock wait only makes the instant
    // OLDER, the conservative direction), BEFORE the TOTP check. The TOTP window check stays under
    // the row lock exactly as before (microseconds); no PBKDF2 runs here.
    std::optional<bool> result;                 // set = definitive true/false; unset = store/decrypt error
    AuthDBError err = AuthDBError::QueryFailed;  // used only when result stays unset
    std::int64_t gen = 0;
    std::int64_t verified_ms = 0;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // Bound the row-lock WAIT to kWriteTimeout (the recheck_role_locked idiom, parameterised,
        // transaction-scoped): kWriteTimeout alone bounds only the connection acquire. A lock
        // timeout surfaces as a failed statement below, i.e. QueryFailed (503), never a wrong code.
        pg::PgResult set_lt =
            pg::exec_params(conn, "SELECT set_config('lock_timeout', $1, true)",
                            std::vector<std::string>{std::to_string(kWriteTimeout.count()) + "ms"});
        if (set_lt.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed;
            return false;
        }
        pg::PgResult sel =
            pg::exec_params(conn,
                            "SELECT id, encode(mfa_totp_secret, 'hex'), (mfa_enrolled_at IS NOT "
                            "NULL), mfa_last_counter, "
                            "mfa_factor_gen, (extract(epoch from now())*1000)::bigint "
                            "FROM auth.users WHERE username = $1 AND is_active = TRUE FOR UPDATE",
                            std::vector<std::string>{username});
        if (sel.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed; // read outage → fail closed (503), never "wrong code"
            return false;
        }
        if (PQntuples(sel.get()) == 0) {
            result = false; // no such active user
            return false;
        }
        LoadedMfaRow row;
        row.id = to_i64(col(sel.get(), 0, 0));
        if (!PQgetisnull(sel.get(), 0, 1))
            row.secret_blob = auth::AuthManager::hex_to_bytes(col_str(sel.get(), 0, 1));
        row.enrolled = to_bool(col(sel.get(), 0, 2));
        row.last_counter = to_i64(col(sel.get(), 0, 3));
        gen = to_i64(col(sel.get(), 0, 4));
        verified_ms = to_i64(col(sel.get(), 0, 5));
        if (!row.enrolled) {
            result = false; // genuinely not enrolled — nothing to verify against
            return false;
        }
        // ★ SECURITY: enrolled-but-NULL-secret is NOT "wrong code". These two
        // states were fused into a single `false` until the 2026-07-25 review
        // — an enrolled row whose `mfa_totp_secret` went NULL (partial write,
        // operator UPDATE, restore from a backup taken mid-enrollment) would
        // report every login code as invalid rather than telling anyone the
        // second factor had become unreadable. `mfa_status` has always graded
        // the identical row state as SecretUnavailable (see above); this path
        // now matches it, which is what AuthDBError::SecretUnavailable's
        // contract and docs/auth-architecture.md already claimed.
        if (row.secret_blob.empty()) {
            err = AuthDBError::SecretUnavailable;
            return false;
        }
        // ★ Decrypt failure NEVER silently reads as "code didn't match" — SecretUnavailable.
        auto dec = decrypt_mfa_secret(impl_->secret_codec, row);
        if (!dec.has_value()) {
            err = dec.error();
            return false;
        }
        auto secret_view = std::string_view(reinterpret_cast<const char*>(dec->data()), dec->size());
        auto current = mfa::current_counter(std::chrono::system_clock::now());
        auto matched = mfa::verify_window(secret_view, code, current, row.last_counter);
        if (!matched) {
            result = false; // wrong or already-consumed (replayed) code
            return false;
        }
        // Belt-and-suspenders monotonic guard (#2399): fold the counter check
        // into the UPDATE's WHERE. The `FOR UPDATE` row lock above already
        // serializes concurrent verifies, so `mfa_last_counter` cannot advance
        // between the SELECT and this write on a correctly-isolated store — but
        // conditioning the write on `mfa_last_counter < $1 RETURNING id` makes
        // the advance self-consistent even if that isolation were ever weakened
        // (a replica read, a future lock-free refactor): a stale/racing write
        // whose stored counter has already reached `*matched` touches zero rows
        // and is graded a replayed code (clean `false`), NEVER a burned success
        // and NEVER an error. `verify_window` only ever returns a counter
        // strictly greater than the SELECTed `row.last_counter`, so on the
        // normal FOR-UPDATE-serialized path this guard always matches the one row.
        //
        // LOAD-BEARING: `RETURNING id` is what makes this a `PGRES_TUPLES_OK`
        // result, so the zero-rows check below can distinguish a guard rejection
        // from a genuine write. Dropping `RETURNING` (e.g. a "simplify" refactor)
        // WITHOUT also reverting the `!= PGRES_TUPLES_OK` check would grade every
        // successful advance as `WriteFailed` and 503 every legitimate MFA login
        // (fail-closed, not a bypass — but a total login outage). Change both or
        // neither.
        pg::PgResult upd = pg::exec_params(
            conn,
            "UPDATE auth.users SET mfa_last_counter = $1, last_login_at = now() "
            "WHERE id = $2 AND mfa_last_counter < $1 RETURNING id",
            std::vector<std::string>{std::to_string(*matched), std::to_string(row.id)});
        if (upd.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::WriteFailed; // write outage → fail closed (503), never "wrong code"
            return false;
        }
        if (PQntuples(upd.get()) == 0) {
            // The monotonic guard rejected the advance — the stored counter had
            // already reached `*matched` (a replay that slipped past the window
            // read). Treat exactly as an already-consumed code; nothing to commit.
            // This branch is unreachable while the `FOR UPDATE` lock holds (the
            // window read already rejects the replay first), so if it EVER fires
            // it signals a weakened-isolation regression (a replica SELECT, a
            // lock-free refactor) — warn rather than swallow it silently, since
            // it is otherwise indistinguishable from an ordinary wrong code.
            spdlog::warn("AuthDB: MFA monotonic guard rejected a counter advance "
                         "(user_id={}, matched_counter={}) — the FOR UPDATE lock should make "
                         "this unreachable; investigate isolation/replica routing",
                         row.id, *matched);
            result = false;
            return false;
        }
        result = true;
        return true; // commit the counter advance
    });
    if (result.has_value()) {
        if (!*result)
            return MfaVerification{}; // a definitive "no" is not a fact that needs a commit
        // ★ #6079: `ok` is published ONLY as a COMMITTED fact. `result == true` was set before the
        // COMMIT ran; a COMMIT that failed, or whose acknowledgement was lost (the test seam
        // stands in for one), is WriteFailed: 503, no session, no burned attempt. After a lost
        // acknowledgement the counter advance did persist, so the same code is refused as a
        // replay on retry: fail closed either way.
        if (!committed || impl_->commit_ack_lost.load(std::memory_order_acquire))
            return std::unexpected(AuthDBError::WriteFailed);
        return MfaVerification{true, gen, verified_ms};
    }
    return std::unexpected(err);
}

std::expected<AuthDB::MfaVerification, AuthDBError>
AuthDB::mfa_consume_recovery_code(const std::string& username, std::string_view raw_code) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    if (raw_code.empty()) {
        return MfaVerification{};
    }

    struct Candidate {
        int64_t id;
        std::string code_hash;
        std::string code_salt;
    };
    std::vector<Candidate> candidates;
    // #6079: the DATABASE instant of the statement that loads the candidates, i.e. BEFORE the
    // PBKDF2 scan below: every pause after it counts as proof age.
    std::int64_t verified_ms = 0;
    {
        auto lease = impl_->pool.try_acquire_for(kReadTimeout);
        if (!lease)
            return std::unexpected(AuthDBError::WriteFailed);
        pg::PgResult res = pg::exec_params(
            lease.get(),
            // #4058, defence in depth: an inactive account has no usable recovery
            // codes, mirroring mfa_verify_login_code's `is_active = TRUE` filter.
            // remove_user already deletes the codes with the soft-delete; this
            // covers an account deactivated outside that path (a direct database
            // edit). Lock-free by design: holding the user-row lock
            // across the PBKDF2 walk below is the hazard
            // mfa_regenerate_recovery_codes documents. The consuming statement
            // below re-checks `is_active` under the row lock.
            "SELECT c.id, c.code_hash, c.code_salt, (extract(epoch from now())*1000)::bigint "
            "FROM auth.mfa_recovery_codes c "
            "WHERE c.username = $1 AND c.consumed_at IS NULL "
            "AND EXISTS (SELECT 1 FROM auth.users u WHERE u.username = c.username AND u.is_active = TRUE)",
            std::vector<std::string>{username});
        if (res.status() != PGRES_TUPLES_OK)
            return std::unexpected(AuthDBError::WriteFailed);
        const int rows = PQntuples(res.get());
        candidates.reserve(static_cast<std::size_t>(rows));
        for (int i = 0; i < rows; ++i)
            candidates.push_back(
                {to_i64(col(res.get(), i, 0)), col_str(res.get(), i, 1), col_str(res.get(), i, 2)});
        if (rows > 0)
            verified_ms = to_i64(col(res.get(), 0, 3));
    }

    // Normalise: recovery codes are displayed with a '-' separator for
    // readability; accept with or without it. Case-insensitive base32.
    std::string normalised;
    normalised.reserve(raw_code.size());
    for (char c : raw_code) {
        if (c == '-' || c == ' ')
            continue;
        normalised += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }

    // Walk every candidate unconditionally — no early break on match. An
    // early break leaks the position-in-list via wall-clock (N×PBKDF2 for a
    // wrong code vs K×PBKDF2 for a match at slot K). N is bounded by
    // kRecoveryCodeCount = 10, so the constant scan cost is trivial.
    int64_t matched_id = -1;
    for (const auto& cand : candidates) {
        auto salt_bytes = auth::AuthManager::hex_to_bytes(cand.code_salt);
        auto presented_hash =
            auth::AuthManager::pbkdf2_sha256(normalised, salt_bytes, kRecoveryCodePbkdfIters);
        if (auth::AuthManager::constant_time_compare(presented_hash, cand.code_hash) && matched_id < 0)
            matched_id = cand.id;
    }
    if (matched_id < 0) {
        return MfaVerification{};
    }

    // #6079: ONE statement inside a bounded transaction. The CTE locks the `auth.users` row FOR
    // UPDATE (it is MATERIALIZED and carries a row mark, so it runs before the UPDATE touches a
    // code row), then the code row is consumed: users row, then codes row, the order
    // regeneration, enrolment and disable all use, so none can deadlock against it. Two
    // concurrent consumptions of one code serialise on the users row and exactly one returns a
    // row. The generation is read under that lock. Zero rows is `ok=false`: a concurrent winner,
    // a regeneration that deleted the candidate, or an account cleared (or deactivated) between
    // the scan and the lock. The lock WAIT is bounded to kWriteTimeout; a timeout is a failed
    // statement, i.e. QueryFailed (503), never a burned attempt.
    bool consumed = false;
    bool zero_rows = false;
    std::int64_t gen = 0;
    std::optional<AuthDBError> err;
    const bool committed = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        pg::PgResult set_lt =
            pg::exec_params(conn, "SELECT set_config('lock_timeout', $1, true)",
                            std::vector<std::string>{std::to_string(kWriteTimeout.count()) + "ms"});
        if (set_lt.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed;
            return false;
        }
        pg::PgResult res = pg::exec_params(
            conn,
            "WITH u AS MATERIALIZED (SELECT mfa_factor_gen AS gen FROM auth.users "
            "WHERE username = $2 AND is_active = TRUE AND mfa_enrolled_at IS NOT NULL FOR UPDATE) "
            "UPDATE auth.mfa_recovery_codes c SET consumed_at = now() FROM u "
            "WHERE c.id = $1 AND c.username = $2 AND c.consumed_at IS NULL RETURNING u.gen",
            std::vector<std::string>{std::to_string(matched_id), username});
        if (res.status() != PGRES_TUPLES_OK) {
            err = AuthDBError::QueryFailed;
            return false;
        }
        if (PQntuples(res.get()) == 0) {
            zero_rows = true;
            return false; // nothing consumed: roll back, report ok=false below
        }
        consumed = true;
        gen = to_i64(col(res.get(), 0, 0));
        return true;
    });
    if (err)
        return std::unexpected(*err);
    if (zero_rows)
        return MfaVerification{};
    if (!consumed)
        return std::unexpected(AuthDBError::WriteFailed); // no connection / BEGIN failed
    // ★ Published only as a COMMITTED fact. After a lost acknowledgement the code STAYS consumed
    // (nothing is restored), no proof is published, and a retry of the same code is refused as a
    // replay; the user continues with the next code.
    if (!committed || impl_->commit_ack_lost.load(std::memory_order_acquire))
        return std::unexpected(AuthDBError::WriteFailed);
    return MfaVerification{true, gen, verified_ms};
}

std::expected<std::vector<std::string>, AuthDBError>
AuthDB::mfa_regenerate_recovery_codes(const std::string& username,
                                      std::optional<std::int64_t> expected_factor_gen) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    std::vector<std::string> raw_codes;
    AuthDBError txn_error = AuthDBError::WriteFailed;
    const bool ok = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        // Serialize on the auth.users row BEFORE the DELETE-all + INSERT-10 in
        // regenerate_recovery_codes_locked (#3779). That helper is not
        // self-serializing: without a row lock two concurrent regenerates each
        // DELETE the committed rows and INSERT 10 → 20 persist, and each caller
        // is handed a set that no longer matches storage. This FOR UPDATE joins
        // regenerate to the same per-user serialization group every other MFA
        // writer already takes (mfa_verify_enrollment / mfa_verify_login_code /
        // mfa_disable / remove_user all lock this row), so the loser blocks then
        // re-runs against the winner's committed state → returned == persisted for
        // each caller in turn (clean sequential last-writer-wins).
        //
        // `is_active = TRUE` is load-bearing, not cosmetic: it cross-serializes
        // against remove_user (UPDATE+DELETE on this row). Without it a regen
        // racing a deactivation could DELETE, block behind remove_user, then
        // INSERT 10 fresh codes onto a now-deactivated account — live recovery
        // codes on a dead login, the stale-code hazard docs/auth-mfa-design.md
        // warns of. Post-lock the loser re-reads is_active = FALSE → 0 rows →
        // UserNotFound.
        //
        // Lock_timeout: this deliberately does NOT scope lock_timeout to
        // kWriteTimeout the way the #4107 sibling (mfa_verify_login_code /
        // recheck_role_locked, ~line 969) does. That sibling narrows it to 2000ms
        // because its critical section is microsecond-scale; here the row is held
        // across 10x PBKDF2 (100k iters, ~0.3-0.6s), so a 2s bound would surface a
        // legitimate loser's wait as a false QueryFailed. The pool's inherited
        // per-connection lock_timeout (10000ms, pg_pool.hpp) still bounds a
        // wedged-connection hang; a loser that genuinely waits >10s (≈20 piled
        // same-user regenerates) gets SQLSTATE 55P03 → QueryFailed → 503, which is
        // acceptable graceful degradation for a self-service action. The real fix —
        // shrinking the hold to microseconds by minting+hashing BEFORE the lock —
        // is a shared-helper refactor (it touches the enrollment path too) tracked
        // as a follow-up, not folded here.
        pg::PgResult lock = pg::exec_params(
            conn,
            "SELECT id, mfa_factor_gen FROM auth.users WHERE username = $1 AND is_active = TRUE "
            "FOR UPDATE",
            std::vector<std::string>{username});
        if (lock.status() != PGRES_TUPLES_OK) {
            txn_error = AuthDBError::QueryFailed; // read outage → fail closed (503)
            return false;
        }
        if (PQntuples(lock.get()) == 0) {
            txn_error = AuthDBError::UserNotFound; // no active user → never issue codes
            return false;
        }
        // #6079: the generation a gate ADMITTED this request at, compared under the lock every
        // factor writer takes, BEFORE the DELETE. A factor rotated between the gate and this
        // statement (clear + re-enrol by another party) reads a different generation here, so
        // nothing is written: the committed code set belongs to the new factor and is untouched.
        if (expected_factor_gen && to_i64(col(lock.get(), 0, 1)) != *expected_factor_gen) {
            txn_error = AuthDBError::FactorChanged;
            return false;
        }
        auto codes = regenerate_recovery_codes_locked(conn, username);
        if (!codes) {
            txn_error = codes.error();
            return false;
        }
        raw_codes = std::move(*codes);
        return true;
    });
    if (!ok)
        return std::unexpected(txn_error);
    return raw_codes;
}

std::expected<void, AuthDBError> AuthDB::mfa_disable(const std::string& username) {
    auto r = mfa_disable_report(username, std::nullopt);
    if (!r)
        return std::unexpected(r.error());
    return {};
}

std::expected<bool, AuthDBError>
AuthDB::mfa_disable_report(const std::string& username,
                           std::optional<std::int64_t> expected_factor_gen) {
    if (!is_valid_username(username)) {
        return std::unexpected(AuthDBError::InvalidUsername);
    }
    // UPDATE + DELETE atomically — a kill mid-way must never leave secret=NULL
    // with recovery codes still present (design doc §3 "no half-disabled state").
    //
    // The pre-image comes from the SAME row lock as the clear (#6079): a separate status read
    // before it could miss an enrolment verified in between, and the caller would then skip
    // ending the sessions made under that factor. An absent or inactive account matches no row
    // and reports `true` (unknown counts as enrolled, so the caller fails safe).
    //
    // #6079: with an expected generation the `pre` CTE gains `AND mfa_factor_gen = $2`, so the
    // admitted generation is compared INSIDE the locking read. The statements, their
    // classification and the recovery-code DELETE live in `auth_sql::clear_mfa_factor_in_txn`
    // (auth_db_sql_helpers.hpp), ONE copy shared with `MfaDisableOwner`.
    bool was_enrolled = true;
    bool factor_changed = false;
    const bool ok = impl_->pool.with_txn_for(kWriteTimeout, [&](PGconn* conn) -> bool {
        std::string sql_err;
        const auto report =
            auth_sql::clear_mfa_factor_in_txn(conn, username, expected_factor_gen, sql_err);
        if (!report)
            return false;
        if (report->status == auth_sql::MfaClearStatus::kFactorChanged) {
            factor_changed = true;
            return false; // roll back; nothing was cleared and the codes are untouched
        }
        was_enrolled = report->was_enrolled;
        return true;
    });
    if (factor_changed)
        return std::unexpected(AuthDBError::FactorChanged);
    if (!ok)
        return std::unexpected(AuthDBError::WriteFailed);
    return was_enrolled;
}

// ── Enrollment tokens + pending agents (WS-6 slice 6.2, ADR-2002 §8) ─────────

namespace {

bool text_ok(std::string_view s, std::size_t max_len) {
    return s.size() <= max_len && !has_embedded_nul(s);
}

int to_int(const char* s) { return static_cast<int>(to_i64(s)); }

// Saturating (auth::epoch_ms_to_time_point): a far-future expiry becomes time_point::max(),
// which renders as the "never" sentinel, instead of wrapping negative.
std::chrono::system_clock::time_point ms_to_tp(int64_t ms) {
    return auth::epoch_ms_to_time_point(ms);
}

std::optional<auth::PendingStatus> parse_pending_status(std::string_view s) {
    if (s == "pending")
        return auth::PendingStatus::pending;
    if (s == "approved")
        return auth::PendingStatus::approved;
    if (s == "denied")
        return auth::PendingStatus::denied;
    return std::nullopt;
}

/// Columns 0..6 of every pending-agent SELECT below, in this order.
constexpr const char* kPendingCols =
    "agent_id, hostname, os, arch, agent_version, "
    "(extract(epoch from requested_at) * 1000)::bigint, status";

bool read_pending_row(PGresult* res, int row, auth::PendingAgent& out) {
    auto st = parse_pending_status(col(res, row, 6));
    if (!st)
        return false; // the CHECK constraint makes this unreachable; fail loud, not silent
    out.agent_id = col_str(res, row, 0);
    out.hostname = col_str(res, row, 1);
    out.os = col_str(res, row, 2);
    out.arch = col_str(res, row, 3);
    out.agent_version = col_str(res, row, 4);
    out.requested_at = ms_to_tp(to_i64(col(res, row, 5)));
    out.status = *st;
    return true;
}

/// The one `agent_id` chokepoint of this store. The length and control-byte floor is the shared
/// `auth::agent_id_is_audit_safe` (at most `auth::kMaxAgentIdLength` bytes, no byte below 0x20:
/// this subsumes an embedded NUL, and `\n`/`\r` in particular can forge additional log/audit
/// lines). On top of it this store hard-rejects an empty id, DEL (0x7F) and a literal comma,
/// the `bulk_audit_detail` delimiter of the comma-joined list this store's caller
/// (`settings_routes.cpp`) builds from `agent_id`s it reads back. `agent_id` is the one field
/// this store hard-rejects rather than sanitises (see `sanitize_enrollment_text`'s doc comment
/// for why descriptive fields differ), so this is the single chokepoint: extend it, never add
/// per-call-site escaping.
bool agent_id_ok(const std::string& id) {
    return !id.empty() && auth::agent_id_is_audit_safe(id) &&
           id.find_first_of("\x7f,") == std::string::npos;
}

bool pending_fields_ok(const auth::PendingAgent& a) {
    return agent_id_ok(a.agent_id) &&
           text_ok(a.hostname, AuthDB::kMaxEnrollmentTextLength) &&
           text_ok(a.os, AuthDB::kMaxEnrollmentTextLength) &&
           text_ok(a.arch, AuthDB::kMaxEnrollmentTextLength) &&
           text_ok(a.agent_version, AuthDB::kMaxEnrollmentTextLength);
}

bool principal_ok(const std::string& p) {
    return !p.empty() && text_ok(p, AuthDB::kMaxEnrollmentTextLength);
}

/// Shared upsert-to-approved for `consume_and_enroll` step 2 and `ensure_enrolled`.
/// A `denied` row is NOT touched (the `WHERE` filters it out => zero rows =>
/// "denied"). Hostname/os/arch/version of an EXISTING row are deliberately not
/// refreshed (matches the pre-6.2 `ensure_enrolled`). `status_changed_at/by`
/// only move on a real transition into `approved`. Column 1 (`inserted`) is true
/// only when this statement CREATED the row (`xmax = 0` on the returned tuple; an
/// `ON CONFLICT DO UPDATE` result carries a non-zero `xmax`); a caller enforcing
/// the new-id charset reads it to refuse a creation. Both callers
/// (`consume_and_enroll` and `ensure_enrolled`) test the row count (zero rows is
/// the denied case) and read column 1 only when `enforce_new_id_charset` is set;
/// neither reads column 0.
constexpr const char* kEnrollUpsertSql =
    "INSERT INTO auth.pending_agents AS pa "
    "(agent_id, hostname, os, arch, agent_version, status, status_changed_at, status_changed_by) "
    "VALUES ($1, $2, $3, $4, $5, 'approved', now(), $6) "
    "ON CONFLICT (agent_id) DO UPDATE SET "
    "  status = 'approved', "
    "  status_changed_at = CASE WHEN pa.status = 'approved' THEN pa.status_changed_at ELSE now() END, "
    "  status_changed_by = CASE WHEN pa.status = 'approved' THEN pa.status_changed_by ELSE $6 END "
    "WHERE pa.status <> 'denied' "
    "RETURNING agent_id, (xmax = 0) AS inserted";

} // namespace

std::expected<AuthDB::CreatedEnrollmentToken, StoreError>
AuthDB::create_token(const std::string& label, int max_uses, std::chrono::seconds ttl,
                     const std::string& created_by) {
    return create_token_with_entropy(label, max_uses, ttl, created_by,
                                     [] { return auth::AuthManager::random_bytes(32); });
}

std::expected<AuthDB::CreatedEnrollmentToken, StoreError>
AuthDB::create_token_with_entropy(const std::string& label, int max_uses, std::chrono::seconds ttl,
                                  const std::string& created_by,
                                  const std::function<std::vector<std::uint8_t>()>& entropy) {
    if (max_uses < 0 || ttl.count() < 0 || ttl.count() > kMaxEnrollmentTtlSeconds ||
        !text_ok(label, kMaxEnrollmentTextLength) || !principal_ok(created_by)) {
        return std::unexpected(StoreError::InvalidInput);
    }
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);

    // token_id is 8 hex chars of the hash — ~2^32 space, so a collision is
    // reachable at fleet-tooling scale. UNIQUE makes it a 23505, and we
    // regenerate the WHOLE token (fresh entropy) rather than overwrite the
    // existing row or fail the operator's request.
    constexpr int kMaxAttempts = 8;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        const std::string raw_token = auth::AuthManager::bytes_to_hex(entropy());
        const std::string token_hash = auth::AuthManager::sha256_hex(raw_token);
        const std::string token_id = token_hash.substr(0, 8);

        pg::PgResult res = pg::exec_params(
            lease.get(),
            "INSERT INTO auth.enrollment_tokens "
            "(token_id, token_hash, label, max_uses, created_by, expires_at) "
            "VALUES ($1, $2, $3, $4::int, $5, "
            "        CASE WHEN $6::bigint = 0 THEN NULL "
            "             ELSE now() + make_interval(secs => $6::bigint) END) "
            "RETURNING token_id",
            std::vector<std::string>{token_id, token_hash, label, std::to_string(max_uses),
                                     created_by, std::to_string(ttl.count())});
        if (res.status() == PGRES_TUPLES_OK && PQntuples(res.get()) == 1) {
            // Never the raw token (nor a prefix of it): token_id only.
            spdlog::info("Enrollment token created: id={}, label='{}', max_uses={}, ttl={}s, by={}",
                         token_id, label, max_uses, ttl.count(), created_by);
            return AuthDB::CreatedEnrollmentToken{raw_token, token_id};
        }
        if (res.status() == PGRES_FATAL_ERROR && sqlstate_of(res) == "23505") {
            spdlog::warn("Enrollment token id/hash collision on create — regenerating (attempt {})",
                         attempt + 1);
            continue;
        }
        spdlog::error("create_token: insert failed");
        return std::unexpected(StoreError::QueryFailed);
    }
    spdlog::error("create_token: {} consecutive token_id collisions", kMaxAttempts);
    return std::unexpected(StoreError::QueryFailed);
}

std::expected<bool, StoreError> AuthDB::revoke_token(const std::string& token_id) {
    if (token_id.empty() || !text_ok(token_id, kMaxEnrollmentTextLength))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.enrollment_tokens SET revoked = TRUE WHERE token_id = $1 RETURNING token_id",
        std::vector<std::string>{token_id});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(StoreError::QueryFailed);
    const bool found = PQntuples(res.get()) > 0;
    if (found)
        spdlog::info("Enrollment token {} revoked", token_id);
    return found;
}

std::expected<std::vector<auth::EnrollmentToken>, StoreError> AuthDB::list_tokens() {
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "SELECT token_id, token_hash, label, max_uses, use_count, revoked, "
        "       (extract(epoch from created_at) * 1000)::bigint, "
        "       CASE WHEN expires_at IS NULL THEN NULL "
        "            ELSE (extract(epoch from expires_at) * 1000)::bigint END, "
        "       last_consumed_by_agent_id "
        "FROM auth.enrollment_tokens ORDER BY created_at DESC, id DESC",
        std::vector<std::string>{});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(StoreError::QueryFailed);

    std::vector<auth::EnrollmentToken> out;
    const int rows = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        auth::EnrollmentToken t{};
        t.token_id = col_str(res.get(), i, 0);
        t.token_hash = col_str(res.get(), i, 1);
        t.label = col_str(res.get(), i, 2);
        t.max_uses = to_int(col(res.get(), i, 3));
        t.use_count = to_int(col(res.get(), i, 4));
        t.revoked = to_bool(col(res.get(), i, 5));
        t.created_at = ms_to_tp(to_i64(col(res.get(), i, 6)));
        t.expires_at = PQgetisnull(res.get(), i, 7)
                           ? (std::chrono::system_clock::time_point::max)()
                           : ms_to_tp(to_i64(col(res.get(), i, 7)));
        t.last_consumed_by_agent_id = col_str(res.get(), i, 8);
        out.push_back(std::move(t));
    }
    return out;
}

std::expected<AuthDB::ConsumeEnrollResult, StoreError>
AuthDB::consume_and_enroll(std::string_view raw_token, const std::string& agent_id,
                           const std::string& hostname, const std::string& os,
                           const std::string& arch, const std::string& agent_version,
                           bool enforce_new_id_charset, bool require_single_use) {
    if (raw_token.empty() || raw_token.size() > auth::kMaxEnrollmentTokenLength ||
        has_embedded_nul(raw_token)) {
        return std::unexpected(StoreError::InvalidInput);
    }
    auth::PendingAgent probe;
    probe.agent_id = agent_id;
    probe.hostname = hostname;
    probe.os = os;
    probe.arch = arch;
    probe.agent_version = agent_version;
    if (!pending_fields_ok(probe))
        return std::unexpected(StoreError::InvalidInput);

    const std::string token_hash = auth::AuthManager::sha256_hex(std::string{raw_token});

    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);

    ConsumeEnrollResult result;
    // Acquired via try_acquire_for immediately above, nothing in between
    // (pg_pool.hpp with_txn_on contract) — so a `false` return below is "a held
    // connection's transaction failed or rolled back", never "no connection".
    const bool txn_ok = impl_->pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        // Step 1 — the ONLY thing that decides exactly-N: one guarded UPDATE.
        // Under READ COMMITTED a concurrent identical UPDATE blocks on this
        // row lock, then re-evaluates the WHERE against the committed row
        // (EvalPlanQual), so at most max_uses statements ever return a row.
        // Expiry is evaluated against PG's clock, in the predicate.
        pg::PgResult upd = pg::exec_params(
            conn,
            "UPDATE auth.enrollment_tokens SET use_count = use_count + 1, "
            "  last_consumed_by_agent_id = $2, last_used_at = now() "
            "WHERE token_hash = $1 AND NOT revoked "
            "  AND (expires_at IS NULL OR expires_at > now()) "
            "  AND (max_uses = 0 OR use_count < max_uses) "
            // WP01: a re-enrolment of an id that holds a live leaf accepts only a SINGLE-USE
            // token. Decided INSIDE this guarded UPDATE so a multi-use token's use_count is
            // never incremented (no consume-then-refuse burn, no rollback to get wrong).
            "  AND (NOT $3::boolean OR max_uses = 1) "
            "RETURNING token_id, max_uses, use_count",
            std::vector<std::string>{token_hash, agent_id, require_single_use ? "t" : "f"});
        if (upd.status() != PGRES_TUPLES_OK)
            return false;

        if (PQntuples(upd.get()) == 0) {
            // A miss, not an error. Classify IN THE SAME TXN (a snapshot taken
            // outside would be stale in exactly the way that mislabels a
            // just-lost race): revoked > expired > exhausted, the pre-6.2
            // precedence. Audit/metric only — the wire message stays uniform.
            result.kind = ConsumeEnrollResult::Kind::token_rejected;
            result.token_error = auth::EnrollmentTokenError::not_found;
            pg::PgResult cls = pg::exec_params(
                conn,
                "SELECT revoked, "
                "       (expires_at IS NOT NULL AND expires_at <= now()), "
                "       (max_uses <> 0 AND use_count >= max_uses), "
                "       last_consumed_by_agent_id, (max_uses <> 1) "
                "FROM auth.enrollment_tokens WHERE token_hash = $1",
                std::vector<std::string>{token_hash});
            if (cls.status() != PGRES_TUPLES_OK)
                return false;
            if (PQntuples(cls.get()) == 1) {
                if (to_bool(col(cls.get(), 0, 0)))
                    result.token_error = auth::EnrollmentTokenError::revoked;
                else if (to_bool(col(cls.get(), 0, 1)))
                    result.token_error = auth::EnrollmentTokenError::expired;
                else if (!to_bool(col(cls.get(), 0, 2)) && require_single_use &&
                         to_bool(col(cls.get(), 0, 4))) {
                    // A valid multi-use token refused only because single-use was required.
                    result.token_error = auth::EnrollmentTokenError::not_found;
                    result.not_single_use = true;
                } else {
                    // Exhausted — or (defence) the row changed between the
                    // UPDATE and this read; either way the honest label is
                    // "already consumed", never "not found".
                    result.token_error = auth::EnrollmentTokenError::already_consumed;
                    result.already_consumed_by = col_str(cls.get(), 0, 3);
                }
            }
            return true; // nothing was written; commit the no-op txn
        }

        result.claim.token_id = col_str(upd.get(), 0, 0);
        result.claim.max_uses = to_int(col(upd.get(), 0, 1));
        result.claim.use_count_after = to_int(col(upd.get(), 0, 2));
        result.claim.single_use = (result.claim.max_uses == 1);

        // Step 2 — approve the agent unless an admin denied it. Zero rows ==
        // denied; we then ROLL BACK step 1 wholesale rather than issue a
        // compensating "refund" statement (a refund could itself fail or race).
        pg::PgResult ins = pg::exec_params(
            conn, kEnrollUpsertSql,
            std::vector<std::string>{agent_id, hostname, os, arch, agent_version,
                                     "token:" + result.claim.token_id});
        if (ins.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(ins.get()) == 0) {
            result = ConsumeEnrollResult{};
            result.kind = ConsumeEnrollResult::Kind::admin_denied;
            return false; // ROLLBACK: use_count is NOT consumed by a denied agent
        }
        // Refuse a row CREATION for a bad-charset id, same rollback as a denial.
        // Only the INSERT arm is refused: an existing row (any charset) was
        // updated, which is exactly what a legacy id must keep doing.
        if (enforce_new_id_charset && to_bool(col(ins.get(), 0, 1)) &&
            !auth::is_valid_new_agent_id(agent_id)) {
            result = ConsumeEnrollResult{};
            result.kind = ConsumeEnrollResult::Kind::charset_refused;
            return false; // ROLLBACK: no row, and the token use is NOT consumed
        }
        result.kind = ConsumeEnrollResult::Kind::enrolled;
        return true;
    });

    if (!txn_ok) {
        if (result.kind == ConsumeEnrollResult::Kind::admin_denied) {
            spdlog::warn("consume_and_enroll: agent {} is admin-denied; token use rolled back",
                         agent_id);
            return result;
        }
        if (result.kind == ConsumeEnrollResult::Kind::charset_refused) {
            spdlog::warn("consume_and_enroll: new agent id outside the charset refused; "
                         "token use rolled back");
            return result;
        }
        spdlog::error("consume_and_enroll: transaction failed");
        return std::unexpected(StoreError::QueryFailed);
    }
    if (result.kind == ConsumeEnrollResult::Kind::enrolled) {
        spdlog::info("Enrollment token {} consumed by '{}' ({}/{})", result.claim.token_id,
                     agent_id, result.claim.use_count_after,
                     result.claim.max_uses == 0 ? -1 : result.claim.max_uses);
    }
    return result;
}

std::expected<std::optional<auth::PendingStatus>, StoreError>
AuthDB::pending_status(const std::string& agent_id) {
    if (!agent_id_ok(agent_id))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    pg::PgResult res = pg::exec_params(lease.get(),
                                       "SELECT status FROM auth.pending_agents WHERE agent_id = $1",
                                       std::vector<std::string>{agent_id});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(StoreError::QueryFailed);
    if (PQntuples(res.get()) == 0)
        return std::optional<auth::PendingStatus>{}; // absent
    auto st = parse_pending_status(col(res.get(), 0, 0));
    if (!st)
        return std::unexpected(StoreError::QueryFailed);
    return st;
}

std::expected<bool, StoreError> AuthDB::add_pending(const auth::PendingAgent& agent,
                                                    bool enforce_new_id_charset) {
    if (!pending_fields_ok(agent))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    // The charset check is made against the INSERT result, inside the txn, so an
    // existing row (any charset) stays the plain `false` it always was and only a
    // creation is refused. Acquired immediately above (with_txn_on contract).
    bool added = false;
    bool refused = false;
    const bool txn_ok = impl_->pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult res = pg::exec_params(
            conn,
            "INSERT INTO auth.pending_agents (agent_id, hostname, os, arch, agent_version) "
            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (agent_id) DO NOTHING RETURNING agent_id",
            std::vector<std::string>{agent.agent_id, agent.hostname, agent.os, agent.arch,
                                     agent.agent_version});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        added = PQntuples(res.get()) > 0;
        if (added && enforce_new_id_charset && !auth::is_valid_new_agent_id(agent.agent_id)) {
            refused = true;
            return false; // ROLLBACK: the row is not created
        }
        return true;
    });
    if (!txn_ok) {
        if (refused)
            return std::unexpected(StoreError::CharsetRefused);
        return std::unexpected(StoreError::QueryFailed);
    }
    if (added)
        spdlog::info("Agent {} added to pending approval queue", agent.agent_id);
    return added;
}

std::expected<bool, StoreError> AuthDB::ensure_enrolled(const auth::PendingAgent& agent,
                                                        const std::string& by,
                                                        bool enforce_new_id_charset) {
    if (!pending_fields_ok(agent) || !principal_ok(by))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    // A transaction (not a bare statement) so a refused creation can roll back.
    // Acquired immediately above (with_txn_on contract).
    bool denied = false;
    bool refused = false;
    const bool txn_ok = impl_->pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult res = pg::exec_params(
            conn, kEnrollUpsertSql,
            std::vector<std::string>{agent.agent_id, agent.hostname, agent.os, agent.arch,
                                     agent.agent_version, by});
        if (res.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(res.get()) == 0) {
            denied = true;
            return true; // nothing was written; commit the no-op txn
        }
        if (enforce_new_id_charset && to_bool(col(res.get(), 0, 1)) &&
            !auth::is_valid_new_agent_id(agent.agent_id)) {
            refused = true;
            return false; // ROLLBACK: the row is not created
        }
        return true;
    });
    if (!txn_ok) {
        if (refused)
            return std::unexpected(StoreError::CharsetRefused);
        return std::unexpected(StoreError::QueryFailed);
    }
    if (denied) {
        spdlog::warn("ensure_enrolled: agent {} is admin-denied, refusing to override",
                     agent.agent_id);
        return false;
    }
    return true;
}

std::expected<std::vector<auth::PendingAgent>, StoreError>
AuthDB::list_pending(std::optional<auth::PendingStatus> only) {
    auto lease = impl_->pool.try_acquire_for(kReadTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    const std::string sql = std::string("SELECT ") + kPendingCols +
                            " FROM auth.pending_agents "
                            "WHERE ($1::text IS NULL OR status = $1) "
                            "ORDER BY requested_at DESC, id DESC";
    std::optional<std::string> filter;
    if (only)
        filter = auth::pending_status_to_string(*only);
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(),
                                       std::vector<std::optional<std::string>>{filter});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(StoreError::QueryFailed);

    std::vector<auth::PendingAgent> out;
    const int rows = PQntuples(res.get());
    out.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i) {
        auth::PendingAgent a;
        if (!read_pending_row(res.get(), i, a))
            return std::unexpected(StoreError::QueryFailed);
        out.push_back(std::move(a));
    }
    return out;
}

namespace {
const char* to_status_sql(bool approve) { return approve ? "approved" : "denied"; }
} // namespace

namespace {
/// The single-row decision, shared by approve and deny. The UPDATE is guarded on
/// `status = 'pending'` so a stale click can never reverse an earlier decision; when it
/// matches nothing, a follow-up SELECT in the same transaction tells "no such row" from "a
/// row exists but is already decided" (the same shape as `remove_pending`).
std::expected<auth::PendingTransitionOutcome, StoreError>
transition_pending(pg::PgPool& pool, std::chrono::milliseconds timeout, bool approve,
                   const std::string& agent_id, const std::string& principal) {
    if (!agent_id_ok(agent_id) || !principal_ok(principal))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = pool.try_acquire_for(timeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);

    auth::PendingTransitionOutcome outcome = auth::PendingTransitionOutcome::not_found;
    bool query_ok = true;
    const bool committed = pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult upd = pg::exec_params(
            conn,
            "UPDATE auth.pending_agents SET status = $2, status_changed_at = now(), "
            "  status_changed_by = $3 WHERE agent_id = $1 AND status = 'pending' "
            "RETURNING agent_id",
            std::vector<std::string>{agent_id, to_status_sql(approve), principal});
        if (upd.status() != PGRES_TUPLES_OK) {
            query_ok = false;
            return false;
        }
        if (PQntuples(upd.get()) > 0) {
            outcome = auth::PendingTransitionOutcome::changed;
            return true;
        }
        pg::PgResult remaining = pg::exec_params(
            conn, "SELECT 1 FROM auth.pending_agents WHERE agent_id = $1",
            std::vector<std::string>{agent_id});
        if (remaining.status() != PGRES_TUPLES_OK) {
            query_ok = false;
            return false;
        }
        outcome = PQntuples(remaining.get()) > 0 ? auth::PendingTransitionOutcome::wrong_status
                                                  : auth::PendingTransitionOutcome::not_found;
        return true; // no row touched; still a clean, committable no-op txn
    });
    if (!committed || !query_ok)
        return std::unexpected(StoreError::QueryFailed);
    if (outcome == auth::PendingTransitionOutcome::changed)
        spdlog::info("Agent {} {} for enrollment by {}", agent_id,
                     approve ? "approved" : "denied", principal);
    return outcome;
}
} // namespace

std::expected<auth::PendingTransitionOutcome, StoreError>
AuthDB::approve_pending(const std::string& agent_id, const std::string& principal) {
    return transition_pending(impl_->pool, kWriteTimeout, true, agent_id, principal);
}

std::expected<auth::PendingTransitionOutcome, StoreError>
AuthDB::deny_pending(const std::string& agent_id, const std::string& principal) {
    return transition_pending(impl_->pool, kWriteTimeout, false, agent_id, principal);
}

namespace {
/// One statement, all currently-pending rows, RETURNING the ids — a row an admin
/// (or another replica) already moved out of `pending` is simply not in the set,
/// so the returned ids are exactly the transitions THIS call made.
std::expected<std::vector<std::string>, StoreError>
bulk_transition(pg::PgPool& pool, std::chrono::milliseconds timeout, const char* to_status,
                const std::string& principal) {
    if (!principal_ok(principal))
        return std::unexpected(StoreError::InvalidInput);
    auto lease = pool.try_acquire_for(timeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);
    pg::PgResult res = pg::exec_params(
        lease.get(),
        "UPDATE auth.pending_agents SET status = $1, status_changed_at = now(), "
        "  status_changed_by = $2 WHERE status = 'pending' RETURNING agent_id",
        std::vector<std::string>{to_status, principal});
    if (res.status() != PGRES_TUPLES_OK)
        return std::unexpected(StoreError::QueryFailed);
    std::vector<std::string> ids;
    const int rows = PQntuples(res.get());
    ids.reserve(static_cast<std::size_t>(rows));
    for (int i = 0; i < rows; ++i)
        ids.push_back(col_str(res.get(), i, 0));
    spdlog::info("Bulk {} of {} pending agent(s) by {}", to_status, ids.size(), principal);
    return ids;
}
} // namespace

std::expected<std::vector<std::string>, StoreError>
AuthDB::approve_all_pending(const std::string& principal) {
    return bulk_transition(impl_->pool, kWriteTimeout, to_status_sql(true), principal);
}

std::expected<std::vector<std::string>, StoreError>
AuthDB::deny_all_pending(const std::string& principal) {
    return bulk_transition(impl_->pool, kWriteTimeout, to_status_sql(false), principal);
}

std::expected<auth::RemovePendingOutcome, StoreError>
AuthDB::remove_pending(const std::string& agent_id) {
    if (!agent_id_ok(agent_id))
        return std::unexpected(StoreError::InvalidInput);
    // ADR-0012 bounded-acquire discipline: acquire via try_acquire_for, then
    // hand the lease straight to with_txn_on with nothing in between (its own
    // doc comment's three rules).
    auto lease = impl_->pool.try_acquire_for(kWriteTimeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);

    auth::RemovePendingOutcome outcome = auth::RemovePendingOutcome::not_found;
    bool query_ok = true;
    const bool committed = impl_->pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        // Only ever hard-delete a row that is STILL `pending` — never a row an
        // admin already denied or approved (see RemovePendingOutcome's doc
        // comment for why either reversal is dangerous).
        pg::PgResult del = pg::exec_params(
            conn,
            "DELETE FROM auth.pending_agents WHERE agent_id = $1 AND status = 'pending' "
            "RETURNING agent_id",
            std::vector<std::string>{agent_id});
        if (del.status() != PGRES_TUPLES_OK) {
            query_ok = false;
            return false;
        }
        if (PQntuples(del.get()) > 0) {
            outcome = auth::RemovePendingOutcome::removed;
            return true;
        }
        // Nothing matched the guarded delete: tell "no such row" apart from "a
        // row exists but isn't pending" for the caller's audit row.
        pg::PgResult remaining = pg::exec_params(
            conn, "SELECT 1 FROM auth.pending_agents WHERE agent_id = $1",
            std::vector<std::string>{agent_id});
        if (remaining.status() != PGRES_TUPLES_OK) {
            query_ok = false;
            return false;
        }
        outcome = PQntuples(remaining.get()) > 0 ? auth::RemovePendingOutcome::wrong_status
                                                  : auth::RemovePendingOutcome::not_found;
        return true; // no row touched; still a clean, committable no-op txn
    });
    if (!committed || !query_ok)
        return std::unexpected(StoreError::QueryFailed);
    if (outcome == auth::RemovePendingOutcome::removed)
        spdlog::info("Pending agent {} removed from enrollment queue", agent_id);
    return outcome;
}


// ── One-time legacy .cfg import (WS-6 6.2) ─────────────────────────────────────

namespace {

/// Shared skeleton of both imports: lock, marker check, `write_rows`, marker stamp.
/// `write_rows(conn, counts)` returns false on a PG error (=> whole txn rolls back).
template <typename WriteRows>
std::expected<enrollment_import::ImportDbResult, StoreError>
run_legacy_import(pg::PgPool& pool, std::chrono::milliseconds timeout, std::string_view marker_key,
                  std::string_view fingerprint, std::string_view imported_by, WriteRows&& write_rows) {
    if (marker_key.empty() || fingerprint.empty() || !text_ok(marker_key, 256) ||
        !text_ok(fingerprint, 256) || !text_ok(imported_by, 256)) {
        return std::unexpected(StoreError::InvalidInput);
    }
    auto lease = pool.try_acquire_for(timeout);
    if (!lease)
        return std::unexpected(StoreError::Unavailable);

    enrollment_import::ImportDbResult result;
    const std::string key{marker_key}, fp{fingerprint}, by{imported_by};
    const bool ok = pool.with_txn_on(std::move(lease), [&](PGconn* conn) -> bool {
        pg::PgResult lock{PQexec(conn, kEnrollmentImportLockSql)};
        if (lock.status() != PGRES_TUPLES_OK)
            return false;
        pg::PgResult marker = pg::exec_params(
            conn, "SELECT fingerprint FROM auth.import_meta WHERE key = $1",
            std::vector<std::string>{key});
        if (marker.status() != PGRES_TUPLES_OK)
            return false;
        if (PQntuples(marker.get()) > 0) {
            result.stored_fingerprint = col_str(marker.get(), 0, 0);
            result.status = (result.stored_fingerprint == fp)
                                ? enrollment_import::ImportStatus::already_imported
                                : enrollment_import::ImportStatus::fingerprint_mismatch;
            return true; // nothing written; commit the no-op txn
        }
        if (!write_rows(conn, result.counts))
            return false;
        // The marker rides in the SAME txn as the rows: rows without a marker (or a
        // marker without rows) can never persist.
        pg::PgResult stamp = pg::exec_params(
            conn,
            "INSERT INTO auth.import_meta (key, fingerprint, imported_by) VALUES ($1, $2, $3)",
            std::vector<std::string>{key, fp, by});
        if (stamp.status() != PGRES_COMMAND_OK)
            return false;
        result.status = enrollment_import::ImportStatus::imported;
        return true;
    });
    if (!ok)
        return std::unexpected(StoreError::QueryFailed);
    return result;
}

} // namespace

std::expected<enrollment_import::ImportDbResult, StoreError>
AuthDB::import_legacy_tokens(std::string_view marker_key, std::string_view fingerprint,
                             const std::vector<enrollment_import::LegacyToken>& rows,
                             std::string_view imported_by) {
    // Longer hash prefixes tried, in order, when the 8-hex id collides with a
    // DIFFERENT token (the pre-6.2 map keyed on the 32-bit id silently overwrote on
    // such a collision; here both survive).
    static constexpr std::size_t kIdLens[] = {8, 12, 16, 24, 32, 64};
    return run_legacy_import(
        impl_->pool, kWriteTimeout, marker_key, fingerprint, imported_by,
        [&](PGconn* conn, enrollment_import::ImportCounts& counts) -> bool {
            for (const auto& t : rows) {
                const std::vector<std::string> common_tail = {
                    t.token_hash,
                    t.label,
                    std::to_string(t.max_uses),
                    std::to_string(t.use_count),
                    t.revoked ? "true" : "false",
                    std::to_string(t.created_epoch),
                    std::to_string(t.expires_epoch)};
                bool placed = false, existing = false;
                std::size_t attempt = 0;
                for (const std::size_t len : kIdLens) {
                    std::vector<std::string> params;
                    params.push_back(t.token_hash.substr(0, len));
                    params.insert(params.end(), common_tail.begin(), common_tail.end());
                    // Bare `ON CONFLICT DO NOTHING` covers BOTH unique constraints
                    // (token_hash, token_id); the follow-up read below tells them apart.
                    pg::PgResult ins = pg::exec_params(
                        conn,
                        "INSERT INTO auth.enrollment_tokens (token_id, token_hash, label, "
                        "max_uses, use_count, revoked, created_by, created_at, expires_at) "
                        "VALUES ($1, $2, $3, $4::int, $5::int, $6::boolean, 'legacy-import', "
                        "  CASE WHEN $7::bigint = 0 THEN now() ELSE to_timestamp($7::bigint) END, "
                        "  CASE WHEN $8::bigint = 0 THEN NULL ELSE to_timestamp($8::bigint) END) "
                        "ON CONFLICT DO NOTHING RETURNING token_id",
                        params);
                    if (ins.status() != PGRES_TUPLES_OK)
                        return false;
                    if (PQntuples(ins.get()) > 0) {
                        placed = true;
                        break;
                    }
                    pg::PgResult present = pg::exec_params(
                        conn, "SELECT 1 FROM auth.enrollment_tokens WHERE token_hash = $1",
                        std::vector<std::string>{t.token_hash});
                    if (present.status() != PGRES_TUPLES_OK)
                        return false;
                    if (PQntuples(present.get()) > 0) {
                        existing = true; // PG already has this token: PG wins
                        break;
                    }
                    ++attempt; // the id (not the hash) collided: try a longer prefix
                }
                if (placed) {
                    ++counts.imported;
                    if (attempt > 0)
                        ++counts.id_disambiguated;
                } else if (existing) {
                    ++counts.skipped_existing;
                } else {
                    ++counts.failed; // id space exhausted (cannot happen for distinct hashes)
                }
            }
            return true;
        });
}

std::expected<enrollment_import::ImportDbResult, StoreError>
AuthDB::import_legacy_pending(std::string_view marker_key, std::string_view fingerprint,
                              const std::vector<enrollment_import::LegacyPending>& rows,
                              std::string_view imported_by) {
    return run_legacy_import(
        impl_->pool, kWriteTimeout, marker_key, fingerprint, imported_by,
        [&](PGconn* conn, enrollment_import::ImportCounts& counts) -> bool {
            for (const auto& p : rows) {
                // The single agent_id_ok/pending_fields_ok chokepoint (extend
                // it, never add per-call-site escaping) — a legacy row skipped
                // this on the normal runtime write path (PR #5107 review,
                // Minor): a comma or control byte in a pre-6.2 file's agent_id
                // would otherwise land verbatim and later corrupt/forge a
                // comma-joined bulk audit detail or a plain-string log line.
                // Folded into `failed` (no new counter for a Minor-severity,
                // effectively-unreachable-in-practice case — a hand-edited or
                // corrupted legacy file, not real agent-generated ids).
                // Only the free-text fields pending_fields_ok actually reads
                // are populated — requested_at/status are irrelevant to this
                // validation-only, never-persisted struct.
                auth::PendingAgent candidate{.agent_id = p.agent_id,
                                             .hostname = p.hostname,
                                             .os = p.os,
                                             .arch = p.arch,
                                             .agent_version = p.agent_version};
                if (!pending_fields_ok(candidate)) {
                    ++counts.failed;
                    continue;
                }
                pg::PgResult ins = pg::exec_params(
                    conn,
                    "INSERT INTO auth.pending_agents (agent_id, hostname, os, arch, "
                    "agent_version, requested_at, status, status_changed_at, status_changed_by) "
                    "VALUES ($1, $2, $3, $4, $5, "
                    "  CASE WHEN $6::bigint = 0 THEN now() ELSE to_timestamp($6::bigint) END, "
                    "  $7, now(), 'legacy-import') "
                    "ON CONFLICT (agent_id) DO NOTHING RETURNING agent_id",
                    std::vector<std::string>{p.agent_id, p.hostname, p.os, p.arch, p.agent_version,
                                             std::to_string(p.requested_epoch), p.status});
                if (ins.status() != PGRES_TUPLES_OK)
                    return false;
                if (PQntuples(ins.get()) > 0)
                    ++counts.imported;
                else
                    ++counts.skipped_existing; // PG already has this agent: PG wins
            }
            return true;
        });
}

} // namespace yuzu::server
