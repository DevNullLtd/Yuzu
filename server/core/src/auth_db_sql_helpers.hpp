#pragma once

/// @file auth_db_sql_helpers.hpp
/// Internal OWN-SCHEMA libpq helpers over `auth.users`, shared by `AuthDB`
/// (auth_db.cpp) and `RbacAdminAuthorityOwner` (rbac_admin_authority_owner.cpp).
/// The mirror of rbac_store_sql_helpers.hpp: a statement that both the store
/// and the ADR-0012 §3 cross-schema query owner must run lives here ONCE, so
/// `AuthDB::remove_user` / `AuthDB::update_role` and the owner's
/// last-Administrator-guarded `deactivate_account` / `set_local_role` cannot
/// drift into two copies of the soft-delete or of the role write. The MFA factor
/// clear (`clear_mfa_factor_in_txn`) is likewise shared by `AuthDB::mfa_disable_report`
/// and `MfaDisableOwner` (mfa_disable_owner.cpp). Not a public
/// API. Only `auth.*` SQL belongs here: cross-schema SQL (anything naming
/// `rbac_store.*`) lives in the query owner, in its own translation unit, and
/// tests/test_rbac_query_owner_seam.py fails if an `rbac_store.` literal
/// appears in any auth_db* file or in this header.
///
/// Every function runs on an already-open connection `c` and issues
/// parameterised SQL only. The `_in_txn` functions are meant for a caller that
/// holds a transaction; `AuthDB::update_role` runs `set_role_in_txn` on a
/// single autocommit lease, where the statement is simply its own transaction
/// (the name marks "does not open or close one", not "requires one").

#include "pg/pg_exec.hpp"
#include "pg/pg_raii.hpp"

#include <libpq-fe.h>

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::auth_sql {

/// THE definition of "an active local administrator account": the literal
/// `role = 'admin'` AND `is_active`. This is the durable Administrator
/// population while RBAC enforcement is OFF, and the COLUMN floor's protected
/// population in BOTH regimes (a Settings admin route gates on the session's
/// effective role, which for a local account is this column). ONE copy under
/// `server/`: `count_active_local_admin_accounts` below, the owner's survivor
/// list, and the owner's per-target membership read all embed it by name, so
/// the population a refusal protects and the population a recount counts
/// cannot drift apart. Only column names appear, so it is valid with or
/// without a table alias.
inline constexpr std::string_view kActiveLocalAdminPredicate = "role = 'admin' AND is_active";

// ── Per-(user, source) password-attempt rows (#10879) ────────────────────────
//
// RULE: every write to `auth.login_source_attempts` (reserve, refund, known-source trim,
// eviction and every clear) happens in a transaction that already holds the account's
// `auth.users` row lock. All the SQL that writes the table is in this header; a caller of
// these functions takes that lock first (FOR UPDATE, or an UPDATE of the row). Lock order:
// the users row, then source rows.

/// Forget every source of `username`: counts, locks and recognised addresses.
/// Returns whether a deleted row carried a failure or a lock, or `nullopt` on a statement
/// failure (`err` set; the caller must abort the transaction).
inline std::optional<bool> delete_source_rows_in_txn(PGconn* c, const std::string& username,
                                                     std::string& err,
                                                     const std::string& keep = {}) {
    // `keep` names one source to leave in place; empty keeps none (no stored source is empty).
    pg::PgResult r = pg::exec_params(
        c,
        "DELETE FROM auth.login_source_attempts "
        "WHERE user_id = (SELECT id FROM auth.users WHERE username = $1) AND source <> $2 "
        "RETURNING (failed_count > 0 OR locked_until IS NOT NULL)",
        std::vector<std::string>{username, keep});
    if (r.status() != PGRES_TUPLES_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    bool had = false;
    for (int i = 0; i < PQntuples(r.get()); ++i)
        had = had || PQgetvalue(r.get(), i, 0)[0] == 't';
    return had;
}

/// Zero every source's count and lock of `username`, keeping the recognised addresses.
inline bool unlock_source_rows_in_txn(PGconn* c, const std::string& username, std::string& err) {
    pg::PgResult r = pg::exec_params(
        c,
        "UPDATE auth.login_source_attempts SET failed_count = 0, locked_until = NULL "
        "WHERE user_id = (SELECT id FROM auth.users WHERE username = $1 AND is_active = TRUE)",
        std::vector<std::string>{username});
    if (r.status() != PGRES_COMMAND_OK) {
        err = PQerrorMessage(c);
        return false;
    }
    return true;
}

/// The soft-delete statement pair, moved verbatim out of `AuthDB::remove_user`:
/// deactivate the row (wiping MFA enrollment material and the OIDC
/// administrator-group fact in the same UPDATE) and delete its recovery codes. Runs inside an
/// already-open transaction on `c`. Returns whether a row was actually deactivated (`false` for an
/// unknown or already-inactive username: the UPDATE matches nothing and no recovery-code DELETE
/// runs), or `nullopt` on a statement failure (`err` set from the connection; the caller must abort
/// the transaction).
inline std::optional<bool> soft_delete_user_in_txn(PGconn* c, const std::string& username,
                                                   std::string& err) {
    // AND is_active = TRUE: re-removing an already-inactive row must be a
    // no-op (matches zero rows -> removed=false), never a spurious
    // "re-removal" success. The test/caller contract is idempotent-false,
    // not idempotent-true, on an already-soft-deleted user.
    pg::PgResult upd = pg::exec_params(
        c,
        "UPDATE auth.users SET is_active = FALSE, mfa_totp_secret = NULL, mfa_enrolled_at = NULL, "
        "mfa_disabled_at = now(), mfa_last_counter = 0, updated_at = now(), "
        "idp_admin_group = NULL, idp_admin_asserted_at = NULL "
        "WHERE username = $1 AND is_active = TRUE RETURNING id",
        std::vector<std::string>{username});
    if (upd.status() != PGRES_TUPLES_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    if (PQntuples(upd.get()) == 0)
        return false; // user not found is not a write failure
    pg::PgResult del = pg::exec_params(c, "DELETE FROM auth.mfa_recovery_codes WHERE username = $1",
                                       std::vector<std::string>{username});
    if (del.status() != PGRES_COMMAND_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    // The UPDATE above holds the users row lock (see the source-row rule below).
    if (!delete_source_rows_in_txn(c, username, err))
        return std::nullopt;
    return true;
}

/// What `clear_mfa_factor_in_txn` found under the row lock.
enum class MfaClearStatus : std::uint8_t {
    kCleared,       ///< an active row was locked and its factor columns cleared
    kNoActiveRow,   ///< no ACTIVE row by that name (unknown or inactive): nothing was cleared
    kFactorChanged, ///< an active row at another factor generation: nothing cleared, codes kept
};
struct MfaClearReport {
    MfaClearStatus status{MfaClearStatus::kNoActiveRow};
    /// The pre-image of the same row lock: whether a verified factor existed at the moment of
    /// the clear. `true` when no active row matched, so a caller deciding whether to end the
    /// account's sessions fails safe.
    bool was_enrolled{true};
};

/// The ONE MFA factor clear, moved verbatim out of `AuthDB::mfa_disable_report` so that
/// function and `MfaDisableOwner::commit` cannot drift into two copies. Runs inside an
/// already-open transaction on `c`: it locks the account's row, optionally compares the
/// admitted factor generation INSIDE that locking read (READ COMMITTED re-evaluates the
/// predicate against the row a concurrent writer committed), clears `mfa_totp_secret`,
/// `mfa_enrolled_at`, `mfa_last_counter` (stamping `mfa_disabled_at`) and deletes the account's
/// `auth.mfa_recovery_codes`. The `users_mfa_factor_gen` trigger redraws the generation on the
/// enrolment change. Two compile-time statement texts, chosen in C++: `pg::exec_params` passes
/// strings, so no SQL NULL is ever bound.
///
/// With an expected generation, zero updated rows are classified in the SAME transaction: an
/// ACTIVE row at another generation is `kFactorChanged` and the function returns BEFORE the
/// recovery-code DELETE (the caller must roll back; the committed code set is untouched);
/// anything else keeps the fail-safe `was_enrolled = true`. The recovery-code DELETE otherwise
/// runs even when no active row matched (the historical behaviour, kept byte-identical).
/// Returns `nullopt` on a statement failure (`err` set from the connection; the caller must
/// abort the transaction).
inline std::optional<MfaClearReport>
clear_mfa_factor_in_txn(PGconn* c, const std::string& username,
                        std::optional<std::int64_t> expected_factor_gen, std::string& err) {
    static constexpr const char* kClearSql =
        "WITH pre AS (SELECT id, (mfa_enrolled_at IS NOT NULL) AS was_enrolled "
        "FROM auth.users WHERE username = $1 AND is_active = TRUE FOR UPDATE) "
        "UPDATE auth.users u SET mfa_totp_secret = NULL, mfa_enrolled_at = NULL, "
        "mfa_disabled_at = now(), mfa_last_counter = 0, updated_at = now(), "
        "mfa_failed_count = 0, mfa_locked_until = NULL, mfa_last_attempt_at = NULL "
        "FROM pre WHERE u.id = pre.id RETURNING pre.was_enrolled";
    static constexpr const char* kClearAtGenSql =
        "WITH pre AS (SELECT id, (mfa_enrolled_at IS NOT NULL) AS was_enrolled "
        "FROM auth.users WHERE username = $1 AND is_active = TRUE "
        "AND mfa_factor_gen = $2::bigint FOR UPDATE) "
        "UPDATE auth.users u SET mfa_totp_secret = NULL, mfa_enrolled_at = NULL, "
        "mfa_disabled_at = now(), mfa_last_counter = 0, updated_at = now(), "
        "mfa_failed_count = 0, mfa_locked_until = NULL, mfa_last_attempt_at = NULL "
        "FROM pre WHERE u.id = pre.id RETURNING pre.was_enrolled";
    MfaClearReport report;
    std::vector<std::string> params{username};
    if (expected_factor_gen)
        params.push_back(std::to_string(*expected_factor_gen));
    pg::PgResult upd = pg::exec_params(c, expected_factor_gen ? kClearAtGenSql : kClearSql, params);
    if (upd.status() != PGRES_TUPLES_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    if (PQntuples(upd.get()) == 1) {
        const char* v = PQgetisnull(upd.get(), 0, 0) ? "" : PQgetvalue(upd.get(), 0, 0);
        report.status = MfaClearStatus::kCleared;
        report.was_enrolled = v[0] == 't' || v[0] == 'T' || v[0] == '1';
    } else if (expected_factor_gen) {
        // Zero rows with a guard engaged: an ACTIVE row at another generation is a refusal
        // (nothing cleared, the recovery codes untouched); an absent or inactive row keeps the
        // fail-safe `was_enrolled = true`.
        pg::PgResult cls = pg::exec_params(
            c, "SELECT is_active, mfa_factor_gen FROM auth.users WHERE username = $1",
            std::vector<std::string>{username});
        if (cls.status() != PGRES_TUPLES_OK) {
            err = PQerrorMessage(c);
            return std::nullopt;
        }
        if (PQntuples(cls.get()) == 1) {
            const char* active = PQgetisnull(cls.get(), 0, 0) ? "" : PQgetvalue(cls.get(), 0, 0);
            const char* gen = PQgetisnull(cls.get(), 0, 1) ? "" : PQgetvalue(cls.get(), 0, 1);
            const bool is_active = active[0] == 't' || active[0] == 'T' || active[0] == '1';
            const std::int64_t stored = gen[0] == '\0' ? 0 : std::strtoll(gen, nullptr, 10);
            if (is_active && stored != *expected_factor_gen) {
                report.status = MfaClearStatus::kFactorChanged;
                return report; // the caller rolls back before any recovery-code DELETE
            }
        }
    }
    pg::PgResult del = pg::exec_params(c, "DELETE FROM auth.mfa_recovery_codes WHERE username = $1",
                                       std::vector<std::string>{username});
    if (del.status() != PGRES_COMMAND_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    return report;
}

/// The ONE role-column write, shared by `AuthDB::update_role` and the owner's
/// guarded `set_local_role`. Sets `role` (`"admin"` or `"user"`, the literals
/// the column stores) and `updated_at` for `username` on `c`. `match_inactive`
/// false is the original `AuthDB::update_role` statement byte for byte (it
/// requires `is_active`); true drops that match so an INACTIVE row can be
/// rewritten (the owner passes true ONLY when demoting to `user`, never when
/// promoting, so an inactive account is never re-armed as an administrator by
/// a role write). Returns whether a row was written (`false` = nothing
/// matched), or `nullopt` on a statement failure (`err` set; the caller must
/// abort any transaction it holds).
inline std::optional<bool> set_role_in_txn(PGconn* c, const std::string& username,
                                           const std::string& role_literal, bool match_inactive,
                                           std::string& err) {
    const char* sql =
        match_inactive
            ? "UPDATE auth.users SET role = $1, updated_at = now() WHERE username = $2 "
              "RETURNING id"
            : "UPDATE auth.users SET role = $1, updated_at = now() WHERE username = $2 AND "
              "is_active = TRUE RETURNING id";
    pg::PgResult upd = pg::exec_params(c, sql, std::vector<std::string>{role_literal, username});
    if (upd.status() != PGRES_TUPLES_OK) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    return PQntuples(upd.get()) > 0;
}

/// Count of local accounts matching `kActiveLocalAdminPredicate`. Lock-free.
/// `nullopt` on a query error or an unexpected row count (`err` is the
/// connection's error text, empty for an unexpected row count).
inline std::optional<std::int64_t> count_active_local_admin_accounts(PGconn* c, std::string& err) {
    const std::string sql =
        "SELECT count(*) FROM auth.users WHERE " + std::string(kActiveLocalAdminPredicate);
    pg::PgResult r = pg::exec_params(c, sql.c_str(), std::vector<std::string>{});
    if (r.status() != PGRES_TUPLES_OK || PQntuples(r.get()) != 1) {
        err = PQerrorMessage(c);
        return std::nullopt;
    }
    return static_cast<std::int64_t>(std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10));
}

/// WP03 F8/F15: the ONE statement behind `AuthDB::reserve_mfa_attempt`. $1 threshold, $2 window
/// secs, $3 username. The CTE reads the PRE-update lock state under the row lock (FOR UPDATE);
/// `reserved` is `NOT pre.was_locked`, never a timestamp comparison, so it stays correct when
/// several reservations share one transaction timestamp. A live lock changes nothing. Otherwise
/// the count restarts at 1 when the last reservation is older than the window (exactly when a
/// lock set by it has expired), else increments; the lock arms (DB `now()`) when the count
/// reaches the threshold. No row (unknown/inactive user) returns zero rows.
inline constexpr const char* kReserveMfaAttemptSql =
    "WITH pre AS (SELECT id, (mfa_locked_until IS NOT NULL AND mfa_locked_until > now()) "
    "             AS was_locked FROM auth.users WHERE username = $3 AND is_active = TRUE "
    "             FOR UPDATE) "
    "UPDATE auth.users u SET "
    "mfa_failed_count = CASE WHEN pre.was_locked THEN u.mfa_failed_count "
    "    WHEN u.mfa_last_attempt_at IS NULL "
    "         OR u.mfa_last_attempt_at <= now() - make_interval(secs => $2::int) THEN 1 "
    "    ELSE u.mfa_failed_count + 1 END, "
    "mfa_last_attempt_at = CASE WHEN pre.was_locked THEN u.mfa_last_attempt_at ELSE now() END, "
    "mfa_locked_until = CASE WHEN pre.was_locked THEN u.mfa_locked_until "
    "    WHEN (CASE WHEN u.mfa_last_attempt_at IS NULL "
    "               OR u.mfa_last_attempt_at <= now() - make_interval(secs => $2::int) THEN 1 "
    "          ELSE u.mfa_failed_count + 1 END) >= $1::int "
    "    THEN now() + make_interval(secs => $2::int) ELSE NULL END "
    "FROM pre WHERE u.id = pre.id "
    "RETURNING u.mfa_failed_count, (NOT pre.was_locked) AS reserved, "
    "(u.mfa_locked_until IS NOT NULL AND u.mfa_locked_until > now()) AS locked";

/// #10879: the users row lock every password-attempt write takes first. $1 username. Zero rows:
/// no such active account (nothing is written, so an unknown name creates no source row).
inline constexpr const char* kLockUserRowSql =
    "SELECT id FROM auth.users WHERE username = $1 AND is_active = TRUE FOR UPDATE";

/// #8215 / #10879: the ONE statement behind `AuthDB::reserve_password_attempt`, run AFTER
/// `kLockUserRowSql` in the same transaction (a second statement, so its snapshot is taken
/// under the lock). $1 user id, $2 source key, $3 source threshold, $4 account threshold,
/// $5 window secs, $6 recognised-address life in days.
///
/// It reads both tiers, decides, writes both and evicts, with no branching in the client.
/// Refused (no counter or lock written): this source is locked, or the account is locked and the source is
/// not recognised. Admitted: both counters go up, and each arms its lock (DB `now()`, #3715)
/// when it reaches its threshold. Each restarts at 1 when its lock has expired. The source
/// count also restarts when its last attempt is older than the window. The account count
/// also restarts when it is 0 or its FIRST counted attempt is older than the window, so the
/// account threshold means that many within one window (a live account lock never restarts
/// and is never extended).
///
/// Eviction keeps the newest $4 unrecognised rows of the account (this source included),
/// deleting at most 64 per call. With at most 16 recognised rows (`kTrimKnownSourcesSql`) an
/// account holds at most $4 + 16 rows (after $4 is lowered, the excess drains over the next
/// attempts). Evicting a locked source is harmless: its next attempts
/// still count against the account threshold.
///
/// Every attempt, admitted or refused, also deletes this account's rows whose newest timestamp
/// (last attempt or recognition) is older than $6 days and which hold no live lock; an admitted
/// attempt clears an expired recognition on its own row. This wall-clock delete carries no
/// docs/clock-guarded-retention.md guard by decision: it reaches one account's bounded row set,
/// only while that account is being signed in to, and what it removes is throttle state. A
/// forward database clock step makes the account forget its recognised addresses.
inline constexpr const char* kReservePasswordAttemptSql =
    "WITH u AS (SELECT id, failed_login_count AS c0, locked_until AS lu0, "
    "           COALESCE(failed_login_window_started_at, last_failed_login_at) AS w0 "
    "           FROM auth.users WHERE id = $1::bigint), "
    "s AS (SELECT failed_count, last_attempt_at, locked_until, known_at "
    "      FROM auth.login_source_attempts WHERE user_id = $1::bigint AND source = $2), "
    "pre AS (SELECT u.id, u.c0, u.lu0, u.w0, COALESCE(s.failed_count, 0) AS sc0, "
    "  COALESCE(s.locked_until > now(), FALSE) AS src_locked, "
    "  COALESCE(u.lu0 > now(), FALSE) AS acct_locked, "
    "  COALESCE(s.known_at > now() - make_interval(days => $6::int), FALSE) AS known, "
    "  CASE WHEN COALESCE(u.lu0 > now(), FALSE) THEN u.c0 + 1 "
    "       WHEN u.lu0 IS NOT NULL OR u.c0 = 0 OR u.w0 IS NULL "
    "            OR u.w0 <= now() - make_interval(secs => $5::int) THEN 1 "
    "       ELSE u.c0 + 1 END AS acct_next, "
    "  CASE WHEN s.failed_count IS NULL OR COALESCE(s.locked_until <= now(), FALSE) "
    "            OR s.last_attempt_at <= now() - make_interval(secs => $5::int) THEN 1 "
    "       ELSE s.failed_count + 1 END AS src_next "
    "  FROM u LEFT JOIN s ON TRUE), "
    "d AS (SELECT pre.*, (NOT src_locked AND (NOT acct_locked OR known)) AS admitted FROM pre), "
    "uw AS (UPDATE auth.users t SET failed_login_count = d.acct_next, "
    "  last_failed_login_at = now(), "
    "  failed_login_window_started_at = CASE WHEN d.acct_next = 1 THEN now() ELSE d.w0 END, "
    "  locked_until = CASE WHEN d.acct_locked THEN d.lu0 "
    "                      WHEN d.acct_next >= $4::int "
    "                      THEN now() + make_interval(secs => $5::int) ELSE NULL END "
    "  FROM d WHERE t.id = d.id AND d.admitted), "
    "sw AS (INSERT INTO auth.login_source_attempts "
    "  (user_id, source, failed_count, last_attempt_at, locked_until) "
    "  SELECT id, $2, src_next, now(), "
    "         CASE WHEN src_next >= $3::int THEN now() + make_interval(secs => $5::int) END "
    "  FROM d WHERE admitted "
    "  ON CONFLICT (user_id, source) DO UPDATE SET failed_count = EXCLUDED.failed_count, "
    "    last_attempt_at = EXCLUDED.last_attempt_at, locked_until = EXCLUDED.locked_until, "
    "    known_at = CASE WHEN login_source_attempts.known_at > now() - make_interval(days => "
    "                    $6::int) THEN login_source_attempts.known_at END), "
    "ag AS (SELECT a.source FROM auth.login_source_attempts a, d "
    "  WHERE a.user_id = d.id AND (a.source <> $2 OR NOT d.admitted) "
    "    AND GREATEST(a.last_attempt_at, a.known_at) <= now() - make_interval(days => $6::int) "
    "    AND (a.locked_until IS NULL OR a.locked_until <= now())), "
    "ev AS (DELETE FROM auth.login_source_attempts WHERE user_id = $1::bigint AND (source IN ("
    "  SELECT source FROM ag) OR source IN ("
    "  SELECT a.source FROM auth.login_source_attempts a, d "
    "  WHERE d.admitted AND a.user_id = d.id AND a.source <> $2 "
    "    AND (a.known_at IS NULL OR a.known_at <= now() - make_interval(days => $6::int)) "
    "  ORDER BY a.last_attempt_at DESC, a.source OFFSET GREATEST($4::int - 1, 0) LIMIT 64))) "
    "SELECT CASE WHEN admitted THEN src_next ELSE sc0 END, "
    "       CASE WHEN admitted THEN acct_next ELSE c0 END, "
    "       admitted, src_locked, "
    "       (admitted AND src_next >= $3::int) AS src_armed, "
    "       (admitted AND NOT acct_locked AND acct_next >= $4::int) AS acct_armed "
    "FROM d";

/// #8215 / #10879: give back a password reservation, run after `kLockUserRowSql`. $1 user id,
/// $2 source key, $3 count, $4 source threshold, $5 account threshold. SUBTRACTS, never resets:
/// the source row loses up to $3, and the account loses ONLY what the source row lost (so one
/// source's success never forgives another source's failures through the amount; see
/// docs/auth-architecture.md for the case where the two counters restarted at different times).
/// Clamped at 0. A lock is lifted only when its count is back under its threshold. Returns
/// whether each lock still stands.
inline constexpr const char* kRefundPasswordAttemptSql =
    "WITH amt AS (SELECT COALESCE((SELECT LEAST(failed_count, $3::int) "
    "  FROM auth.login_source_attempts WHERE user_id = $1::bigint AND source = $2), 0) AS n), "
    "sw AS (UPDATE auth.login_source_attempts SET "
    "  failed_count = GREATEST(failed_count - $3::int, 0), "
    "  locked_until = CASE WHEN GREATEST(failed_count - $3::int, 0) < $4::int "
    "                      THEN NULL ELSE locked_until END "
    "  WHERE user_id = $1::bigint AND source = $2 RETURNING locked_until), "
    "uw AS (UPDATE auth.users u SET "
    "  failed_login_count = GREATEST(u.failed_login_count - amt.n, 0), "
    "  locked_until = CASE WHEN GREATEST(u.failed_login_count - amt.n, 0) < $5::int "
    "                      THEN NULL ELSE u.locked_until END, "
    "  last_failed_login_at = CASE WHEN GREATEST(u.failed_login_count - amt.n, 0) = 0 "
    "                              THEN NULL ELSE u.last_failed_login_at END "
    "  FROM amt WHERE u.id = $1::bigint RETURNING u.locked_until) "
    "SELECT COALESCE((SELECT locked_until > now() FROM sw), FALSE), "
    "       COALESCE((SELECT locked_until > now() FROM uw), FALSE)";

/// #10879: recognise a source (a completed password sign-in), run after `kLockUserRowSql`.
/// $1 user id, $2 source key.
inline constexpr const char* kMarkKnownSourceSql =
    "INSERT INTO auth.login_source_attempts (user_id, source, known_at) "
    "VALUES ($1::bigint, $2, now()) "
    "ON CONFLICT (user_id, source) DO UPDATE SET known_at = now()";

/// #10879: $1 username, $2 stored password hash. The users row lock, taken only while that
/// hash is still the account's: a waiter on a password write re-checks it and gets no row.
inline constexpr const char* kLockUserRowByHashSql =
    "SELECT id FROM auth.users WHERE username = $1 AND is_active = TRUE "
    "AND password_hash = $2 FOR UPDATE";

/// #10879: the source a self-service password change came from stays recognised, with no
/// count and no lock. $1 username, $2 source key. Run under the users row lock.
inline constexpr const char* kKeepSourceSql =
    "INSERT INTO auth.login_source_attempts (user_id, source, known_at) "
    "SELECT id, $2, now() FROM auth.users WHERE username = $1 "
    "ON CONFLICT (user_id, source) DO UPDATE SET known_at = now(), failed_count = 0, "
    "  locked_until = NULL "
    "RETURNING user_id";

/// #10879: keep the newest $2 recognised sources of account $1.
inline constexpr const char* kTrimKnownSourcesSql =
    "DELETE FROM auth.login_source_attempts WHERE user_id = $1::bigint AND source IN ("
    "  SELECT source FROM auth.login_source_attempts "
    "  WHERE user_id = $1::bigint AND known_at IS NOT NULL "
    "  ORDER BY known_at DESC, source OFFSET $2::int)";

} // namespace yuzu::server::auth_sql
