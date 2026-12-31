#pragma once

/**
 * auth_db.hpp — Postgres-backed authentication persistence for Yuzu Server
 * (ADR-0006 server substrate migration; schema `auth`).
 *
 * Born-on-Postgres (no `migrate_from_sqlite()` — the legacy `auth.db` is
 * retired by the release that ships this; server.cpp's construction helper
 * fails startup closed on `!is_open()`, same pattern as every other PG
 * store, ADR-0012 §1). Posture: AUTHORITATIVE — a runtime DB error is
 * surfaced via the typed `std::expected` channel, never papered over as a
 * quiet success/empty-result.
 *
 * Provides persistent storage for users, enrollment tokens, and pending
 * agents. Sessions are NOT persisted here (v1 status unchanged from the
 * SQLite era — see AuthManager's in-memory `sessions_` map, which is the
 * sole authoritative session store; this class carries no session surface
 * at all, dead-write mirror included, per the PG-migration cleanup).
 *
 * Security features:
 * - All SQL is parameterized via `pg::exec_params` (no string concatenation)
 * - `mfa_totp_secret` is envelope-encrypted at rest via `pg::SecretCodec`
 *   (ADR-0010) — never a plaintext BYTEA column
 * - Input validation on all user-controlled data
 * - Separate update_role() method (never touches credentials)
 */

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../../../src/secure_buffer.hpp" // DeviceCookieKey::secret
#include "yuzu/server/auth_types.hpp"     // For Role, UserEntry, PendingAgent, etc.
#include "yuzu/server/enrollment_cfg_import.hpp" // legacy-import row/result types (pure)
#include "yuzu/server/mfa_binding_check.hpp"     // MfaBindingCheck (recovery one-shots only)

namespace yuzu::server::pg {
class PgPool;
class SecretCodec;
} // namespace yuzu::server::pg

namespace yuzu::server {

/// Canonical `users.provisioning_source` values (auth.db migration v7,
/// carried unchanged into the `auth.users` Postgres schema). Every
/// read/write site MUST go through these constants rather than a raw string
/// literal — a typo in either fails the SCIM provenance guard OPEN (S-PROV-
/// CONST, consistency S2): a mismatched write would tag a fresh account with
/// an unrecognised source (never revivable by SCIM), and a mismatched read in
/// `provenance_ok` would refuse to recognise a legitimately SCIM-owned row.
inline constexpr std::string_view kProvisioningSourceScim = "scim";
inline constexpr std::string_view kProvisioningSourceLocal = "local";

// ── Error Types ──────────────────────────────────────────────────────────────

// Explicit underlying type — locks ABI/serialization width so adding new
// values can never silently widen the enum across the plugin/wire boundary.
enum class AuthDBError : std::uint8_t {
    /// The catch-all fail-closed refusal of a write path: a write (or the transaction
    /// around it) failed, its lease could not be acquired, or the path hit a
    /// condition that no more specific value names (e.g. a secret-encrypt failure, a
    /// provisional secret that vanished mid-call, an unexplained zero-row miss). A
    /// CSPRNG failure while minting a TOTP secret or recovery code is NOT this: it is
    /// `EntropyUnavailable` (#6995).
    WriteFailed,
    QueryFailed,
    UserNotFound,
    InvalidUsername,
    InvalidCredentials,
    UserAlreadyExists,
    /// Returned when an MFA-domain operation finds the user already
    /// enrolled (e.g. mfa_init_enrollment called twice). Distinct from
    /// `UserAlreadyExists` (which is a create-time conflict for the
    /// users row) so SIEM rules and call-site error handlers can
    /// distinguish "you already have MFA — disable first" from "user
    /// account already exists at creation" — both surface as 409 to
    /// the wire, but the audit-detail and operator messaging differ.
    MfaAlreadyEnrolled,
    /// ★ SECURITY: an MFA operation could not confirm the state of
    /// `mfa_totp_secret` — the row's `mfa_enrolled_at` says enrolled but the
    /// stored envelope is NULL/malformed, or `pg::SecretCodec::decrypt`
    /// failed (tamper, wrong/rotated KEK unresolvable, corrupt blob). This is
    /// a DISTINCT outcome from "not enrolled" (`MfaStatus::enrolled = false`)
    /// and from "code didn't match" (`false`) — every MFA reader that touches
    /// the secret (`mfa_status`, `mfa_verify_login_code`,
    /// `mfa_verify_enrollment`, and `mfa_init_enrollment`'s provisional-reuse
    /// arm) returns this rather than silently reporting "not enrolled" or
    /// "code invalid". A caller that collapses this into either of those
    /// would let a corrupted/undecryptable secret degrade a privileged
    /// account's second factor to effectively disabled without an operator
    /// ever being told. Callers MUST surface this distinctly (503-class —
    /// retry/alert, never "reduced security posture and proceed").
    SecretUnavailable,
    /// ★ The pool lease could not be acquired (an empty lease) — a TRANSIENT
    /// store outage (pool saturation, or the shared pool's connect-backoff
    /// breaker fast-failing every acquire for its 200ms..5s window after a
    /// connectivity hiccup), NOT a query that ran and errored. Distinct from
    /// `QueryFailed`/`WriteFailed` (a SELECT/UPDATE that executed against a live
    /// connection and came back non-`PGRES_TUPLES_OK`) so the fail-closed 503
    /// site can label its degrade metric `reason=pool_acquire_timeout` vs
    /// `reason=query_error` (#2396/#2401). It is a store-unavailable outcome —
    /// `is_store_unavailable()` returns true for it and every existing 503
    /// mapping is preserved. StoreBusy means "empty lease", period: the bounded
    /// acquire-retry (`acquire_with_retry`) is orthogonal — it just reduces how
    /// often StoreBusy is returned on the two login-decision reads
    /// (`mfa_status`/`load_mfa_row`) that can afford to wait, and there StoreBusy
    /// follows retry-exhaustion; the lockout reserve/refund acquires
    /// (`reserve_password_attempt`/`refund_password_attempt`) return it
    /// on a single un-retried acquire (retrying would hold a PBKDF2 slot and
    /// a worker through an outage — see `acquire_with_retry`).
    /// Either way it never weakens fail-closed: a genuine outage still 503s.
    /// (Other AuthDB methods outside this login set still report an acquire
    /// timeout as `QueryFailed`/`WriteFailed`; they emit no degrade metric, so
    /// the reason split does not reach them — see `is_store_unavailable`.)
    StoreBusy,
    /// #5342 Gate 8 (F2/F4): an MFA enrolment write (`mfa_init_enrollment`'s
    /// mint or `mfa_verify_enrollment`'s enrol) found the account's stored
    /// password hash no longer equals the credential anchor — the caller's
    /// proven hash (login bootstrap) or the hash read earlier in the SAME call
    /// (Settings, `std::nullopt`). The password was changed or reset after the
    /// enrolment's credential was established, or while the write waited on the
    /// credential change's row lock. A business outcome, NOT a store fault
    /// (`is_store_unavailable` is false): the caller refuses (generic 401 at
    /// login, a "sign in again" fragment in Settings), reveals nothing and
    /// spends any pending token.
    CredentialChanged,
    /// #3808: `mfa_verify_enrollment` verified a code against the provisional
    /// secret it loaded, but by the time its guarded UPDATE ran that secret was
    /// no longer the stored one. Several things do that and the classifier CANNOT
    /// tell them apart (it reads only "stored blob differs from the loaded blob"):
    /// `mfa_disable`, a disable + `mfa_init_enrollment` re-init, the stale-
    /// provisional sweep (`cleanup_provisional_mfa`, no actor, every replica),
    /// the `--mfa-reset` boot CLI, and an online KEK rewrap (`rewrap_all`, which
    /// rewrites the envelope blob in place with the plaintext UNCHANGED). Nothing
    /// was enrolled. A benign business outcome, NOT a store fault
    /// (`is_store_unavailable` is false): the caller reports "start enrollment
    /// again", never a 503 or a secret-unavailable degrade signal.
    /// CALLERS MUST NOT NAME A CAUSE in an audit row, message or doc: an auditor
    /// reading "disable" goes looking for an `mfa.disabled` row that may never
    /// have existed. Ranked BELOW `MfaAlreadyEnrolled` and `CredentialChanged` —
    /// a password reset also wipes the provisional secret, and that refusal must
    /// win.
    MfaEnrollmentCancelled,
    /// #6995 (follow-up to #4763): the CSPRNG failed while minting a TOTP secret
    /// (`mfa_init_enrollment`) or a recovery code (`mfa_verify_enrollment`,
    /// `mfa_regenerate_recovery_codes`). Fail-closed: nothing was enrolled or
    /// issued — in `mfa_init_enrollment` the draw precedes every write; in the
    /// recovery-code paths earlier statements of the same transaction ran and are
    /// rolled back, so the existing codes stand. NOT a store fault: no query
    /// failed, so a caller MUST NOT count it in `yuzu_auth_secret_unavailable_total`
    /// or `yuzu_auth_read_degrade_total` (that was the misattribution this value
    /// exists to remove) and counts it in
    /// `yuzu_secure_random_failure_total{reason="prng_failure",site="mfa_enroll"|"mfa_recovery"}`
    /// instead. It IS still `is_store_unavailable()` so every existing fail-closed
    /// 503 mapping is preserved; a caller that tests the helper first must test
    /// this value BEFORE it. Appended after `MfaEnrollmentCancelled`: the enum is a fixed-width
    /// `uint8_t`.
    EntropyUnavailable,
    /// #6079: a factor mutation (`mfa_regenerate_recovery_codes`, `mfa_disable_report`) was
    /// admitted at one factor generation and found the account at another under the `auth.users`
    /// row lock, so nothing was written. A business outcome, NOT a store fault
    /// (`is_store_unavailable` is false): the caller refuses (409) and the operator re-proves.
    /// Appended last: the enum is a fixed-width `uint8_t` and the ordinals are pinned by a test.
    FactorChanged,
    /// #8215: the password lockout reservation (or its refund) waited longer than its short
    /// `lock_timeout` for the account's `auth.users` row (SQLSTATE 55P03): a stalled holder, not
    /// an exhausted pool. `is_store_unavailable()`: the caller fails closed (503) and labels the
    /// degrade `row_lock_timeout`, never `pool_acquire_timeout`. Appended last (ordinals pinned).
    RowLockTimeout,
};

/// True iff `e` maps to the fail-closed 503 class: the AuthDB store itself being
/// unavailable (PG unreachable, pool-lease timeout, secret-decrypt failure) -- plus
/// `EntropyUnavailable`, which is NOT a store outage (see below) -- rather than a
/// genuine business-logic outcome (bad credentials, not found, etc.). Every
/// MFA/auth call site that needs to distinguish "the store is down — 503,
/// retry" from "the request was legitimately rejected" MUST route through
/// this helper rather than inlining its own `==` chain — `WriteFailed` is
/// included because the MFA write-lease acquire (login-code consume,
/// recovery-code consume, enrollment init/verify) surfaces a PG lease-acquire
/// outage as `WriteFailed`, and a caller that only checked
/// `SecretUnavailable`/`QueryFailed` would let that outage fall through to a
/// wrong-code 401 (burning a lockout attempt) or an unhandled 500 instead of
/// the intended fail-closed 503.
///
/// `EntropyUnavailable` (#6995) is included so its fail-closed 503 mapping is
/// unchanged, but it is NOT a store outage. A site that COUNTS store outages must
/// use `is_store_fault()` below (or test `is_entropy_failure()` first) and count the
/// entropy case in `yuzu_secure_random_failure_total` instead; copying the old
/// "is_store_unavailable -> count yuzu_auth_secret_unavailable_total" idiom onto a
/// caller of `mfa_init_enrollment` / `mfa_verify_enrollment` /
/// `mfa_regenerate_recovery_codes` silently re-creates the misattribution.
[[nodiscard]] inline bool is_store_unavailable(AuthDBError e) noexcept {
    return e == AuthDBError::SecretUnavailable || e == AuthDBError::QueryFailed ||
           e == AuthDBError::WriteFailed || e == AuthDBError::StoreBusy ||
           e == AuthDBError::RowLockTimeout || e == AuthDBError::EntropyUnavailable;
}

/// True iff `e` is the CSPRNG failing while minting an MFA secret or recovery code
/// (#6995). Test this FIRST at any site that attributes a fail-closed refusal to a
/// metric: entropy goes to `yuzu_secure_random_failure_total`, never to a
/// store-outage counter.
[[nodiscard]] inline bool is_entropy_failure(AuthDBError e) noexcept {
    return e == AuthDBError::EntropyUnavailable;
}

/// True iff `e` is a genuine store fault: `is_store_unavailable()` minus the entropy
/// case. This is the predicate for "count it as a store outage" (#6995).
[[nodiscard]] inline bool is_store_fault(AuthDBError e) noexcept {
    return is_store_unavailable(e) && !is_entropy_failure(e);
}

namespace detail {
/// #3808: the ONE precedence ladder for `mfa_verify_enrollment`'s guarded-UPDATE
/// 0-row branch, over the four facts the classify SELECT reads in a single
/// statement. Pure so every combination is unit-testable without a database.
/// A TEST SEAM, exposed here only so the unit test can call it: not for callers
/// outside `auth_db.cpp` (the only production caller) and its tests.
///   1. inactive/deleted row            -> WriteFailed (fail-closed 503, unchanged)
///   2. already enrolled                -> MfaAlreadyEnrolled (a concurrent verify won)
///   3. password hash moved             -> CredentialChanged (MUST outrank 4: a
///                                          password reset also wipes the secret)
///   4. stored secret != loaded secret  -> MfaEnrollmentCancelled (benign cancel)
///   5. nothing explains the miss       -> WriteFailed (fail-closed, never a silent success)
[[nodiscard]] constexpr AuthDBError classify_enroll_verify_miss(bool active, bool enrolled,
                                                                 bool credential_changed,
                                                                 bool secret_differs) noexcept {
    if (!active)
        return AuthDBError::WriteFailed;
    if (enrolled)
        return AuthDBError::MfaAlreadyEnrolled;
    if (credential_changed)
        return AuthDBError::CredentialChanged;
    if (secret_differs)
        return AuthDBError::MfaEnrollmentCancelled;
    return AuthDBError::WriteFailed;
}
} // namespace detail

/// `list_users_including_inactive()` row — same fields as `auth::UserEntry`
/// plus the `is_active` flag `list_users()` deliberately filters out. A NEW
/// type rather than extending `auth::UserEntry` itself: that struct is a
/// broadly-shared read contract (session/login paths never care about
/// disabled accounts), so adding a field there would be a cross-cutting
/// change out of scope for the one caller (periodic access reviews, CC6.2)
/// that needs to see disabled-but-still-granted users.
struct UserWithStatus {
    std::string username;
    auth::Role role;
    std::string identity_source{"local"};
    bool is_active{true};
};

// ── AuthDB Class ─────────────────────────────────────────────────────────────

class AuthDB {
public:
    /// Construct against the shared server `PgPool` + the shared
    /// `pg::SecretCodec` (ADR-0010) — the ctor never calls
    /// `secret_codec.init()` itself. Runs the `auth` schema migration on a
    /// pinned (unbounded, construction-only) lease and registers
    /// `mfa_totp_secret` as a secret column; the CALLER (server.cpp /
    /// main.cpp's bootstrap) runs `secret_codec.init()` AFTER this
    /// constructor returns, not before — `init()` validates every registered
    /// secret column exists, so it must run once this ctor has both migrated
    /// `auth.users` and registered the column, never ahead of it (authdb
    /// MEDIUM, governance hardening round — register-then-init, not
    /// init-then-register). `is_ready()`/
    /// `is_open()` reflects construction success (fail-CLOSED per ADR-0012
    /// §1 — a reachable database whose schema can't migrate, or a lease that
    /// can't be acquired, leaves the store closed; server.cpp's construction
    /// helper turns that into a fatal startup error, never a silent
    /// degraded-serve).
    explicit AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec);

    /// Construct with an explicit background-reaper cadence (the reaper now
    /// sweeps ONLY stale provisional MFA enrollments — session expiry reaping
    /// is gone along with the session surface, see the file header note).
    /// `cleanup_interval_secs` ≤ 0 disables the background reaper entirely —
    /// used by unit tests that construct + destruct many AuthDB instances
    /// back-to-back (see PR #1199 for the historical macOS-arm64 rationale;
    /// still applicable to any tight construct/destruct loop). Production
    /// callers use the two-argument overload and inherit the 60-second
    /// default.
    AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec, int cleanup_interval_secs);

    /// As above, with an explicit treatment of the MFA factor-generation trigger check (#6079).
    /// `MfaBindingCheck::kEnforce` is what the two overloads above do. `kBypassForRecovery` is
    /// for the host-CLI recovery one-shots ONLY (`--mfa-reset`, `--break-glass-arm`): the store
    /// opens even when the trigger is not provably in force, logs a WARN naming the state found,
    /// and `mfa_binding_enforced()` / `MfaStatus::binding_enforced` read false for the life of the
    /// instance. The serving binary never passes it.
    AuthDB(pg::PgPool& pool, pg::SecretCodec& secret_codec, int cleanup_interval_secs,
           MfaBindingCheck binding_check);

    ~AuthDB();

    /// Signal the background provisional-MFA reaper to stop, WITHOUT joining.
    /// Idempotent and thread-safe; the join still happens in the destructor.
    /// `ServerImpl::stop()` calls this early — alongside the other pool-leasing
    /// background threads it stops up front — so the reaper has the whole
    /// teardown window to wind down (it checks the stop flag each 1s), making
    /// the later `auth_db_.reset()` join near-instant instead of potentially
    /// waiting out an in-flight cleanup UPDATE (which is itself bounded by the
    /// pool's statement_timeout/lock_timeout, but need not be waited on inline).
    void request_stop() noexcept;

    // Non-copyable, non-movable
    AuthDB(const AuthDB&) = delete;
    AuthDB& operator=(const AuthDB&) = delete;
    AuthDB(AuthDB&&) = delete;
    AuthDB& operator=(AuthDB&&) = delete;

    /// True iff construction succeeded (schema migrated, secret column
    /// registered) — wired into `/readyz` so an operator can detect a
    /// half-migrated `auth` schema without scraping spdlog. Lock-free.
    bool is_ready() const noexcept;

    /// Alias for `is_ready()` — the naming convention every other born-on-PG
    /// store (`ApiTokenStore`, `EnginePrincipalStore`, ...) uses. Kept as a
    /// distinct name (not a rename) because `AuthManager::is_auth_db_ok()`
    /// already calls `is_ready()`; both names reflect the identical
    /// construction-success flag.
    bool is_open() const noexcept;

    // ── User Operations ──────────────────────────────────────────────────

    /// Create a user. Username is validated (alphanumeric + ._- only, 1-64
    /// chars); `password_hash` and `salt_hex` are required.
    ///
    /// INSERT-ONLY despite the name: the statement is `INSERT ... ON CONFLICT
    /// (username) DO NOTHING`, so an EXISTING row is never touched — not its
    /// password, not its role — and the call returns `UserAlreadyExists`.
    /// (Never DO UPDATE: that reopens the TOCTOU where two concurrent creates
    /// both pass a `user_exists()` check and one silently overwrites the
    /// other's credentials.) Role changes go through `update_role()`;
    /// password changes go through `CredentialChangeOwner`
    /// (credential_change_owner.hpp, #5342) — the ONLY writer of an existing
    /// row's `password_hash`; this store has no credential-write method.
    std::expected<void, AuthDBError> upsert_user(
        const std::string& username,
        const std::string& password_hash,
        const std::string& salt_hex,
        auth::Role role
    );

    /// Seed the very first (admin) user, atomically, iff the `users` table
    /// is genuinely empty — the born-on-PG replacement for the config-file/
    /// first-boot admin bootstrap. **Production seeding calls
    /// `RbacStore::provision_first_admin` instead** — `main.cpp`'s
    /// fresh-start block atomically inserts this same account plus its
    /// Administrator RBAC grant via that method, and no longer calls THIS
    /// function at all (a redundant second no-op call was removed;
    /// governance round, 2026-09-28). This function stays exported for its
    /// own unit tests and as an available primitive should a genuine
    /// "seed the first admin, no grant" need ever arise elsewhere — but it
    /// has no production caller today. Do NOT add a new fresh-start-seeding
    /// call site here — the grant-less account it would create is the exact
    /// stranded-account hazard `provision_first_admin` exists to close.
    /// `INSERT ... SELECT ... WHERE NOT EXISTS`
    /// alone is NOT race-free under READ COMMITTED (two concurrent server
    /// instances racing first boot can both see zero rows and both insert);
    /// the statement runs inside a transaction guarded by a
    /// `pg_advisory_xact_lock`, so the two processes serialize and the loser
    /// re-evaluates `WHERE NOT EXISTS` against the winner's already-committed
    /// row and correctly no-ops (governance hardening round, unhappy F2).
    ///   * `true`  — the table was empty; `username` is now the sole row,
    ///     role='admin'.
    ///   * `false` — the table already had ≥1 row; no-op, no write.
    ///   * `unexpected(msg)` — fail-CLOSED: the lease/query/write failed, or
    ///     `username` is not a valid local username. The caller MUST treat
    ///     this as "cannot determine/seed" — never as "already seeded".
    std::expected<bool, AuthDBError> seed_admin_if_empty(const std::string& username,
                                                          const std::string& password_hash,
                                                          const std::string& salt_hex);

    /// Auto-provision (or refresh) a durable row for an SSO-authenticated
    /// principal (#1852). The gate is `is_valid_principal` — a SUPERSET of
    /// `is_valid_username`: it accepts EITHER a strict local username OR a
    /// `"oidc:"`/`"saml:"`/`"ad:"`-reserved-prefixed identity; it does NOT
    /// require the reserved prefix (a bare local-shaped string is also
    /// accepted — rejected only when neither shape matches, InvalidUsername).
    /// `source` is NOT validated against `{oidc,saml,ad}` — it is written
    /// verbatim into `identity_source`, so a caller can construct a row
    /// with any `identity_source` string (a security test deliberately does
    /// this, passing `source="local"`, to build a legacy-shaped attack row
    /// for the elevate handler's source-scope guard — see
    /// `docs/security-reviews/sso-durable-identity-2026-07-03.md`).
    /// TODO(#1915): tighten this seam to enforce a reserved prefix
    /// on `principal` and `source ∈ {oidc,saml,ad}` — the intended callers
    /// are the OIDC callback (`"oidc"`) and the SAML callback (`"saml"`), and the RBAC
    /// administration containment reads the exact string `'saml'`, so today's looseness is
    /// latent, not actively exploitable, but it is a landmine for any future
    /// caller.
    /// On first login this INSERTs a row with `password_hash`/`salt_hex` = ''
    /// (never resolvable on the local login path — see file header note),
    /// `role='user'`, `elevation_eligible=false`. On every subsequent login the `ON CONFLICT`
    /// arm refreshes ONLY `display_name`/`last_seen_at` (which never moves back), plus the two
    /// administrator-group columns below. It deliberately does NOT touch `role` or
    /// `elevation_eligible`, so an admin's standing role grant and JIT-elevation eligibility for
    /// this principal survive re-login. Call from the OIDC callback AFTER minting the session
    /// (independent DB I/O, not under AuthManager's `mu_`); a failed write is returned to the
    /// caller, and the OIDC callback refuses the sign-in on it (see
    /// `AuthManager::provision_sso_identity`). An embedded NUL in `iss`, `sub`, `principal` or
    /// `idp_admin_group` is refused
    /// (`WriteFailed`); one in `display_name` (an IdP-controlled label) is dropped before the
    /// write. The write is one short transaction, serialised per principal, whose every lock
    /// wait (the per-principal advisory lock, then the `auth.users` row) is at most
    /// `kWriteTimeout` (2 s); a lock-wait expiry is `WriteFailed` like any other failure.
    ///
    /// `idp_admin_group` is the administrator-group fact of THIS sign-in, written in both arms
    /// with the same statement: the group id the sign-in resolved admin through, or empty when
    /// it resolved `user` for any reason. Non-empty stores `idp_admin_group` and
    /// `idp_admin_asserted_at = now()` (the database clock); empty stores NULL in both columns,
    /// so a later non-admin sign-in clears an earlier assertion. Two exceptions in the
    /// `ON CONFLICT` arm: an inactive row holds no fact (both columns NULL), and an asserting
    /// sign-in whose transaction began before the one that last wrote the row keeps the newer
    /// fact. A clearing sign-in always clears.
    /// The other writers are `clear_sso_admin_fact` and the soft delete, which clears both columns
    /// (`auth_sql::soft_delete_user_in_txn`). The default is empty ("not attested"), the safe
    /// direction for a caller that has no admin decision to record.
    ///
    /// Returns the recorded group before and after this write.
    std::expected<auth::SsoAdminFactChange, AuthDBError>
    upsert_sso_identity(const std::string& principal, const std::string& iss,
                        const std::string& sub, const std::string& display_name,
                        const std::string& source, const std::string& idp_admin_group = {});

    /// Remove the administrator-group record of an existing `oidc` row (#5182), for a sign-in
    /// that resolved `user` and may be refused before `upsert_sso_identity` runs. Creates no
    /// row and writes nothing when none is recorded. Takes the same per-principal lock as the
    /// upsert and moves `last_seen_at` on, so an earlier-started assertion cannot restore the
    /// record. Returns the recorded group before and after.
    std::expected<auth::SsoAdminFactChange, AuthDBError>
    clear_sso_admin_fact(const std::string& principal);

    /// Get a user by username. Returns UserEntry on success.
    std::expected<auth::UserEntry, AuthDBError> get_user(const std::string& username);

    /// List all active users.
    std::expected<std::vector<auth::UserEntry>, AuthDBError> list_users();

    /// List EVERY user row (active AND disabled), each carrying its
    /// `is_active` flag. Mirrors `list_users()`'s query with no `WHERE
    /// is_active` filter — deliberately does NOT modify or replace
    /// `list_users()` (other callers depend on its active-only contract).
    /// The sole intended caller is the periodic access review builder
    /// (`access_review_model.cpp`): a disabled user still holding a grant is
    /// materially different CC6.2 evidence than an "orphan" grant with no
    /// matching roster row at all, so the reviewer needs the full roster,
    /// not just the active slice.
    std::expected<std::vector<UserWithStatus>, AuthDBError> list_users_including_inactive();

    /// Read-only prefix scan over `users.username` (active AND soft-deleted)
    /// — backs the T8 startup collision-scan preflight (auth-engine-
    /// principals design decision log #3). `prefix` must be a code-
    /// controlled literal (e.g. `"engine:"`) — see the `.cpp` for the
    /// LIKE-metacharacter fail-closed guard. Returns nullopt on a scan error
    /// (lease/query failure) so the collision-scan preflight can fail CLOSED
    /// — an empty vector means a genuinely-completed scan with no collision,
    /// never a failed scan (symmetric with `RbacStore::find_local_groups_
    /// with_prefix`; governance G3 residual).
    std::optional<std::vector<std::string>> find_reserved_prefix_users(const std::string& prefix);

    /// Stamp `users.last_login_at = now()` for the named user. Called by
    /// AuthManager after every successful local / recovery-code login (the
    /// MFA-verified login path stamps it as part of the same UPDATE that
    /// advances mfa_last_counter, so this method is only needed for the
    /// no-MFA and OIDC paths). SOC 2 CC7.2 — without it, `last_login_at`
    /// reports stale data on dashboards and access reviews. Best-effort;
    /// failure is logged but not surfaced to the caller (session creation
    /// has already succeeded at the call site).
    void touch_last_login(const std::string& username);

    /// UNGUARDED fixture primitive: production must use AuthManager::remove_user_checked (#4966).
    /// This writes the soft delete WITHOUT the last-Administrator guard.
    /// tests/test_rbac_query_owner_seam.py scans server/core/src and server/core/include for calls
    /// through a receiver whose name contains `db` (or a `(*...)` dereference) outside auth_db.cpp;
    /// it is a textual tripwire for those spellings, not a proof that no other path reaches this
    /// method.
    ///
    /// Soft-delete a user (sets is_active = false), clears MFA enrollment
    /// state (SOC 2 CC6.8 credential revocation on termination). Does NOT
    /// touch sessions (no session surface on this class — see file header;
    /// AuthManager wipes its own in-memory `sessions_` map for this
    /// username). `AuthDB::remove_user` itself never bumps the session write-generation; only
    /// `RbacAdminAuthorityOwner::deactivate_account` (the production soft delete, no production
    /// caller of this method) does, in its own transaction and only when a SessionStore is
    /// wired (`SessionGenerationMode::kBumpSessionGeneration`).
    std::expected<bool, AuthDBError> remove_user(const std::string& username);

    /// Check if a user exists (active only).
    std::expected<bool, AuthDBError> user_exists(const std::string& username);

    /// UNGUARDED fixture primitive: production must use AuthManager::update_role_checked (#4966).
    /// This writes the role column WITHOUT the last-Administrator guard; the same seam test scans
    /// for calls through those receiver spellings (a textual tripwire, not a proof).
    ///
    /// Change a user's role. ONLY updates the role column — never touches
    /// password_hash or salt_hex. This is critical for security: role changes
    /// must never overwrite credentials (C1 fix, Red Team finding).
    std::expected<void, AuthDBError> update_role(
        const std::string& username,
        auth::Role new_role
    );

    /// Row-locked role + credential re-check (#4107, extended by #5274):
    /// `SELECT role, password_hash FROM auth.users WHERE username = $1 AND
    /// is_active FOR UPDATE`, same technique
    /// `mfa_verify_login_code` already uses to close ITS OWN replay race.
    /// Serializes against ANY concurrent `update_role()` write to this row:
    /// if one is already committed, this call's SELECT sees it directly; if
    /// one is mid-flight (issued, not yet committed), this call's SELECT FOR
    /// UPDATE blocks until it commits, then reads the fresh row (standard
    /// Postgres row-lock semantics — a plain `UPDATE` already takes an
    /// equivalent row lock for its own transaction's duration, so the writer
    /// side needs no changes). Either way, the value handed to
    /// `under_row_lock` is never a value some OTHER writer's already-
    /// in-flight commit could invalidate a moment later.
    ///
    /// `reactivate_user()` is asymmetric (authdb Gate 8 finding), because its
    /// `UPDATE` deliberately carries no `is_active` filter (it's the only
    /// writer allowed to flip a row from inactive back to active) while THIS
    /// SELECT is filtered to `is_active = TRUE`. So: if the row is active
    /// when this call runs, it genuinely serializes against a concurrent
    /// `reactivate_user()` exactly like `update_role()` (either blocks
    /// behind that UPDATE's in-flight lock, or that UPDATE blocks behind
    /// this one). But if the row's last-COMMITTED state is already inactive,
    /// this SELECT's `is_active = TRUE` qualifier excludes it under its own
    /// READ COMMITTED snapshot — zero rows, `UserNotFound`, immediately, with
    /// nothing to wait on. That holds regardless of whether a
    /// `reactivate_user()` happens to be concurrently uncommitted at that
    /// exact instant (authdb Gate 8 correction: an earlier draft attributed
    /// this to "no writer in flight," which isn't the actual discriminator —
    /// READ COMMITTED never sees another transaction's uncommitted write in
    /// the first place, so the row's last-committed value is what decides
    /// this, not in-flight timing). That's not a missed serialization, it's
    /// the correct fail-closed answer (a recheck on an inactive account
    /// should deny), but it means this call never blocks a *fresh*
    /// `reactivate_user()` call starting against an already-inactive row —
    /// there is no lock to contend for at that point.
    ///
    /// #5274: `under_row_lock` also receives the row's CURRENT
    /// `password_hash`, read under the same lock, so the credential check can
    /// deny when the hash it just verified the password against is no longer
    /// the stored one (a credential change committed between the caller's read
    /// and this lock — a password change racing a login). The credential
    /// change (`CredentialChangeOwner`, #5342) holds the same row lock for its
    /// whole transaction, so the hash seen here is never one another writer's
    /// in-flight commit can invalidate a moment later — and a caller that
    /// arrives while that transaction holds the lock WAITS for its commit
    /// (bounded by this call's txn-scoped `lock_timeout`) and then reads the
    /// new hash. `AuthManager::post_mint_role_recheck` relies on exactly that
    /// wait (#5342 Gate 8, M1).
    ///
    /// `under_row_lock` runs WHILE the row lock is held, immediately before
    /// this call commits (releasing the lock) — use it to update
    /// AuthManager's in-process cache under `mu_` before the lock is
    /// released, so nothing else can commit a role change to this row while
    /// the cache write is happening. Do NOT do any additional DB I/O inside
    /// the callback (same rule `with_txn_on`'s doc states for its own
    /// callers) — only fast, local, in-process work.
    ///
    /// This closes the SAME-PROCESS divergence residual (#4107) that an
    /// in-memory-only version counter could only detect after the fact, not
    /// prevent — but it does NOT close the separate, narrower "check-then-
    /// mint" gap between this call returning and the caller actually minting
    /// a session (`persist_new_session`): that gap is inherent to any
    /// recheck that isn't ITSELF serialized all the way through session
    /// creation, which this is not (external adversarial review, fjarvis,
    /// PR #4076 — "an inherent check-then-mint gap no non-serialized recheck
    /// can close").
    ///
    /// Returns `UserNotFound` (callback not invoked) if the account is not
    /// active — mirrors `get_user()`'s filter, including for a
    /// `remove_user()` that lands first (its soft-delete UPDATE sets
    /// `is_active = FALSE`, participating in the SAME row-lock protocol, so
    /// this SELECT's `WHERE ... AND is_active` correctly sees zero rows once
    /// a concurrent removal has committed, or blocks until one in flight
    /// does). `InvalidUsername` / `QueryFailed` on the usual input/store
    /// failures, callback not invoked either way.
    ///
    /// #6079: `under_row_lock` also receives the account's `mfa_factor_gen` read under the same
    /// row lock, so a mint can deny when the factor it verified against has since been replaced.
    std::expected<void, AuthDBError>
    recheck_role_locked(const std::string& username,
                        const std::function<void(auth::Role, const std::string& password_hash,
                                                 std::int64_t factor_gen)>& under_row_lock);

    /// Set/clear the per-user JIT-elevation eligibility flag (SOC 2 CC6.3/CC6.6):
    /// who may activate a time-boxed admin elevation via POST /api/v1/elevate,
    /// distinct from holding standing admin. Admin-managed. Single
    /// UPDATE ... RETURNING (RETURNING is the mutate-and-return idiom on this
    /// store — never `sqlite3_changes()`-equivalent row-count polling).
    /// UserNotFound when no active row matched, InvalidUsername for malformed
    /// input. Never touches credentials or role.
    std::expected<void, AuthDBError> set_elevation_eligible(const std::string& username,
                                                            bool eligible);

    /// Read the per-user JIT-elevation eligibility flag. Returns false for an
    /// absent/inactive user (fail-closed — not eligible). InvalidUsername for
    /// malformed input.
    std::expected<bool, AuthDBError> is_elevation_eligible(const std::string& username);

    /// Set the provenance marker for a user (SCIM v2 provisioning, slice 1 —
    /// storage layer only). Distinct from `identity_source` (v6, how a user
    /// authenticates): this is the security seam that lets a future SCIM
    /// deprovisioning path refuse to deactivate/delete a user it did not
    /// create. `source` is caller-supplied ("local" | "scim") — this
    /// storage-layer accessor does not itself enforce the enum; the SCIM
    /// route layer is the trusted caller. Single UPDATE ... RETURNING.
    /// UserNotFound when no active row matched, InvalidUsername for malformed
    /// input. Never touches credentials or role.
    std::expected<void, AuthDBError> set_provisioning_source(const std::string& username,
                                                              const std::string& source);

    /// Read the provenance marker for a user. UNLIKE most accessors on this
    /// class, this deliberately reads REGARDLESS of `is_active` (soft-deleted
    /// rows included) — the SCIM provenance guard must be able to approve a
    /// PATCH/PUT active=true reactivation while the row is still inactive,
    /// i.e. exactly the moment before `reactivate_user` flips it back.
    /// UserNotFound only when no row (active or not) matched; InvalidUsername
    /// for malformed input.
    std::expected<std::string, AuthDBError>
    get_provisioning_source(const std::string& username);

    /// Read a user's role column REGARDLESS of `is_active` (soft-deleted rows included). SCIM's
    /// revive path (#4966) reads the tombstone's role BEFORE `reactivate_user`, so an
    /// out-of-band-elevated account is refused without ever being made active again. UserNotFound
    /// only when no row (active or not) matched; InvalidUsername for malformed input; QueryFailed
    /// on a lease/query failure (callers fail closed).
    std::expected<auth::Role, AuthDBError> get_role_including_inactive(const std::string& username);

    /// Set the `identity_source` marker (auth.db migration v6, carried
    /// unchanged into `auth.users`) directly — distinct from
    /// `set_provisioning_source` (WHO manages the account's lifecycle) —
    /// this is HOW the account authenticates, the same column
    /// `upsert_sso_identity` writes for OIDC rows and the Settings user list
    /// reads to render the "SSO" badge (S-IDENTITY-SRC). SCIM provisioning is
    /// its own login surface (IdP-driven, no local password usable — see
    /// `scim_routes.cpp`), so it gets its own value rather than being rendered
    /// as `'local'`-login-capable. `source` is caller-supplied; this storage-
    /// layer accessor does not itself enforce an enum. Single UPDATE ...
    /// RETURNING. UserNotFound when no active row matched, InvalidUsername
    /// for malformed input. Never touches credentials, role, or
    /// provisioning_source.
    std::expected<void, AuthDBError> set_identity_source(const std::string& username,
                                                          const std::string& source);

    /// Reactivate a soft-deleted (`is_active = false`) user row — the SCIM v2
    /// PATCH/PUT `active: true` (un-suspend) path, and the only writer of
    /// `is_active = true` on an EXISTING row (every other UPDATE in this
    /// file filters `WHERE ... AND is_active = TRUE`, and `upsert_user` is
    /// INSERT ... ON CONFLICT DO NOTHING — neither can revive a soft-deleted
    /// row).
    ///
    /// Semantics (deliberate, do not "improve" without a fresh security
    /// review): clears `failed_login_count` / `last_failed_login_at` /
    /// `locked_until` and deletes the account's source-address rows — a returning user must not inherit a stale lockout
    /// from before they were deprovisioned. Does NOT touch
    /// `mfa_totp_secret` / MFA enrollment state — `remove_user` wiped that
    /// deliberately on deactivation (see its header comment) and this does
    /// NOT restore it; the user re-enrolls per the configured MFA
    /// enforcement mode. Does NOT touch `provisioning_source` or `role` —
    /// both stay whatever they were before deactivation.
    ///
    /// UserNotFound when no row (active OR inactive) matched `username`,
    /// InvalidUsername for malformed input. Reactivating an ALREADY-active
    /// user is a harmless no-op (still returns success).
    std::expected<void, AuthDBError> reactivate_user(const std::string& username);

    /// Reap provisional MFA enrollment rows (init'd but never verified)
    /// older than `older_than`. Clears `mfa_totp_secret` to NULL on any
    /// row whose `mfa_enrolled_at IS NULL` AND `updated_at` is older
    /// than the cutoff. Returns the count of rows cleared. SOC 2 CC6.6 —
    /// dangling provisional secrets are usable until verified, and a
    /// stale provisional row that survives indefinitely is a CC6.6
    /// finding. Called on the background-reaper cadence (constructor's
    /// `cleanup_interval_secs`).
    std::expected<int, AuthDBError>
    cleanup_provisional_mfa(std::chrono::seconds older_than = std::chrono::hours(1));

    // ── Account-lockout Operations ───────────────────────────────────────
    //
    // SOC 2 CC6.3 — brute-force / credential-stuffing protection on the
    // local-password login path, in two tiers (#10879): per (account, source address) in
    // `auth.login_source_attempts`, and per account in `auth.users` (failed_login_count,
    // last_failed_login_at, locked_until). See docs/auth-architecture.md "Account lockout". A
    // non-existent username has no row in either, so spraying random usernames cannot grow
    // storage and cannot lock a non-existent account. Policy (thresholds + window) is owned by
    // the caller (ServerConfig) and passed in, so AuthDB stays policy-free. Locks are temporary
    // (locked_until is a future timestamp), evaluated in SQL against the database clock.

    struct LockoutStatus {
        bool locked{false};       // locked_until is set AND still in the future
        int failed_count{0};      // stored account counter (may belong to a past window)
        std::string locked_until; // UTC timestamp text, or "" when unlocked
        /// The sources locked for this account now (`lockout_status` only; #10879).
        std::vector<std::string> locked_sources;
    };

    struct LockoutRecord {
        int failed_count{0};      // counter value AFTER this failure
        bool locked{false};       // account is locked after this failure
        bool just_locked{false};  // this failure is the one that crossed the threshold
        std::string locked_until; // UTC timestamp text, or "" when not locked
    };

    /// TEST-ONLY / admin seams: `lockout_status`, `record_failed_login` and `clear_failed_logins`
    /// have NO login-route caller (pinned by tests/test_mfa_budget_wiring_lexical.py). Never call
    /// one from a login route: `reserve_password_attempt` is the ONLY login-path counter, and a
    /// read-then-write here would re-open the check-then-act race it closed.
    ///
    /// Read-only lockout pre-check. Returns a zero-initialised LockoutStatus
    /// (locked=false) when the user row is absent — callers treat "no such
    /// user" as "not locked" so the bad-username path is indistinguishable
    /// from the bad-password path (anti-enumeration). Returns InvalidUsername
    /// for malformed input.
    std::expected<LockoutStatus, AuthDBError> lockout_status(const std::string& username);

    /// Record one failed local-password attempt. Increments the counter,
    /// stamps last_failed_login_at, and sets locked_until = now + window the
    /// moment the counter reaches `threshold`. Single UPDATE ... RETURNING.
    /// No-op (failed_count=0, not locked) when `threshold <= 0` or the user
    /// row is absent.
    std::expected<LockoutRecord, AuthDBError>
    record_failed_login(const std::string& username, int threshold, int window_secs);

    // ── Password attempt accounting: two tiers (#8215, #10879) ───────────
    //
    // Per (account, source): `auth.login_source_attempts`, locked at `source_threshold`.
    // Per account: the `auth.users` columns, locked at `account_threshold`. An account lock
    // refuses only sources not recognised for that account. Every write to a source row is made
    // under the account's `auth.users` row lock.

    /// A recognised address is one that completed a password sign-in within this many days.
    static constexpr int kKnownSourceLifeDays = 30;
    /// Recognised addresses kept per account.
    static constexpr int kKnownSourcesPerUser = 16;

    struct PasswordLockoutPolicy {
        int source_threshold{5};
        int account_threshold{100}; // must be >= source_threshold
        int window_secs{900};       // lock duration, source idle restart, account window
    };

    enum class LockScope : std::uint8_t { kNone, kSource, kAccount };

    /// #8307: the known-device cookie key shared by every replica (stored only as an ADR-0010
    /// envelope in `auth.device_cookie_keys`).
    struct DeviceCookieKey {
        std::int64_t id{0};
        SecureBuffer secret; ///< move-only, wiped on destruction
    };
    /// Read the newest key, creating the first one if there is none (concurrent creators all
    /// read back the one row that won).
    std::expected<DeviceCookieKey, AuthDBError> load_or_create_device_cookie_key();

    /// #8307: what a known-device cookie is checked against.
    struct DeviceAccount {
        std::int64_t id{0};
        std::string password_hash;
    };
    /// The ACTIVE account with a local password named `username`; an engaged `nullopt` when
    /// there is none.
    std::expected<std::optional<DeviceAccount>, AuthDBError>
    device_account(const std::string& username);

    /// `reserved == false`: nothing was spent and the caller MUST NOT verify. A zero-row answer
    /// (unknown or inactive name) is `reserved == true`, `failed_count == 0`: no budget to spend.
    struct PasswordReservation {
        int failed_count{0};    // this SOURCE's counter after the reservation; what a success refunds
        int account_count{0};   // the account counter after the reservation
        bool reserved{true};
        LockScope refused{LockScope::kNone};
        bool source_armed{false};  // THIS call armed the source lock
        bool account_armed{false}; // THIS call armed the account lock
    };

    /// Which locks still stand after a refund.
    struct PasswordRefund {
        bool source_locked{false};
        bool account_locked{false};
    };

    /// RESERVE one password attempt BEFORE the password is verified: both tiers are checked and
    /// counted under the account's row lock, DB clock, correct across replicas. The row-lock wait
    /// is bounded (a short transaction-local `lock_timeout`; expiry is `RowLockTimeout`, an empty
    /// lease `StoreBusy`). Refuses a threshold or window <= 0 and an account threshold below the
    /// source threshold (lockout off means the caller never reserves). ANY error means the
    /// attempt could not be counted: the caller MUST NOT verify (fail closed, 503).
    std::expected<PasswordReservation, AuthDBError>
    reserve_password_attempt(const std::string& username, const std::string& source,
                             const PasswordLockoutPolicy& policy);

    /// Give back a reservation after the password verified (or a store fault that proved nothing):
    /// subtracts `count` (the source count the reserve returned for a verified password, 1 for a
    /// fault) from the source, and what the source lost from the account. Never resets, clamps at
    /// 0, lifts a lock only when its count is under its threshold. A failed or lost refund leaves
    /// a correct-password attempt counted (errs toward counting).
    std::expected<PasswordRefund, AuthDBError>
    refund_password_attempt(const std::string& username, const std::string& source, int count,
                            const PasswordLockoutPolicy& policy);

    /// Recognise `source` for `username` after a password sign-in minted a session, keeping the
    /// newest `kKnownSourcesPerUser`. `unattributed` is never recognised. Writes nothing when
    /// `verified_hash_hex`, the hash that sign-in verified, is no longer the account's: a
    /// password change committed since then has forgotten the account's sources.
    std::expected<void, AuthDBError> mark_source_known(const std::string& username,
                                                       const std::string& source,
                                                       const std::string& verified_hash_hex);

    /// Clear lockout state (test and admin seam). Resets the account counter and every source
    /// count and lock, keeping recognised addresses. Idempotent; no-op on absent
    /// rows. Returns InvalidUsername for malformed input.
    std::expected<void, AuthDBError> clear_failed_logins(const std::string& username);

    // ── Per-account second-factor (MFA) failure budget (WP03 F8/F15) ─────
    //
    // A durable, DB-clock (`now()`) counter SEPARATE from the password
    // lockout columns above, so a successful password step cannot reset it
    // (an attacker who knows the password would otherwise re-mint pending
    // tokens for unlimited guesses). Keyed on the account only: independent
    // of pending token, session and source address, and shared across
    // replicas. Time-boxed (`mfa_locked_until`), never a permanent lock.
    // Reuses LockoutStatus / LockoutRecord.

    /// TEST-ONLY read of the MFA failure budget (no production caller: the route path reserves
    /// atomically through `reserve_mfa_attempt`, never reads then writes). Unlike `lockout_status`
    /// a caller MUST fail CLOSED on an error.
    std::expected<LockoutStatus, AuthDBError> mfa_lockout_status(const std::string& username);

    struct MfaReservation {
        int failed_count{0};     // counter AFTER this reservation
        bool reserved{true};     // false: the account was already locked, nothing was spent
        bool locked{false};      // account is locked after this statement
        bool just_locked{false}; // this reservation crossed the threshold
    };

    /// RESERVE one second-factor attempt BEFORE the code is verified (check and increment in ONE
    /// statement, DB clock). `reserved == false` means refuse without verifying. Any error means
    /// the attempt could not be counted: the caller MUST NOT verify (fail closed, 503).
    std::expected<MfaReservation, AuthDBError>
    reserve_mfa_attempt(const std::string& username, int threshold, int window_secs);

    /// Give back ONE reservation after a verified code (or a store outage that proved nothing).
    /// Decrement, never reset: failures consumed concurrently stay counted. A crash before the
    /// refund errs toward counting.
    std::expected<void, AuthDBError> refund_mfa_attempt(const std::string& username, int threshold);

    /// Operator unlock: clear the account columns, every source count and lock AND the MFA failure
    /// budget in ONE transaction (no window where one is lifted and another is not). Recognised
    /// addresses are kept. Idempotent.
    std::expected<void, AuthDBError> clear_account_lockouts(const std::string& username);

    /// Reset the MFA failure budget (a verified second factor). Idempotent.
    std::expected<void, AuthDBError> clear_mfa_failures(const std::string& username);

    // ── Break-glass arming (hardened mode) ───────────────────────────────
    //
    // SOC 2 CC6.6. See docs/auth-architecture.md "Hardened mode". The single
    // configured break-glass account (Config::break_glass_user) is exempt from
    // --auth-mode=sso-only ONLY while armed. "Armed" is a future timestamp in
    // users.break_glass_armed_until, evaluated in SQL against now() exactly
    // like locked_until, so the exemption auto-expires and is never a
    // permanent standing bypass. Arming is an out-of-band host operation
    // (--break-glass-arm), not a session-authenticated route, so it works when
    // the IdP is down (the case break-glass exists for).

    struct BreakGlassStatus {
        bool armed{false};        // break_glass_armed_until set AND still in the future
        std::string armed_until;  // UTC timestamp text, or "" when dormant
        /// Milliseconds left of the arm window by the DATABASE clock at read time (0 when not
        /// armed): a caller derives a LOCAL monotonic deadline from it and never re-adjudicates
        /// on its own wall clock.
        std::int64_t remaining_ms{0};
    };

    /// Read-only break-glass arm check. Returns a zero-initialised
    /// BreakGlassStatus (armed=false) when the user row is absent. Returns
    /// InvalidUsername for malformed input.
    std::expected<BreakGlassStatus, AuthDBError> break_glass_status(const std::string& username);

    /// Arm the break-glass account for `window_secs` from now. Single
    /// UPDATE ... RETURNING. Returns UserNotFound when no active user row
    /// matched (so the host operator gets a clear error rather than a silent
    /// no-op), InvalidUsername for malformed input.
    std::expected<BreakGlassStatus, AuthDBError> arm_break_glass(const std::string& username,
                                                                 int window_secs);

    /// Disarm the break-glass account (set break_glass_armed_until = NULL).
    /// Used as the compensating un-arm when the mandatory `auth.breakglass.armed`
    /// audit row fails to persist after `arm_break_glass` succeeded — so the
    /// exemption is never left standing without an evidence row (review #1735
    /// HIGH-2; honours the "never granted without a record" guarantee in
    /// docs/ops-runbooks/auth-db-recovery.md). Idempotent; InvalidUsername for
    /// malformed input.
    std::expected<void, AuthDBError> disarm_break_glass(const std::string& username);

    // ── MFA / TOTP Operations ────────────────────────────────────────────
    //
    // SOC 2 CC6.6 (privileged access). See docs/auth-mfa-design.md and
    // `/auth-and-authz` skill gap matrix entry P0 #1.
    //
    // `mfa_totp_secret` is envelope-encrypted at rest (ADR-0010,
    // `pg::SecretCodec`, `SecretId{"auth","users","mfa_totp_secret",<id>}`) —
    // every reader below that TOUCHES the secret (as opposed to only the
    // `mfa_enrolled_at`/`mfa_disabled_at` markers) attempts a decrypt and
    // returns `AuthDBError::SecretUnavailable` — DISTINCT from "not
    // enrolled" / "code didn't match" — on ANY decrypt failure. See
    // `AuthDBError::SecretUnavailable`'s doc comment for why this matters:
    // collapsing a decrypt failure into "not enrolled" would silently
    // degrade a privileged account's second factor.
    //
    // Lifecycle: mfa_init_enrollment writes a fresh 20-byte HMAC-SHA1
    // secret (envelope-encrypted) to users.mfa_totp_secret but leaves
    // mfa_enrolled_at NULL — the row is "provisional" until
    // mfa_verify_enrollment lands a code that proves the user has actually
    // scanned the otpauth URI. Calling mfa_init_enrollment again on a
    // provisional row REUSES (decrypts and re-reveals) the existing secret
    // rather than rotating it — and on a decrypt failure of that provisional
    // secret, FAILS CLOSED (`SecretUnavailable`) rather than silently
    // minting a fresh one, which would silently invalidate an
    // already-in-progress enrollment the operator believes is still valid.
    // Calling it on an already-enrolled row returns
    // AuthDBError::MfaAlreadyEnrolled (caller must mfa_disable first).
    //
    // Replay protection: mfa_verify_login_code persists the matched
    // counter as mfa_last_counter and rejects any subsequent code <= that
    // value within the ±skew window. The skew is hard-coded to ±1 step
    // (90 s effective window) — RFC 6238 recommends a small skew and the
    // server clock is assumed to be NTP-synced.

    struct MfaStatus {
        bool enrolled{false};
        // UTC timestamp text ("YYYY-MM-DD HH:MM:SS") or empty. Returned as
        // strings rather than parsed time_points because v1 only displays
        // them; converting at the DB boundary would require chrono parsing
        // helpers that aren't yet in tree.
        std::string enrolled_at;
        std::string disabled_at;
        int recovery_codes_remaining{0};
        /// #6079: the account's factor generation (`auth.users.mfa_factor_gen`), read in the same
        /// statement as the rest of the row. Database-owned: a row trigger assigns a fresh random
        /// positive value on EVERY change of `mfa_enrolled_at`, whichever binary issued the write,
        /// so it is an opaque stand-in for "which factor is enrolled right now" that a repeated or
        /// skewed enrolment timestamp cannot forge and that is never reissued in practice, even if
        /// the row is restored to an older state. Compare it for equality only. Read for an
        /// un-enrolled account too (0 for one never assigned, otherwise the value left by the
        /// last change): a factor-credential gate carries it to the mutation.
        std::int64_t factor_gen{0};
        /// The database clock (`now()`, epoch milliseconds) at this read: the same clock domain as
        /// `session_store.sessions.mfa_verified_ms`. Never the replica's own clock.
        std::int64_t db_now_ms{0};
        /// False once the generation trigger has been observed missing, disabled, replica-only, or
        /// with an altered body (validated at boot and behind a 60 s memo). STICKY until restart:
        /// generation changes made while the trigger was not firing are not reconstructable, so a
        /// re-enable must not silently re-admit. Also false from construction for a recovery-
        /// bypassed instance (`MfaBindingCheck::kBypassForRecovery`), and for EVERY read while the
        /// last catalog check could not run (a latch cleared by the next check that returns Valid;
        /// the next read retries at once). A caller that arrives while the first inconclusive
        /// check is still in flight reads the previous state (bounded by one catalog query). A
        /// gate that compares generations MUST answer store-unavailable while this is false.
        bool binding_enforced{true};
    };

    /// #6079: the result of a TOTP or recovery-code verification, with the factor generation read
    /// under the `auth.users` row lock and the DATABASE instant captured by the statement that
    /// loaded the secret (or the recovery candidates), BEFORE any cryptographic check. Every pause
    /// after that instant, inside or outside a transaction, therefore counts as proof age.
    /// `ok == false` carries zeros. `ok == true` is published only after COMMIT.
    struct MfaVerification {
        bool ok{false};
        std::int64_t factor_gen{0};
        std::int64_t verified_ms{0};
    };

    /// #6079: the result of completing an enrolment: the one-time recovery codes, the generation
    /// the enrolment UPDATE produced (post-trigger), and the instant captured by the statement
    /// that loaded the provisional secret, before the TOTP check.
    struct MfaEnrolment {
        std::vector<std::string> recovery_codes;
        std::int64_t factor_gen{0};
        std::int64_t verified_ms{0};
    };

    struct MfaEnrollmentInit {
        std::string secret_base32;
        std::string otpauth_uri;
    };

    /// Read MFA status for a user. TRI-STATE contract (★ security-critical —
    /// see `AuthDBError::SecretUnavailable`):
    ///   * `MfaStatus{enrolled=true, ...}`  — the row is enrolled AND the
    ///     secret decrypted cleanly.
    ///   * `MfaStatus{enrolled=false, ...}` — the row genuinely has no MFA
    ///     configured (`mfa_enrolled_at IS NULL`; a provisional secret, if
    ///     any, is not "enrolled").
    ///   * `unexpected(SecretUnavailable)`  — the row IS enrolled
    ///     (`mfa_enrolled_at` set) but the secret is NULL/malformed or fails
    ///     to decrypt. NEVER collapsed into `enrolled=false` — a caller that
    ///     did so would report a privileged account as having no second
    ///     factor when it actually has one that is merely unreadable right
    ///     now.
    ///   * `unexpected(QueryFailed)` / `UserNotFound` / `InvalidUsername` —
    ///     unchanged from the SQLite-era contract.
    std::expected<MfaStatus, AuthDBError> mfa_status(const std::string& username);

    /// #6079: the sticky flag behind `MfaStatus::binding_enforced`, read without a database
    /// round trip (the `yuzu_auth_mfa_binding_enforcement_ok{store="auth"}` gauge samples it).
    /// False only after a validation has OBSERVED the generation trigger not in force, or from
    /// construction for a recovery-bypassed instance; it does not run a validation itself, so it
    /// reads true until a `mfa_status` call finds the fault. A catalog check that could not run
    /// does NOT set it: `mfa_status` reports not-enforced for every read until a later check
    /// returns Valid (so the gauge reads 1 during that latch; only the step-up refusal counters
    /// and the audit `reason=` show it).
    [[nodiscard]] bool mfa_binding_enforced() const noexcept;

    /// Generate a fresh TOTP secret and write it as provisional (encrypted).
    /// Returns the base32 form + otpauth URI for the enrollment UI.
    /// Idempotent on provisional rows (reuse, not rotate — see the file
    /// header MFA note); returns MfaAlreadyEnrolled on already-enrolled rows;
    /// returns SecretUnavailable (never a fresh mint) if an existing
    /// provisional secret fails to decrypt.
    ///
    /// `expected_password_hash_hex` (#5342 Gate 8, F4 — REQUIRED, no default,
    /// so every caller decides) is the CREDENTIAL ANCHOR: the login bootstrap
    /// passes the hash its password was proven against; Settings passes
    /// `std::nullopt`, which anchors to the hash read in this same call. An
    /// engaged anchor that no longer equals the stored hash is
    /// `CredentialChanged` BEFORE any reveal or mint, and the mint itself is a
    /// guarded `UPDATE ... WHERE mfa_totp_secret IS NULL AND mfa_enrolled_at IS
    /// NULL AND password_hash = <anchor>` — so a mint that waited behind a
    /// credential change's row lock lands as `CredentialChanged`, never as a
    /// secret written over the change (and never over a secret a concurrent
    /// init or verify just wrote).
    ///
    /// Returns `EntropyUnavailable` (#6995) when the CSPRNG fails minting the
    /// TOTP secret: the draw precedes every write, so nothing was stored.
    std::expected<MfaEnrollmentInit, AuthDBError>
    mfa_init_enrollment(const std::string& username, std::string_view issuer,
                        const std::optional<std::string>& expected_password_hash_hex);

    /// Verify the first code against the provisional secret. On success,
    /// stamps mfa_enrolled_at = now(), generates 10 recovery codes (returned
    /// raw, hashed in DB), and returns the codes for the one-time reveal.
    /// Idempotent on already-enrolled rows: returns MfaAlreadyEnrolled.
    /// Returns SecretUnavailable if the provisional secret fails to decrypt
    /// (never silently rejects the code as wrong). Returns MfaEnrollmentCancelled
    /// (#3808) when the provisional secret the code was verified against is no
    /// longer the stored one — nothing is enrolled. The cause is NOT distinguished
    /// (a disable, a re-init, the stale-provisional sweep, `--mfa-reset` or a KEK
    /// rewrap all look the same); see `AuthDBError::MfaEnrollmentCancelled`.
    /// Returns `EntropyUnavailable` (#6995) when the CSPRNG fails minting a
    /// recovery code (the code or its salt): the enrolment UPDATE shares the
    /// transaction, so it rolls back and the user stays provisional.
    ///
    /// `expected_password_hash_hex` (#5342 Gate 8, F2/F4 — REQUIRED, no
    /// default, so every caller decides) is the CREDENTIAL ANCHOR, always
    /// bound: the guarded enrolment UPDATE requires `password_hash` to still
    /// equal `expected_password_hash_hex.value_or(<hash read in this call>)`.
    /// The login-enforcement bootstrap (`POST /login/mfa/enroll`) passes the
    /// pending login's verified hash, so an enrolment started under a password
    /// that was since changed or reset cannot complete. The Settings enrolment
    /// passes `std::nullopt` and anchors to the hash read in this call, so a
    /// change committed while its UPDATE waited on the credential change's row
    /// lock is refused too. A 0-row result on an active, un-enrolled row whose
    /// hash differs from the anchor is `CredentialChanged`.
    ///
    /// #6079: returns the codes together with the generation the enrolment UPDATE produced and the
    /// instant captured by the statement that loaded the provisional secret (before the TOTP
    /// check). The codes are returned only when the enrolment committed.
    std::expected<MfaEnrolment, AuthDBError>
    mfa_verify_enrollment(const std::string& username, std::string_view code,
                          const std::optional<std::string>& expected_password_hash_hex);

    /// Verify a TOTP code for login or step-up. Persists the matched
    /// counter to mfa_last_counter on success. Returns `true` on match,
    /// `false` on no-match OR on a user with no MFA configured at all (no
    /// row / no secret present — genuinely nothing to verify against).
    /// Returns `unexpected(SecretUnavailable)` — NEVER silently `false` — if
    /// the user IS enrolled but the secret fails to decrypt: a caller that
    /// treated a decrypt failure as "code didn't match" would let a
    /// SecretCodec/KEK outage silently lock every MFA-enrolled user out
    /// indistinguishably from a bad code, instead of surfacing the real
    /// (retryable) fault.
    ///
    /// #6079: the result carries the factor generation read under the row lock and the database
    /// instant of the transaction that loaded the secret. `ok` is published ONLY after COMMIT: a
    /// commit that fails, or whose acknowledgement is lost, is `unexpected(WriteFailed)` (503, no
    /// proof). After a lost acknowledgement the counter advance has persisted, so the same code is
    /// refused as a replay on retry: fail closed either way.
    std::expected<MfaVerification, AuthDBError> mfa_verify_login_code(const std::string& username,
                                                                      std::string_view code);

    /// Consume a single recovery code for login or step-up. `ok` is true
    /// if the code matched an unconsumed row (and that row is now
    /// consumed). `ok` is false on no-match (also false if the user has no
    /// recovery codes / is not enrolled, or the account is inactive or
    /// removed — #4058). Recovery codes are PBKDF2-hashed,
    /// not envelope-encrypted (verify-only, ADR-0010 — no SecretCodec
    /// involvement, no SecretUnavailable outcome here).
    ///
    /// #6079: the consume runs in a bounded transaction that takes the `auth.users` row lock
    /// (FOR UPDATE) BEFORE the code row, the same order regeneration, enrolment and disable use,
    /// and returns the factor generation read under it. The instant is captured by the statement
    /// that loaded the candidates, before the PBKDF2 scan, so no hashing runs under the row lock.
    /// `ok` is published only after COMMIT; after a lost acknowledgement the code stays consumed
    /// (nothing is restored) and a retry of the same code is refused as a replay. A lock timeout is
    /// `QueryFailed` (503, never a burned attempt). Zero rows (a concurrent winner, a regeneration
    /// that deleted the candidate, an account cleared between the scan and the lock) is `ok=false`.
    std::expected<MfaVerification, AuthDBError>
    mfa_consume_recovery_code(const std::string& username, std::string_view raw_code);

    /// Wipe the user's existing recovery codes and issue 10 fresh ones.
    /// Returns the raw codes for one-time display. Serialized on the
    /// `auth.users` row (`SELECT … FOR UPDATE`) so concurrent regenerates — and
    /// a regenerate racing an enrollment/disable/remove — are ordered rather
    /// than interleaving into a torn 20-row set with the returned codes not
    /// matching storage (#3779). Returns `UserNotFound` when no ACTIVE user row
    /// matches (a deactivated account never receives fresh codes);
    /// `QueryFailed`/`WriteFailed` on a store outage (fail-closed 503) — and
    /// `EntropyUnavailable` when the CSPRNG fails mid-mint (#4763/#6995): the
    /// transaction rolls back, so no partial set is ever returned and the existing
    /// codes stand. CAUTION: a lost COMMIT acknowledgement also reports `WriteFailed`
    /// even if the server committed (`PgPool::with_txn_for`), so a caller must not
    /// assert to the user that the old codes definitely survive.
    ///
    /// #6079: `expected_factor_gen` (REQUIRED, no default, so every caller decides) is the factor
    /// generation a gate ADMITTED this request at. When engaged it is compared against
    /// `auth.users.mfa_factor_gen` under the same row lock, before the DELETE: a different value
    /// is `FactorChanged` and nothing is written (the committed code set is untouched). Break-glass
    /// and test callers with no gate pass `std::nullopt`.
    std::expected<std::vector<std::string>, AuthDBError>
    mfa_regenerate_recovery_codes(const std::string& username,
                                  std::optional<std::int64_t> expected_factor_gen);

    /// Disable MFA for a user. Clears the secret column, stamps
    /// mfa_disabled_at, and deletes all recovery codes. Idempotent on
    /// not-enrolled rows. No production caller since #6079 PR 2c: production clears a factor
    /// only through `AuthManager::commit_mfa_disable` / `MfaDisableOwner`, which also end the
    /// account's sessions and write the outcome audit row in the same transaction. This one
    /// ends no session and writes no audit row; it is retained for tests and as the carrier of
    /// the shared clear helper, and a production caller fails the factor-credential inventory
    /// test (test_step_up_route_inventory.cpp).
    std::expected<void, AuthDBError> mfa_disable(const std::string& username);

    /// `mfa_disable`, reporting whether the account had a verified factor at the moment of the
    /// clear (the pre-image of the same row lock, #6079). `true` also when no active row matched,
    /// so a caller deciding whether to end the account's sessions fails safe.
    ///
    /// #6079: `expected_factor_gen` (REQUIRED, no default) is the generation a gate admitted this
    /// request at, compared inside the clearing statement itself under the row lock. A different
    /// value on an active row is `FactorChanged` with nothing cleared and the recovery codes
    /// untouched. This is the atomic "still at the admitted generation" condition for BOTH the
    /// enrolled clear and the provisional cancel: an account admitted un-enrolled at generation g
    /// and enrolled in between reads a different value and is refused. `mfa_disable` passes
    /// `std::nullopt`. Like `mfa_disable`, no production caller since #6079 PR 2c (production
    /// uses `AuthManager::commit_mfa_disable` / `MfaDisableOwner`): it ends no session and
    /// writes no audit row, and is retained for tests and as the shared-helper carrier.
    [[nodiscard]] std::expected<bool, AuthDBError>
    mfa_disable_report(const std::string& username,
                       std::optional<std::int64_t> expected_factor_gen);

    // ── Test seams (#6079) ───────────────────────────────────────────────
    // Production never calls these.

    /// Treat a COMMIT that really happened as unacknowledged by the three verifiers: the call
    /// returns `unexpected(WriteFailed)` and publishes nothing, exactly as a lost acknowledgement
    /// would. The write itself persists (counter advanced / code consumed / account enrolled).
    void set_commit_ack_lost_for_test(bool lost) noexcept;

    /// Runs inside `mfa_status`'s trigger validation when the forced-Unknown seam is set, BEFORE
    /// the inconclusive result is recorded, so a test can hold the compare-exchange winner
    /// mid-check while a second thread reads. Production never sets it.
    void set_binding_check_hook_for_test(std::function<void()> hook);

    /// Makes the next trigger validation in `mfa_status` come back inconclusive (as if the
    /// catalog query could not run), until cleared. Production never sets it.
    void set_binding_check_unknown_for_test(bool unknown) noexcept;

    /// Runs between `mfa_verify_enrollment`'s cryptographic check and its transaction, so a test
    /// can pause there and read the database clock or rotate the provisional secret.
    void set_enrolment_pre_txn_hook_for_test(std::function<void()> hook);

    /// Overrides the 60 s memo `mfa_status` uses between re-validations of the generation
    /// trigger (0 re-validates on every call). Never shortens a failure: the flag is sticky.
    void set_binding_validation_memo_for_test(std::chrono::milliseconds memo) noexcept;

    // ── Enrollment tokens + pending agents (WS-6 slice 6.2, ADR-2002 §8) ─────
    //
    // Authoritative, fleet-wide (every replica shares one PG), and FAIL-CLOSED:
    // every method returns `std::expected<_, StoreError>` so a store outage is a
    // typed error the caller maps to gRPC UNAVAILABLE / HTTP 503 — NEVER an empty
    // list, a `0` count, "absent", or "rejected" (an unreadable pending row that
    // read as "absent" would let a denied agent fall through to add_pending/
    // consume, #3401). Timestamps are authored from PG `now()` in SQL and token
    // expiry is evaluated in SQL (DB-clock authority, ADR-2002 §4) — never the
    // replica's `system_clock`. Raw tokens are hashed on entry (SHA-256) and are
    // never logged, never a column; only the 8-hex `token_id` appears in logs.
    // Text inputs are length-capped (`kMaxEnrollmentTextLength`) and rejected on
    // an embedded NUL (`StoreError::InvalidInput`), never silently truncated.

    /// Shared with `auth::AuthManager` (auth.hpp must not include this header;
    /// the types are defined in auth_types.hpp): the create result and the
    /// atomic-consume outcome.
    using CreatedEnrollmentToken = auth::CreatedEnrollmentToken;
    using ConsumeEnrollResult = auth::ConsumeEnrollResult;

    /// Maximum length of any free-text field (label, hostname, os, arch,
    /// agent_version, principal) accepted by the enrollment/pending store.
    /// `agent_id` uses `auth::kMaxAgentIdLength`, the raw token
    /// `auth::kMaxEnrollmentTokenLength`.
    static constexpr std::size_t kMaxEnrollmentTextLength = auth::kMaxEnrollmentTextLength;

    /// Upper bound on a token TTL (~100 years). `0` = never expires.
    static constexpr std::int64_t kMaxEnrollmentTtlSeconds = 3'153'600'000;

    /// Create a token. `max_uses` 0 = unlimited; `ttl` 0 = never expires.
    /// The token_id (8 hex of the hash) is regenerated on a UNIQUE violation —
    /// an existing token is never overwritten.
    std::expected<CreatedEnrollmentToken, StoreError>
    create_token(const std::string& label, int max_uses, std::chrono::seconds ttl,
                 const std::string& created_by);

    /// Test seam for `create_token`'s regenerate-on-collision loop: `entropy`
    /// supplies the 32 raw bytes for each attempt. Production callers use
    /// `create_token` (CSPRNG).
    std::expected<CreatedEnrollmentToken, StoreError>
    create_token_with_entropy(const std::string& label, int max_uses, std::chrono::seconds ttl,
                              const std::string& created_by,
                              const std::function<std::vector<std::uint8_t>()>& entropy);

    /// Revoke by token_id. true = a row exists (idempotent), false = unknown id.
    std::expected<bool, StoreError> revoke_token(const std::string& token_id);

    /// All tokens, newest first. `expires_at == time_point::max()` = never.
    std::expected<std::vector<auth::EnrollmentToken>, StoreError> list_tokens();

    /// THE atomic enrollment claim: ONE transaction that (1) counts a use of the
    /// token (single guarded UPDATE — exactly-N winners across replicas), then
    /// (2) upserts the agent row to `approved` unless an admin denied it; a
    /// denial ROLLS BACK step 1. A miss on step 1 is classified in the same txn.
    /// `enforce_new_id_charset` (default off, so legacy ids keep enrolling for every
    /// other caller): when step 2 INSERTs a new row for an id failing
    /// `auth::is_valid_new_agent_id`, the whole txn rolls back and the result is
    /// `Kind::charset_refused`. The Register handlers read the status once and gate
    /// only an absent id, so this closes the window where a legacy row is removed
    /// between that read and this write. It never affects an UPDATE of an existing row.
    /// Production registration doors must pass true (pinned by test_agent_service_impl.cpp).
    std::expected<ConsumeEnrollResult, StoreError>
    consume_and_enroll(std::string_view raw_token, const std::string& agent_id,
                       const std::string& hostname, const std::string& os,
                       const std::string& arch, const std::string& agent_version,
                       bool enforce_new_id_charset = false, bool require_single_use = false);

    /// Five-state pending lookup: a value = approved/denied/pending; `nullopt` =
    /// absent; `unexpected` = ERROR (callers MUST NOT treat as absent).
    std::expected<std::optional<auth::PendingStatus>, StoreError>
    pending_status(const std::string& agent_id);

    /// Queue an unenrolled agent as `pending`. `true` = NEWLY added (gates the
    /// analytics event + SSE publish); `false` = a row already existed (unchanged).
    /// `enforce_new_id_charset` (default off): an INSERT that would create the row
    /// for an id failing `auth::is_valid_new_agent_id` is rolled back and returns
    /// `StoreError::CharsetRefused`; a row that already exists is still `false`.
    /// The caller's own charset check reads once, so the write re-checks at creation.
    /// Production registration doors must pass true (pinned by test_agent_service_impl.cpp).
    std::expected<bool, StoreError> add_pending(const auth::PendingAgent& agent,
                                                bool enforce_new_id_charset = false);

    /// No-token enrollment path: upsert to `approved` unless denied. `true` =
    /// enrolled, `false` = admin-denied (tokens/no-token paths never override a
    /// denial). `by` is recorded as `status_changed_by`. `enforce_new_id_charset`
    /// (default off): an upsert that INSERTS a row for an id failing
    /// `auth::is_valid_new_agent_id` is rolled back and returns
    /// `StoreError::CharsetRefused`; the update of an existing row is unaffected.
    /// Production registration doors must pass true (pinned by test_agent_service_impl.cpp).
    std::expected<bool, StoreError> ensure_enrolled(const auth::PendingAgent& agent,
                                                    const std::string& by,
                                                    bool enforce_new_id_charset = false);

    /// Rows newest-first; `only` filters to one status.
    std::expected<std::vector<auth::PendingAgent>, StoreError>
    list_pending(std::optional<auth::PendingStatus> only = std::nullopt);

    /// Move a `pending` row to approved/denied. Guarded on `status = 'pending'`: an
    /// already-decided row is `wrong_status` and untouched (see
    /// `auth::PendingTransitionOutcome`), a missing one `not_found`.
    std::expected<auth::PendingTransitionOutcome, StoreError>
    approve_pending(const std::string& agent_id, const std::string& principal);
    std::expected<auth::PendingTransitionOutcome, StoreError>
    deny_pending(const std::string& agent_id, const std::string& principal);

    /// Bulk: every currently-`pending` row -> approved/denied in one statement
    /// (`UPDATE .. WHERE status='pending' RETURNING agent_id`). Returns the
    /// agent_ids affected (for audit + SSE).
    std::expected<std::vector<std::string>, StoreError>
    approve_all_pending(const std::string& principal);
    std::expected<std::vector<std::string>, StoreError>
    deny_all_pending(const std::string& principal);

    /// Hard-delete a row, but ONLY when its status is `pending` — see
    /// `auth::RemovePendingOutcome`'s doc comment for why an `approved`/`denied`
    /// row is refused instead of deleted.
    std::expected<auth::RemovePendingOutcome, StoreError>
    remove_pending(const std::string& agent_id);

    // ── One-time legacy .cfg import (WS-6 6.2; see enrollment_cfg_import.hpp) ──
    //
    // Each call is ONE transaction under a dedicated advisory lock
    // (`pg_advisory_xact_lock(2037545589, 2)`, auth_db.cpp), so two replicas racing
    // first boot with identical files serialise: the loser sees the winner's marker
    // and returns `already_imported`. `marker_key` is the per-FILE-KIND key in
    // `auth.import_meta`; `fingerprint` the sha256 of the file bytes. Marker
    // present + same fingerprint => `already_imported`; present + DIFFERENT =>
    // `fingerprint_mismatch` (nothing written - restored-old-backup case, "refused,
    // not merged"); absent => rows inserted and the marker stamped in the SAME txn.
    // Rows are INSERT .. ON CONFLICT DO NOTHING keyed on token_hash / agent_id, so
    // Postgres state (a higher use_count, a revoke, a deny, a removal) ALWAYS wins
    // over the file. Any PG error rolls the whole txn back (no marker) and returns
    // `StoreError` - the caller refuses to start. Never uses the file's token_id:
    // the id is the hash prefix, lengthened per row on a collision with a DIFFERENT
    // token so both survive.
    std::expected<enrollment_import::ImportDbResult, StoreError>
    import_legacy_tokens(std::string_view marker_key, std::string_view fingerprint,
                         const std::vector<enrollment_import::LegacyToken>& rows,
                         std::string_view imported_by);
    std::expected<enrollment_import::ImportDbResult, StoreError>
    import_legacy_pending(std::string_view marker_key, std::string_view fingerprint,
                          const std::vector<enrollment_import::LegacyPending>& rows,
                          std::string_view imported_by);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ── Utility Functions ────────────────────────────────────────────────────────

/// Validate username format.
/// Rules: 1-64 chars, alphanumeric + . _ - only, no ':' (config injection).
bool is_valid_username(const std::string& username);

/// Why the account-lockout flags cannot be served, or nullopt. `source_threshold` 0 turns
/// lockout off, and the account threshold is then unused.
inline std::optional<std::string> account_lockout_config_error(int source_threshold,
                                                               int account_threshold) {
    if (source_threshold <= 0 || account_threshold >= source_threshold)
        return std::nullopt;
    return "--auth-lockout-account-threshold (" + std::to_string(account_threshold) +
           ") must be at least --auth-lockout-threshold (" + std::to_string(source_threshold) + ")";
}

/// True iff `username` begins with a reserved SSO-principal or engine-
/// principal namespace prefix (`oidc:`, `saml:`, `ad:`, `engine:`; case-
/// insensitive). Defense-in-depth for the LOCAL-user CREATE path only —
/// `is_valid_username`'s existing ':' rejection already makes the exact
/// stable-principal string `oidc:<iss>#<sub>` (or `engine:<slug>`)
/// unconstructable as a local username, but an explicit reservation
/// documents the intent and survives a future loosening of that charset.
/// `engine:` reservation is the auth-engine-principals design §3.3 / PR 4.2.
/// Without it, an admin could otherwise create a local user that collides
/// with (or is later made to collide with) an SSO-derived principal — that
/// local user's row would supply the eligibility/TOTP an SSO principal
/// deliberately lacks (#1837), re-opening the elevation-borrow hazard.
/// Deliberately NOT folded into `is_valid_username` (used at ~20 sites; its
/// contract must stay charset-only). Callers apply this ONLY at user-creation
/// chokepoints, never at target-lookup/validation sites for existing users.
bool is_reserved_identity_prefix(const std::string& username);

/// Validate a value that may be EITHER a strict local username OR a durable
/// SSO principal (`"oidc:"`/`"saml:"`/`"ad:"` + issuer + `#` + subject,
/// #1852). A strict superset of `is_valid_username`: anything the strict
/// validator accepts is accepted here unchanged; a reserved-prefixed string
/// is additionally accepted after a narrow control-byte / SQL-metacharacter
/// blocklist (permits `: # / . _ - @ ~ % |` — the IdP issuer URL + opaque
/// sub alphabet), capped at 255 bytes. Use ONLY at target-lookup/validation
/// chokepoints for an EXISTING user (elevation eligibility, session revoke)
/// — never at user-creation chokepoints, which must keep using
/// `is_valid_username` (+ `is_reserved_identity_prefix` to reserve the SSO
/// namespace) so a local account can never be created inside it.
/// `is_reserved_identity_prefix` now also reserves `engine:` — this widens
/// the *format* this validator accepts, but no `users` row can ever actually
/// carry that prefix: local creation stays blocked by `is_valid_username`'s
/// ':' ban, and `upsert_sso_identity`'s principal is always
/// `source + ":" + iss + "#" + sub` with `source` a caller-controlled
/// literal in {"oidc","saml","ad"} — never "engine".
bool is_valid_principal(const std::string& s);

/// Validate that `username` is usable as the hardened-mode break-glass account:
/// a syntactically valid username naming an existing ACTIVE user that has MFA
/// enrolled. Returns std::nullopt when usable, otherwise an operator-facing
/// reason string. Mandatory-MFA is enforced here, fail-closed (SOC 2 CC6.6) so
/// the sso-only escape hatch can never be a bare-password account; a store read
/// error is also a problem (never report a broken account as usable). Because
/// `mfa_status` filters `is_active = true`, a soft-deleted user reads as
/// not-enrolled and is correctly rejected. Shared by the server boot guard and
/// the `--break-glass-arm` one-shot so both apply one contract.
std::optional<std::string> break_glass_account_problem(AuthDB& db, const std::string& username);

} // namespace yuzu::server
