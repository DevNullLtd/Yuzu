#pragma once

/// @file rbac_admin_authority_owner.hpp
/// The single ADR-0012 §3 cross-store query owner for all cross-schema
/// "authenticatable Administrator" logic across `rbac_store` and `auth`. Hosts
/// the A2 last-Administrator guard (`RbacStore::unassign_role` delegates
/// here), the A1 RBAC enforcement enable/disable toggle's own cross-schema
/// guard (`RbacStore::set_rbac_enforcement`/`check_caller_authorized_under_current_regime`
/// delegate to `set_enforcement`/`regime_authority` below — both share ONE
/// copy of `kAuthenticatableAdminGrantsFrom`), and, as of the fresh-install
/// RBAC-safe-by-default bootstrap, the third consumer `provision_first_admin`
/// (`RbacStore::provision_first_admin` delegates to it). Only `RbacStore`
/// constructs it, because only `RbacStore` may apply the local cache
/// generation after a confirmed commit. The fragment that defines "an
/// authenticatable Administrator grant" lives ONLY in
/// rbac_admin_authority_owner.cpp, so every consumer shares one copy. It
/// borrows the pool and issues schema-qualified SQL on ONE lease: bounded
/// acquire, no nested acquire, no external work inside a transaction —
/// `regime_authority`'s own fresh read is the one exception that takes a
/// single lease across two back-to-back autocommit statements rather than a
/// transaction (see the .cpp for why that is a deliberately accepted,
/// already-reviewed residual, not an oversight).
///
/// #4966 adds the ACCOUNT-lifecycle consumers: `deactivate_account` (the guarded soft delete)
/// and `set_local_role` (the guarded role-column write), plus the read-only advisory
/// `would_strand_last_administrator`. `RbacStore::deactivate_account` / `set_local_role` /
/// `would_strand_last_administrator` delegate here; `AuthManager` reaches them through an
/// injected `RbacStore*`, never through this class directly.
///
/// #5182 adds `sso_principal_admin_authority`, a read of the grant joined with the OIDC
/// administrator-group fact on `auth.users`. It takes no lock and is outside the lock order below.
///
/// Lock order (a change that inverts it can deadlock): the `rbac_store.rbac_meta`
/// rbac_enabled row (`set_enforcement`'s explicit `FOR UPDATE` read takes it
/// first, as do `deactivate_account` and `set_local_role`;
/// `RbacStore::set_rbac_enabled`, the unguarded seed/test primitive,
/// ALSO takes it via `write_rbac_enabled_in_txn`'s UPSERT's own implicit
/// row lock, not a preceding explicit read, same relative order, no
/// inversion between the two), then `rbac_store.principal_roles` rows FOR
/// UPDATE OF pr, in `ORDER BY pr.principal_id` order (the Administrator `unassign_role` only,
/// over EVERY active-user Administrator grant, not just the target's; `deactivate_account`
/// always; `set_enforcement`'s ENABLE direction only), then
/// one `auth.users` row (unassign, only when the removed grant was not already in the locked
/// set; `deactivate_account` and `set_local_role` always), then, for the user Administrator
/// `unassign_role` in `SessionGenerationMode::kBumpSessionGeneration` only, ALL of the target's
/// `session_store.sessions` rows FOR UPDATE (ordered by `token_hash`), then the `rbac_meta`
/// write_generation row (the grant mutators only: `deactivate_account` and `set_local_role`
/// change no `principal_roles` row and never bump it), then, for `deactivate_account` in
/// `SessionGenerationMode::kBumpSessionGeneration` and for that unassign when it cleared at
/// least one elevation, the `session_store.session_meta` `write_generation` row, LAST (each lock
/// wait in the transaction is bounded by the lifecycle `lock_timeout`: `deactivate_account`,
/// `set_local_role` and the user Administrator `unassign_role` install it as their first
/// statement, see `set_txn_timeouts`), then COMMIT. A path that
/// holds an `auth.users` row lock and then touches those would invert it. The `session_meta` row is
/// the one lock every session create/revoke in the fleet shares, so nothing in the deactivation or
/// the unassign may wait after taking it. That edge is acyclic because no single-row session
/// writer takes an RBAC or account lock (session_store.cpp touches the `session_store` schema
/// only) and `CredentialChangeOwner` takes `auth.users` before `session_meta` too. Two multi-row
/// writers on one user's sessions (the unassign's row lock, `invalidate_user`, the reaper's
/// DELETE, `delete_user_sessions_in_txn`, `SessionStore::clear_user_elevations`, which the
/// eligibility revoke runs) can still deadlock on row order; Postgres aborts one
/// victim, which can be either writer (the session reaper, for example, and not the unassign);
/// when it is the unassign it rolls back as a retryable store failure.
///
/// The user Administrator unassign also ENDS the target's live JIT elevation in this same
/// transaction (`session_sql::lock_user_session_rows_in_txn`, then
/// `session_sql::clear_user_elevations_in_txn`, then the `session_meta` bump when any row
/// changed): any failure rolls the grant removal back (fail closed). The clear runs only when the
/// DELETE actually removed a grant row (`removed`); an unassign of an Administrator grant the user
/// does not hold removes nothing, clears nothing and still succeeds. All of that SQL lives in
/// session_store_sql_helpers.hpp, never in the owner. `provision_first_admin` is a DISJOINT lock path:
/// it never touches the `rbac_enabled` row at all, and its `auth.users` interaction is a plain
/// INSERT of a NEW row (there is nothing existing to lock; the table is, by
/// construction, empty at that point), so it cannot participate in the
/// inversion this order guards against; its own ordering is just its own
/// `kProvisionFirstAdminLockSql` transaction-scoped advisory lock (byte-
/// identical to `AuthDB::seed_admin_if_empty`'s `kSeedAdminLockSql`, so it
/// serializes against that function's own callers as well as other
/// concurrent `provision_first_admin` callers across replicas) first, then
/// whatever `bump_generation_in_txn`
/// takes on the `write_generation` row. This class never applies the local
/// cache generation: the caller does that only after a confirmed commit.
///
/// The `rbac_enabled` row lock taken by `deactivate_account` / `set_local_role` is load-bearing
/// as the MUTEX for the lock-free COLUMN-floor recount (the active local admin population is
/// counted without locking any `auth.users` row), not for reading the regime: every guarded
/// decreaser of that population holds it, so two of them cannot both pass their recount.
/// Direct SQL against `auth.users` is break-glass and outside the guarantee.

#include "rbac_store.hpp" // RbacRegimeAuthority

#include <cstdint>
#include <optional>
#include <string>

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

class RbacStore;

class RbacAdminAuthorityOwner {
public:
    struct UnassignOutcome {
        bool ok{false};
        bool last_admin_reject{false};
        bool removed{false};
        std::optional<std::uint64_t> new_gen;
        std::string err;
        /// Durable session rows whose elevation this unassign cleared (rows matching
        /// `elevated_until_ms <> 0`, an expired nonzero window included). Meaningful only
        /// when `ok`; 0 for every unassign that is not a user Administrator removal in
        /// `kBumpSessionGeneration` mode.
        int elevations_cleared{0};
    };

    /// Outcome of `set_enforcement`. Carries everything
    /// `RbacStore::set_rbac_enforcement` needs to construct
    /// `RbacEnforcementTransition`/`RbacEnforcementError` (rbac_store.hpp)
    /// without re-deriving anything itself.
    struct EnforcementOutcome {
        enum class RefusalKind {
            kSourceRegime,        ///< caller lacks authority under the regime durably true
                                  ///< RIGHT NOW -> RbacStore maps this to a 403-class error
            kDestinationSurvivor, ///< caller would not remain a durable administrator after
                                  ///< the switch -> RbacStore maps this to a 409-class error
        };
        bool ok{false};      ///< false ONLY on a store-level failure (see `err`) — a
                             ///< business-rule refusal (`refused`) still leaves this
                             ///< true: the transaction ran and rolled back cleanly,
                             ///< it is not a store fault
        bool refused{false}; ///< true iff a business-rule refusal fired; `refusal_kind`/
                             ///< `refusal_message` are meaningful only when this is true
        RefusalKind refusal_kind{RefusalKind::kSourceRegime};
        std::string refusal_message;
        bool changed{false};        ///< false on the idempotent no-op path (no write, no bump)
        bool previous_enabled{false};
        bool enabled{false};
        std::int64_t post_transition_administrators{0};
        /// Meaningful ONLY when `ok` is true: present on a REAL applied
        /// transition (`changed == true`), absent on the no-op path — never
        /// meaningful on a refusal or a store failure regardless of what
        /// `changed`/`new_gen` might already hold at that point (the current
        /// implementation never sets `changed` before `ok` is known to be
        /// true, but this doc deliberately does not rely on that ordering).
        /// Mirrors `UnassignOutcome::new_gen`'s own optional shape.
        std::optional<std::uint64_t> new_gen;
        std::string err; ///< store-level failure text; empty unless `!ok`
    };

    RbacAdminAuthorityOwner(const RbacAdminAuthorityOwner&) = delete;
    RbacAdminAuthorityOwner& operator=(const RbacAdminAuthorityOwner&) = delete;

    /// `session_mode` has no default (the PR-S1 intent: every caller states it). In
    /// `kBumpSessionGeneration` a user Administrator removal also clears the target's durable
    /// elevations inside the transaction (see the banner); `kNoSessionStore` issues no
    /// `session_store` SQL at all (tests with no session schema only).
    UnassignOutcome unassign_role(const std::string& principal_type,
                                  const std::string& principal_id, const std::string& role_name,
                                  SessionGenerationMode session_mode) const;

    /// A1: `RbacStore::set_rbac_enforcement`'s entire guarded transition,
    /// moved here (A1/A2 rebase Step 2) so it shares
    /// `kAuthenticatableAdminGrantsFrom` with `unassign_role`'s
    /// last-Administrator guard from ONE definition, never a second copy.
    /// See `RbacStore::set_rbac_enforcement`'s own doc comment
    /// (rbac_store.hpp) for the full behavioural contract this preserves
    /// exactly: the idempotent no-op short-circuit BEFORE either guard
    /// evaluates, the SOURCE-regime check strictly BEFORE the
    /// DESTINATION-survival check on a real transition, and the lock order
    /// documented in this file's header banner above.
    EnforcementOutcome set_enforcement(bool enabled, const std::string& caller_username) const;

    /// A1 Gate 8 HIGH: `RbacStore::check_caller_authorized_under_current_regime`'s
    /// entire body, moved here (A1/A2 rebase Step 2). A fresh, lock-free
    /// two-statement read (NOT one transaction/snapshot — see the .cpp for
    /// why that residual is deliberately accepted, not an oversight) of the
    /// durable `rbac_enabled` flag, then a membership check against
    /// whichever authority set that regime requires.
    [[nodiscard]] RbacRegimeAuthority regime_authority(const std::string& caller_username) const;

    /// Outcome of `provision_first_admin`.
    struct ProvisionFirstAdminOutcome {
        bool ok{false};          ///< false on a genuine store/query failure OR an invalid
                                  ///< username (see `err` either way) — only the ordinary
                                  ///< "not the first account" no-op leaves this true
        bool provisioned{false}; ///< true iff THIS call actually created the account+grant
        std::string username;    ///< the identity provisioned; meaningful iff `provisioned`
        std::optional<std::uint64_t> new_gen; ///< present iff `provisioned` and commit confirmed
        std::string err;
    };

    /// Third `RbacAdminAuthorityOwner` consumer (fresh-install RBAC-safe-by-
    /// default bootstrap). ONE transaction: inserts the FIRST `auth.users`
    /// row (the exact `WHERE NOT EXISTS (SELECT 1 FROM auth.users)` shape
    /// `AuthDB::seed_admin_if_empty` uses, under the SAME
    /// `kSeedAdminLockSql` advisory lock, auth_db.cpp) and, ONLY if that
    /// INSERT actually returned a row, grants that exact username
    /// `Administrator` and bumps generation — account and grant land
    /// atomically, so a crash between the two can never leave an account
    /// with no grant and no future boot able to fix it (the table would no
    /// longer be empty). If the INSERT returns zero rows (another
    /// replica/call already won, or the table was never empty), this is NOT
    /// an error: `ok=true`, `provisioned=false`. `main.cpp` calls this as
    /// the SOLE production seeder — `AuthDB::seed_admin_if_empty` is not
    /// called there at all (see that method's own doc comment for why it
    /// stays exported regardless, for AuthDB's own tests). Rejects an
    /// invalid `username` (the same `is_valid_username` check
    /// `seed_admin_if_empty` also runs) before touching the database — this
    /// is the only production validator now that `seed_admin_if_empty` has
    /// no production caller.
    ProvisionFirstAdminOutcome provision_first_admin(const std::string& username,
                                                      const std::string& password_hash,
                                                      const std::string& salt_hex) const;

    /// #4966: the guarded soft delete behind `AuthManager::remove_user_checked`. ONE
    /// transaction, in order:
    ///   0. a transaction-local `lock_timeout` (`kDefaultLifecycleLockTimeout`, 2000 ms, see rbac_store.hpp), as the FIRST
    ///      statement, so every lock wait below is bounded;
    ///   1. `rbac_enabled` FOR UPDATE (fixes the regime for this transaction and serialises every
    ///      guarded lifecycle write and the enforcement toggle);
    ///   2. the counted Administrator grant set FOR UPDATE OF pr (`ORDER BY pr.principal_id`), in
    ///      BOTH regimes, so a concurrent `unassign_role` of any counted grant waits and re-counts;
    ///   3. the target's OWN grant row FOR UPDATE, before any `auth.users` write (it catches a
    ///      grant committed after step 2's snapshot, and never inverts the lock order);
    ///   4. the target's `auth.users` row FOR UPDATE, only when it is an active local `role='admin'`
    ///      account (the column floor's membership test);
    ///   5. the soft delete (`auth_sql::soft_delete_user_in_txn`); an unknown or already-inactive
    ///      account matched nothing, so the transaction commits empty (`kNotFound`);
    ///   6. GRANT floor, RBAC ON only: a SEPARATE statement (fresh READ COMMITTED snapshot that also
    ///      sees this transaction's own write) recounts the authenticatable Administrator grants,
    ///      only when the target was a counted grant or held a grant at all; zero refuses;
    ///   7. COLUMN floor, BOTH regimes: a separate recount of the active local `role='admin'`
    ///      accounts, only when the target was one; zero refuses;
    ///   8. in `SessionGenerationMode::kBumpSessionGeneration` only, as the LAST statement, the
    ///      session write-generation bump (`session_sql::bump_generation_in_txn`), reached only
    ///      when an account was deactivated. A failed bump aborts the transaction (the account
    ///      stays active, `kStoreFailure`).
    /// A refusal rolls the whole transaction back (`kLastAdministratorRefused`, the account is
    /// still active). The floors are independent and a refusal from either aborts. Each rejects
    /// only a mutation that removes a member of ITS population and leaves it empty: a population
    /// that is already empty never blocks an unrelated deactivation, and a target outside a
    /// population is never refused on its account. Why two floors: under RBAC OFF a column admin
    /// can assign a grant to themselves and enable enforcement in-band, so losing the last grant
    /// holder is never a strand (and applying the grant floor there would refuse deactivating
    /// the bootstrap admin, the sole grant holder, while other column admins exist); under ON a
    /// grant-only holder cannot reach Settings, so the column population cannot be regenerated
    /// in-band. Neither floor proves anyone can sign in (lockout, MFA, sso-only accounts and IdP
    /// state are outside it). A PG deadlock-detector or `lock_timeout` abort is `kStoreFailure`,
    /// never a hang or a half-applied write.
    /// Not closed (disclosed): a grant INSERTed for the target after step 3 is not seen by this
    /// transaction; it lands on an account that is inactive once this commits, which
    /// `kAuthenticatableAdminGrantsFrom` does not count.
    /// `session_mode` is required (no default) and states whether a `SessionStore` is wired; see
    /// `SessionGenerationMode`. With `kNoSessionStore` the transaction touches no `session_store`
    /// object.
    /// A `username` that `is_valid_username` rejects (empty, over 64 bytes, an embedded NUL or any
    /// other character outside `[A-Za-z0-9._-]`) can never be a stored account: it answers
    /// `kNotFound` before any statement runs, as does `set_local_role`. `deactivate_account` and
    /// `set_local_role` stay USERNAME-ONLY: an `oidc:`/`saml:` sign-in row has no product path
    /// that deactivates it or sets its role column. `would_strand_last_administrator` below is
    /// wider (it accepts an SSO principal id).
    [[nodiscard]] AccountDeactivationResult
    deactivate_account(const std::string& username, SessionGenerationMode session_mode) const;

    /// #4966: the guarded role-column write behind `AuthManager::update_role_checked`. ONE
    /// transaction: the transaction-local `lock_timeout`; `rbac_enabled` FOR UPDATE on EVERY call
    /// (RBAC ON included; the value is not read, the lock is the point: it serialises this write
    /// against `deactivate_account` and `set_enforcement`); then the target's `auth.users` row
    /// FOR UPDATE, which classifies the call (absent = `kNotFound`; already the requested role =
    /// `kUnchanged`, nothing written; an INACTIVE row asked to become `admin` =
    /// `kInactivePromotionRefused`, nothing written). The write is
    /// `auth_sql::set_role_in_txn` (`match_inactive` only when demoting, so an inactive elevated
    /// account can be demoted but never promoted). Only when an ACTIVE admin was demoted, a
    /// SEPARATE recount of the active local admins runs after the write; zero rolls it back
    /// (`kLastAdministratorRefused`). The COLUMN floor only: no `principal_roles` lock is taken,
    /// because a role write never changes `is_active` and so cannot move the authenticatable
    /// GRANT population. Lock order `rbac_enabled` -> one `auth.users` row, a strict subsequence
    /// of the banner order.
    [[nodiscard]] LocalRoleChangeResult set_local_role(const std::string& username,
                                                       auth::Role role) const;

    /// #4966: read-only, lock-free, best-effort twin of `deactivate_account`'s two floor checks,
    /// so a caller can decline BEFORE irreversible related work. It is an early refusal, NOT a
    /// guarantee that credentials are unchanged afterwards: two admins can both pass it and both
    /// revoke, one deletion then being refused; a grant removal or a demotion can invalidate a
    /// pass; the reads are separate autocommit statements on one lease (point-in-time per
    /// statement, not one snapshot). Reuses the same population readers the guard and
    /// `regime_authority` use, and the same regime split: the grant floor is evaluated under
    /// RBAC ON only, the column floor in both. The argument may be an SSO principal id
    /// (`is_valid_principal`: an `oidc:`/`saml:` id): a provisioned, active `oidc:` row holding
    /// the only `Administrator` grant is a counted member (a `saml:` row never is: the population
    /// excludes `identity_source = 'saml'`) of the grant floor, so the answer is true
    /// for it under RBAC ON. An id `is_valid_principal` rejects can never be a stored account and
    /// answers `ok` with `would_strand` false. It reuses `kAuthenticatableAdminGrantsFrom`; no
    /// second copy of that join exists.
    ///
    /// The SSO arm is an ADVISORY TWIN of the unassign guard and has no production SSO-id caller
    /// today: SCIM deprovisioning passes slugs, and the settings route validates a username before
    /// it asks. It is kept in lockstep with the guard's population so a future caller inherits the
    /// same answer. An SSO row stays active, and so counted, until something deactivates it:
    /// no product path does, and deprovisioning revokes credentials only.
    [[nodiscard]] WouldStrandResult would_strand_last_administrator(const std::string& username) const;

    /// #5182: does the SSO principal `principal_id` hold administrator authority right now?
    /// `kHeld` needs all of: a user-type `Administrator` grant on an active `identity_source =
    /// 'oidc'` account (`kAuthenticatableAdminGrantsFrom`), and a stored administrator-group fact
    /// that was asserted within `max_fact_age` of the DATABASE clock, under `configured_issuer`,
    /// naming `configured_admin_group` by the same exact-byte rule as
    /// `auth::resolve_role_from_groups` (compared in C++, never by SQL collation).
    ///
    /// `kNoGrant`: the grant or account condition fails, including an id that is not a valid
    /// `oidc:` principal. `kNoGroupFact`: those hold but the fact does not (absent, another
    /// group, another issuer, too old), or `configured_admin_group` / `configured_issuer` is
    /// empty or holds a NUL, or `max_fact_age` is not positive. This method applies no default
    /// age: the caller passes the effective limit. `kUnavailable`: no connection or a failed
    /// query. One autocommit statement on one lease, no lock and no cache. The configuration
    /// checks run before the read, so they answer `kNoGroupFact` even for a principal with no
    /// grant.
    [[nodiscard]] SsoAdminAuthority
    sso_principal_admin_authority(const std::string& principal_id,
                                  const std::string& configured_admin_group,
                                  const std::string& configured_issuer,
                                  std::chrono::seconds max_fact_age) const;

private:
    friend class RbacStore;
    explicit RbacAdminAuthorityOwner(
        pg::PgPool& pool,
        std::chrono::milliseconds lifecycle_lock_timeout = kDefaultLifecycleLockTimeout)
        : pool_(pool), lifecycle_lock_timeout_(lifecycle_lock_timeout) {}

    pg::PgPool& pool_;
    /// The transaction-local `lock_timeout` `deactivate_account` / `set_local_role` install as
    /// their first statement. Set by `RbacStore` from its own constructor parameter.
    std::chrono::milliseconds lifecycle_lock_timeout_;
};

} // namespace yuzu::server
