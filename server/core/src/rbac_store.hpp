#pragma once

/// @file rbac_store.hpp
/// Authorization substrate — role definitions, role→permission grants,
/// principal→role assignments, RBAC groups + membership, and the global
/// `rbac_enabled` flag. Born on SQLite (`rbac.db`), migrated to PostgreSQL
/// (ADR-0006/0007/0008/0009/0012, schema `rbac_store`; migration ADR-0041).
/// The LARGEST and highest-blast-radius store on the ladder: a migration
/// defect here is a FLEET-WIDE authorization failure.
///
/// Substrate contract (ADR-0008/0012): holds a `pg::PgPool&`, migrates at
/// construction on a pinned lease, schema-qualifies every runtime statement
/// (`rbac_store.roles`). No `sqlite3_changes()` (#1033) — mutators use
/// `RETURNING` / `PQcmdTuples`.
///
/// Failure posture (ADR-0041), the load-bearing invariant:
///  - **Authz reads FAIL CLOSED.** `check_permission` /
///    `check_scoped_permission` / `holds_permission_via_any_group` keep their
///    `bool`/DENY-on-error contract: a
///    store-not-open, pool-acquire timeout, or query error returns `false`
///    (deny), NEVER `true`. The list/scope reads return the empty /
///    most-restrictive result on degrade. Callers that must distinguish
///    "denied" from "store degraded" (403 vs 503) use the `_checked`
///    (`std::expected`) accessors — the plain `bool`/vector paths stay
///    deny-on-error so no chokepoint can regress to fail-open.
///  - **Permission cache → shared durable generation token.** The
///    process-local `write_generation_` becomes a durable
///    `rbac_meta.write_generation` counter bumped IN THE SAME TXN as every
///    mutation. Each replica keeps its in-process `perm_cache_` but validates
///    it against the durable generation, refreshed at most once per
///    `kRbacGenerationRefreshMs`; on a generation change (a mutation on ANY
///    replica) or on ANY generation-read error it clears the cache (fail
///    toward "assume changed", never extend trust). Bounds cross-replica
///    stale-allow to the refresh interval.
///  - **`migrate_from_sqlite()` retired (#3623, ADR-0041 Update).** No
///    production fleet ever ran a pre-Postgres build of this store, so the
///    mandatory, read-back-verified `rbac_enabled`-flag-first backfill it
///    implemented never had real legacy data to protect. `server.cpp` now
///    runs `legacy_sqlite_probe::warn_if_legacy_rows` over `rbac_config`
///    (the legacy table holding the enabled flag — the row that matters
///    most) plus `securable_types`/`operations`/`roles`/`role_permissions`/
///    `principal_roles`/`groups`/`group_members` instead — silent unless
///    real rows are found, never blocks boot.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu {
class MetricsRegistry;
class Histogram;
}

namespace yuzu::server::pg {
class PgPool;
}

namespace yuzu::server {

class ManagementGroupStore; // forward declaration

/// Error strings the `RbacStore` read accessors return in `std::unexpected` when the read
/// cannot be answered. They are a CONTRACT with `authz::ceiling_degrade_reason`
/// (authz_gates.cpp), which maps a failed ceiling read to a `yuzu_server_rbac_read_degrade_total`
/// reason label by matching these prefixes: every producer and that mapping use these
/// constants, never a re-typed literal. (`kRbacErrMgmtGroupReadDegraded` below is the one
/// exception: that mapping never sees it.) A failed query is `"query failed: "` followed by the
/// libpq message and has no constant (it is the label mapping's fallthrough).
inline constexpr std::string_view kRbacErrStoreNotOpen = "rbac store not open";
inline constexpr std::string_view kRbacErrPoolAcquireTimeout = "pool acquire timeout";
inline constexpr std::string_view kRbacErrCircuitBreakerOpen = "circuit breaker open";
/// The enforcement state itself could not be confirmed (a stale cached-disabled view, or a missing
/// grant while the stored setting is not on). Three producers: `engine_grant_checked`, which then
/// attempts no grant read, `schedule_arming_permitted` (schedule_arming_check.hpp), which reads
/// the grant and returns this when the principal holds none, and
/// `RbacStore::check_permission_confirmed`, which returns it for a missing grant when the stored
/// RBAC setting, read in the same statement as the grant, is not on.
inline constexpr std::string_view kRbacErrEnforcementUnconfirmed =
    "rbac enforcement state unconfirmed";
/// `check_scoped_permission_checked` (#3739): the scoped decision needed the management-group
/// store (`get_assignments_for_principal` via `resolve_perm_groups`, `get_agent_groups`,
/// `get_ancestor_ids`) and that read degraded (ADR-0042). The exact reason (`store_not_open` /
/// `pool_acquire_timeout` / `query_error`) is carried by
/// `yuzu_server_mgmt_group_read_degrade_total{reason}`, not by this text. NOT consumed by
/// `authz::ceiling_degrade_reason` (the ceiling path never reaches the scoped check); its only
/// consumer is the audit-source label in `AuthRoutes::require_scoped_permission`.
inline constexpr std::string_view kRbacErrMgmtGroupReadDegraded = "management group read degraded";

/// Answer of `RbacStore::sso_principal_admin_authority` (#5182): may an `oidc:` principal's
/// token be treated as an administrator's. Only `kHeld` is a yes; a caller maps every other
/// value to "not an administrator".
enum class SsoAdminAuthority {
    kHeld,        ///< grant, active OIDC account and a fresh matching group fact
    kNoGroupFact, ///< grant and account hold, but no fresh matching fact (or OIDC not configured)
    kNoGrant,     ///< no user-type Administrator grant on an active OIDC-sourced account
    kUnavailable, ///< the store could not answer
};

struct RbacRole {
    std::string name;
    std::string description;
    bool is_system{false};
    int64_t created_at{0};
};

struct Permission {
    std::string role_name;
    std::string securable_type;
    std::string operation;
    std::string effect; // "allow" or "deny"
};

struct PrincipalRole {
    std::string principal_type; // "user", "group", or "engine" (PR 4.2, design §4.1)
    std::string principal_id;
    std::string role_name;
};

struct RbacGroup {
    std::string name;
    std::string description;
    std::string source; // "local", "ad", "entra"
    std::string external_id;
    int64_t created_at{0};
};

/// Membership counts changed by a `reconcile_idp_memberships` call — how many
/// asserted memberships were newly ADDED and how many stale memberships were
/// REMOVED. Both are 0 for a no-op reconcile (the asserted set exactly
/// matched what was already on record), which callers use to skip writing a
/// provisioning audit row for a login that changed nothing. #1832 hardening.
struct ReconcileResult {
    size_t added{0};
    size_t removed{0};
};

/// Discriminated result of `RbacStore::authorize_list_read` — the ADR-0017
/// admit-then-filter list gate for per-agent list/fan-out reads.
enum class ListReadDecision {
    DenyAll,     ///< no grant anywhere — 403 (REST) / empty (dashboard); or a failed read (see read_failed)
    AdmitAll,    ///< global grant, or RBAC loaded-and-disabled → unfiltered read
    AdmitScoped, ///< management-group-confined — read ONLY `visible_agents`
};

struct ListReadAuthorization {
    ListReadDecision decision{ListReadDecision::DenyAll}; ///< fail-closed default (INV-1)
    /// Populated ONLY for `AdmitScoped`; the management-group-visible agent set
    /// (possibly empty ⇒ zero rows, INV-2). Left empty for Deny/AdmitAll.
    std::vector<std::string> visible_agents;
    /// True ONLY when `decision` is `DenyAll` because a READ failed (the global-grant read, the
    /// permission-group resolution, the subtree expansion, or a store that is not wired or not
    /// open), as opposed to a
    /// genuine "no grant". It is still `DenyAll` (INV-1/INV-5: a failed read never admits); the
    /// flag lets a caller answer a retryable 503 instead of a 403 it cannot tell from "this
    /// caller holds no grant" - and, above all, never SERVE a list to a caller the check did
    /// not clear. A caller that ignores it behaves exactly as before.
    bool read_failed{false};
};

/// Result of a successful `RbacStore::set_rbac_enforcement` call.
struct RbacEnforcementTransition {
    bool previous_enabled{false};   ///< durable value read under the row lock
    bool enabled{false};            ///< durable value after the call
    bool changed{false};            ///< false = already in the requested state (no write, no bump)
    std::int64_t post_transition_administrators{0}; ///< enable: authenticatable Administrator
                                                     ///< grants; disable: active local
                                                     ///< role=admin accounts
};

/// Outcome of `RbacStore::check_caller_authorized_under_current_regime` —
/// see that method's own doc comment for the full reasoning (Gate 8 HIGH:
/// `assign_role`/`unassign_role` share `set_rbac_enforcement`'s exact
/// cross-replica cache-staleness root cause). A tri-state, matching
/// `RbacAdminGate`'s own shape (`rbac_admin_predicate.hpp`) rather than
/// collapsing "denied" and "could not confirm" into one boolean.
enum class RbacRegimeAuthority {
    kAuthorized,    ///< caller holds authority under the regime read fresh, right now
    kNotAuthorized, ///< caller confirmed NOT in that regime's authority set — 403-class
    kUnavailable,   ///< could not confirm (pool/query failure) — 503-class, NEVER treat as
                    ///< either of the above
};

namespace auth {
enum class Role; // yuzu/server/auth_types.hpp (the column values 'user' / 'admin')
}

/// How `RbacStore::deactivate_account` treats the durable session write-generation. There is
/// deliberately no default: every caller states it, so a deactivation can never silently skip
/// telling the session caches that an account went inactive.
enum class SessionGenerationMode {
    kBumpSessionGeneration, ///< bump `session_store.session_meta` `write_generation` in the
                            ///< deactivation transaction (a `SessionStore` is wired)
    kNoSessionStore,        ///< touch no `session_store` object (no `SessionStore` is wired)
};

/// Outcome of `RbacStore::deactivate_account` (#4966). A closed answer, never a flag pair.
struct AccountDeactivationResult {
    enum class Kind {
        kDeactivated,              ///< an active account was soft-deleted and the transaction committed
        kNotFound,                 ///< unknown or ALREADY inactive: nothing was written (idempotent)
        kLastAdministratorRefused, ///< removing this member would exhaust a protected population;
                                   ///< the transaction rolled back, the account is still active
        kStoreFailure,             ///< pool/txn/query/lock-timeout failure or an unconfirmed commit:
                                   ///< 503-class. Nothing is promised about the row (see `err`)
    };
    Kind kind{Kind::kStoreFailure};
    std::string err; ///< store-level failure text; empty unless `kind == kStoreFailure`
};

/// Outcome of `RbacStore::set_local_role` (#4966).
struct LocalRoleChangeResult {
    enum class Kind {
        kChanged,                  ///< the role column was rewritten and the transaction committed
        kUnchanged,                ///< the row already held the requested role: nothing written
        kNotFound,                 ///< no such account (an inactive one is found, see below)
        kInactivePromotionRefused, ///< an INACTIVE account asked to become `admin`: nothing written
        kLastAdministratorRefused, ///< demoting this ACTIVE admin would leave no active local
                                   ///< `role='admin'` account; rolled back, the role is unchanged
        kStoreFailure,             ///< as `AccountDeactivationResult::Kind::kStoreFailure`
    };
    Kind kind{Kind::kStoreFailure};
    std::string err; ///< store-level failure text; empty unless `kind == kStoreFailure`
};

/// Result of `RbacStore::would_strand_last_administrator`, the read-only advisory twin of the
/// `deactivate_account` guard. BEST-EFFORT: a point-in-time read per statement, never a lock and
/// never a guarantee that the write which follows will pass or fail the same way.
struct WouldStrandResult {
    bool ok{false};           ///< false: could not be answered (pool/query failure); see `err`
    bool would_strand{false}; ///< meaningful only when `ok`
    std::string err;
};

/// Refusal/failure of `RbacStore::set_rbac_enforcement`.
struct RbacEnforcementError {
    enum class Kind {
        kStoreFailure,      ///< pool/txn/query failure, absent or non-canonical flag row → 503-class
        kCallerNotSurvivor, ///< the caller would not remain a durable administrator under the
                            ///< DESTINATION regime → 409-class (a post-transition survival
                            ///< conflict — the transition itself is legitimate, but this
                            ///< particular caller would be locked out by it)
        kCallerNotAuthorizedUnderCurrentRegime, ///< Gate 7 Fix 1 (security-guardian,
                                                 ///< cross-replica cache staleness): the caller
                                                 ///< does not hold authority under the SOURCE
                                                 ///< (durably current, freshly re-read) regime —
                                                 ///< a plain authority failure, not a survival
                                                 ///< conflict → 403-class. Only ever evaluated on
                                                 ///< a real transition (never the idempotent
                                                 ///< no-op path — see set_rbac_enforcement's own
                                                 ///< doc comment).
    };
    Kind kind{Kind::kStoreFailure};
    std::string message; ///< human-readable; no caller-supplied text is ever embedded
};

/// Production bound on every lock wait inside the #4966 account-lifecycle transactions
/// (`deactivate_account` / `set_local_role`) and the user Administrator `unassign_role`, installed
/// as a transaction-local `lock_timeout`.
/// `RbacStore`'s constructor takes it as a parameter so a test can shorten it; nothing in
/// production passes anything but this default.
inline constexpr std::chrono::milliseconds kDefaultLifecycleLockTimeout{2000};
/// The accepted range of the lifecycle lock bound; the constructor clamps into it. The floor is
/// 1 ms because Postgres reads `lock_timeout = 0` as "no bound" and a negative value is a
/// statement error. The ceiling is 60 s because Postgres rejects a `lock_timeout` above 2^31-1 ms
/// (a statement error that would fail every guarded write) and because a bound longer than the
/// pool's own statement bound would pin a pooled connection for no benefit.
inline constexpr std::chrono::milliseconds kMinLifecycleLockTimeout{1};
inline constexpr std::chrono::milliseconds kMaxLifecycleLockTimeout{60000};

class RbacStore {
public:
    /// Borrows the shared pool and runs the `rbac_store` schema migration on a
    /// pinned lease, then seeds defaults + loads the durable enabled flag.
    /// `is_open()` is false if the lease was empty or the migration failed
    /// (fail-closed, every authz read then DENIES, the right posture for the
    /// authorization substrate). `lifecycle_lock_timeout` bounds the lock waits of the
    /// account-lifecycle guard (#4966) and of the user Administrator `unassign_role`; the default
    /// is the production value and is a constructor parameter, never a mutable member, so it is
    /// fixed for the store's lifetime. The value is
    /// clamped into [`kMinLifecycleLockTimeout`, `kMaxLifecycleLockTimeout`] (1 ms to 60000 ms):
    /// below the floor Postgres would read 0 as "no bound" or reject a negative value, above the
    /// ceiling it would reject a value over 2^31-1 ms.
    explicit RbacStore(pg::PgPool& pool, std::chrono::milliseconds lifecycle_lock_timeout =
                                             kDefaultLifecycleLockTimeout);
    ~RbacStore();

    RbacStore(const RbacStore&) = delete;
    RbacStore& operator=(const RbacStore&) = delete;
    RbacStore(RbacStore&&) = delete;
    RbacStore& operator=(RbacStore&&) = delete;

    [[nodiscard]] bool is_open() const noexcept { return open_; }

    /// Wire a metrics registry for `yuzu_server_rbac_read_degrade_total{reason}`.
    /// Set ONCE during single-threaded startup before serving; read without
    /// synchronisation on serving threads. Null (the
    /// default, e.g. unit tests) disables emission; every emit site is guarded.
    /// Also resolves and caches `authz_check_seconds_hist_` here (#2703 Gate 7
    /// item Commit B) — a `Histogram&` obtained from a `MetricsRegistry` is
    /// stable for that registry's lifetime (`MetricFamily` stores instances in
    /// an `unordered_map`, which the standard guarantees does not invalidate
    /// references on insertion/rehash), so resolving it once here, rather than
    /// by name on every `check_permission()` call, is safe as long as the
    /// pointer is never read before this has run. It is deliberately NOT a
    /// function-local `static`: a static would bind to whichever
    /// `MetricsRegistry` happened to call first and keep writing into it for
    /// every later `RbacStore` instance/registry pairing — silently wrong
    /// under multiple registries (e.g. sequential unit tests, each with its
    /// own short-lived registry), and a dangling write once the first
    /// registry is destroyed.
    void set_metrics(yuzu::MetricsRegistry* m) noexcept;

    // ── Global toggle ────────────────────────────────────────────────────
    /// The cached view of the durable `rbac_enabled` flag, refreshed at most
    /// once per `kRbacGenerationRefreshMs`. Raw and NOT fail-closed on its
    /// own: a failed refresh leaves this returning whatever was last
    /// observed, which can be a stale `false` while the durable flag has
    /// since flipped `true` elsewhere (#2703).
    /// Confinement-critical callers MUST use `rbac_enforcement_in_effect()`
    /// instead, which additionally fails closed on a degraded view — this
    /// raw accessor is for callers that only display or log the toggle.
    bool is_rbac_enabled() const;

    /// UNGUARDED seed/test primitive: writes the durable flag unconditionally,
    /// with no last-administrator/caller-survives guard of any kind. Reports
    /// the write outcome; deliberately NOT `[[nodiscard]]` — ~70 existing test
    /// call sites across `tests/unit/server/` seed with this deliberately
    /// UNguarded ("enforcement in effect; no roles/grants created") and a
    /// nodiscard would force every one of them into a discard/REQUIRE wrapper
    /// for a test-only primitive (`meson.build` sets `werror=false`, so the
    /// warning would never fail a build, only add 20 files of noise). NEW
    /// callers (including new tests) MUST still check the result explicitly.
    /// NEVER call this from a route or MCP handler — the production,
    /// caller-survives-guarded path is `set_rbac_enforcement` below.
    std::expected<void, std::string> set_rbac_enabled(bool enabled);

    /// THE route/MCP-callable toggle. On a REAL transition (requested state
    /// differs from the durable, freshly-locked current state), refuses
    /// (without writing) unless the CALLER (`caller_username`) passes BOTH:
    ///
    ///  1. A SOURCE-regime authority check (Gate 7 Fix 1) — the caller must
    ///     hold authority under the regime that is durably true RIGHT NOW:
    ///     an authenticatable fleet-wide `Administrator` grant while
    ///     currently ON, or the caller's own local `role='admin' AND
    ///     is_active` while currently OFF. This exists because the outer
    ///     `is_rbac_administrator` gate (the route/MCP-handler's own
    ///     admission check) reads a replica-LOCAL cached view of the flag
    ///     that can lag a real commit by up to `kRbacGenerationRefreshMs` —
    ///     this route is the thing that FLIPS the value that gate reads, so
    ///     it cannot rely on that gate as its sole regime check for itself.
    ///  2. A DESTINATION-regime survival check (pre-existing) — would the
    ///     caller remain a durable administrator AFTER the switch: enabling
    ///     requires an authenticatable fleet-wide `Administrator` grant;
    ///     disabling requires the caller's own local `role='admin' AND
    ///     is_active`.
    ///
    /// Both checks run INSIDE the same transaction as the flag write, under
    /// the `rbac_meta` row lock and (enable direction only) the same `FOR
    /// UPDATE OF pr` lock `unassign_role` takes over the identical candidate
    /// rows — the enable direction's membership/count are decided FROM that
    /// locked result set, never a second, unlocked query. The disable
    /// direction's source check reads the same `principal_roles` rows
    /// WITHOUT locking them (`list_authenticatable_admin_grants`) — a real
    /// transition never needs BOTH the locked and unlocked reads of the same
    /// set, because source and destination regimes are always opposite on a
    /// genuine transition. See the .cpp for the full rule, including the
    /// accepted point-in-time (not enduring) nature of BOTH the destination
    /// guarantee AND the disable direction's lock-free source check — the
    /// same property, not a stricter one, since the source check is also an
    /// unlocked read observed inside this transaction, never "still holds it
    /// at commit."
    ///
    /// Idempotent: requesting the current state returns `changed=false`
    /// WITHOUT evaluating either guard or bumping `write_generation` — this
    /// is a DELIBERATE, tested contract (a caller with no authority at all
    /// may still learn "already in that state"), not an oversight; the
    /// source-regime check above is reached only past that early return.
    [[nodiscard]] std::expected<RbacEnforcementTransition, RbacEnforcementError>
    set_rbac_enforcement(bool enabled, const std::string& caller_username);
    /// True when the cached `rbac_enabled` view is no longer trustworthy —
    /// checked as: `!generation_valid_` (a refresh attempt actually completed
    /// and found itself past `kRbacStaleServeBoundMs`), OR, independently,
    /// the last successful refresh is more than `kRbacStaleServeBoundMs`
    /// (bounded stale-serve, #2703 Gate 7, an operator-adjudicated
    /// availability-vs-strictness tradeoff) in the past even with NO refresh
    /// attempt ever completing — e.g. one stuck in flight on PG-side lock
    /// contention (#3016) for longer than the bound (G11-CPPEXPERT-B2, #2703
    /// Gate 8). This is an OR of two independent triggers, not an AND — a
    /// refresh failure shorter than the bound does NOT degrade the view — the
    /// cache keeps serving last-known-good state through a short blip rather
    /// than dropping trust on every transient Postgres timeout.
    /// `rbac_enforcement_in_effect()` treats a genuinely degraded view the
    /// same as "enabled" — a refresh failure that HAS exceeded the bound must
    /// not extend trust in a cached `false` any more than it may extend trust
    /// in a cached permission verdict (ADR-0041 "must NOT extend trust").
    /// Implemented via `generation_view_stale_locked()`, which is also the
    /// chokepoint `check_permission()` uses for its own perm-cache trust
    /// decision — do not reintroduce a second, divergent copy of this check.
    [[nodiscard]] bool rbac_enabled_view_degraded() const;

    /// The cached enforcement flag and the staleness of the view it comes from, read together.
    struct EnforcementView {
        bool enabled = false; ///< the cached `rbac_enabled` flag.
        bool stale = true;    ///< `generation_view_stale_locked()` at the same moment.
    };

    /// One snapshot of the cached flag and its staleness, taken under a single hold of
    /// `cache_mtx_`. It does NOT refresh: it reports the view as it is now, so a caller that
    /// wants a refreshed view calls `is_rbac_enabled()` (or any permission read, which refreshes
    /// when due) first. It serves `rbac_enforcement_label`; a missing grant is not settled
    /// by it (see `check_permission_confirmed`).
    ///
    /// What the snapshot states: the flag and the staleness are read in one hold of `cache_mtx_`.
    /// The freshness clock behind `stale` advances when a refresh read the flag from the
    /// database (or the constructor's load did) and when a toggle published its own flag
    /// (`publish_local_toggle`). A local write to roles, grants or groups changes the cached
    /// generation and clears the permission cache, and does not advance the clock. Both writers
    /// of `rbac_enabled_` that run while readers do (the refresh's adoption of the durable flag
    /// and `publish_local_toggle`) hold `cache_mtx_`; the only other write is the constructor's
    /// load, before any reader exists.
    [[nodiscard]] EnforcementView enforcement_view() const;

    // ── Roles CRUD ───────────────────────────────────────────────────────
    /// LEGACY fail-soft: `list_roles_checked().value_or({})`. A degrade reads as
    /// an empty vector, indistinguishable from "no roles". Prefer the checked read.
    std::vector<RbacRole> list_roles() const;

    /// Authoritative variant: `unexpected(msg)` = closed store, pool-acquire
    /// timeout or query error (the last two bump
    /// `yuzu_server_rbac_read_degrade_total{reason}`); a value, possibly empty,
    /// is a fully-read result.
    std::expected<std::vector<RbacRole>, std::string> list_roles_checked() const;

    std::optional<RbacRole> get_role(const std::string& name) const;
    std::expected<void, std::string> create_role(const RbacRole& role);
    std::expected<void, std::string> update_role(const std::string& name,
                                                 const std::string& description);
    std::expected<void, std::string> delete_role(const std::string& name);

    // ── Permissions CRUD ─────────────────────────────────────────────────
    std::vector<Permission> get_role_permissions(const std::string& role_name) const;

    /// Authoritative variant of `get_role_permissions` (ADR-0012 read
    /// posture) for bulk-read consumers — e.g. the periodic-access-review
    /// export (`access_review_model.cpp`) — that must distinguish "this role
    /// genuinely grants no permissions" from "the store degraded". A bare
    /// vector conflates the two; `unexpected(msg)` here is a closed store,
    /// pool-acquire timeout, or a query error. A value (possibly empty) is a
    /// genuine, fully-read result.
    std::expected<std::vector<Permission>, std::string>
    get_role_permissions_checked(const std::string& role_name) const;

    /// Bulk variant of `get_role_permissions_checked` — every row in
    /// `role_permissions`, for every role, in ONE query. Same fail-closed
    /// posture as the other `_checked` accessors.
    std::expected<std::vector<Permission>, std::string>
    list_all_role_permissions_checked() const;

    std::expected<void, std::string> set_permission(const Permission& perm);
    /// Revokes by DELETEing the role_permissions row (restoring the exact
    /// legacy contract — absence, not a 'deny' row) AND recording the
    /// revocation in `revoked_seed_defaults`, a bookkeeping-only table
    /// consulted solely by `seed_defaults()`'s reseed so the built-in
    /// default cannot silently return on the next restart. Never an
    /// `effect='deny'` upsert: `check_permission()`/`check_scoped_permission()`/
    /// `authorize_list_read()` apply "deny overrides everything, across ALL
    /// of a principal's held roles" — a real deny row here would veto an
    /// allow the same principal holds via a DIFFERENT role, which the
    /// legacy store never did (see the implementation comment, #2703).
    /// `role_name`/`securable_type`/`operation` must already be valid FK
    /// targets (an unrecognised triple fails with `unexpected`).
    ///
    /// Has NO REST/MCP route today (#2703). Whoever wires one MUST audit
    /// both outcomes exactly as `assign_role`'s route wiring does — see
    /// `rest_api_v1.cpp`'s `engine_principal.role.assigned` denied/success
    /// pair (~line 2277-2299) for the precedent: audit the denial with its
    /// specific reason before the uniform client-facing error, then audit
    /// success separately.
    std::expected<void, std::string> remove_permission(const std::string& role_name,
                                                       const std::string& securable_type,
                                                       const std::string& operation);

    // ── Principal-role assignments ────────────────────────────────────────
    std::vector<PrincipalRole> get_principal_roles(const std::string& principal_type,
                                                   const std::string& principal_id) const;

    /// Authoritative variant of `get_principal_roles` — same posture as
    /// `get_role_permissions_checked`.
    std::expected<std::vector<PrincipalRole>, std::string>
    get_principal_roles_checked(const std::string& principal_type,
                                const std::string& principal_id) const;

    /// Bulk variant of `get_principal_roles_checked` — EVERY `(principal_type,
    /// principal_id, role_name)` grant row on record, across all three
    /// principal types, in ONE query. This is the authoritative set: the grant
    /// table, not any roster, is the source of truth for "who currently holds
    /// a role". Same fail-closed posture as the other `_checked` accessors.
    std::expected<std::vector<PrincipalRole>, std::string>
    list_all_principal_roles_checked() const;

    std::vector<PrincipalRole> get_role_members(const std::string& role_name) const;

    /// Shared assignment guard called by BOTH `RbacStore::assign_role` AND
    /// `ManagementGroupStore::assign_role` — a single chokepoint per design
    /// §4.2 "no admin, ever" so a future assignment call site can never
    /// re-derive its own, possibly looser, copy. Deliberately static/
    /// DB-independent (name-based, not an `is_system` lookup).
    ///
    /// - Any `principal_type` other than `"engine"` is a no-op pass.
    /// - `principal_type == "engine"` REQUIRES `principal_id` to carry the
    ///   reserved `"engine:<slug>"` namespace (§3.3).
    /// - `principal_type == "engine"` REJECTS `role_name` naming a built-in
    ///   full-access role ("Administrator" or the literal "admin").
    static std::expected<void, std::string> validate_assignment(const std::string& principal_type,
                                                                 const std::string& principal_id,
                                                                 const std::string& role_name);

    /// Gate 8 HIGH (security-guardian): `assign_role`/`unassign_role` take
    /// no caller identity and perform no equivalent of
    /// `set_rbac_enforcement`'s own source-regime check (Gate 7 Fix 1) — a
    /// caller admitted by `is_rbac_administrator` under a STALE cached view
    /// of `rbac_enabled_` (which can lag a real commit by up to
    /// `kRbacGenerationRefreshMs`, or the wider `kRbacStaleServeBoundMs`
    /// while degraded) could mint or revoke a DURABLE `principal_roles`
    /// Administrator grant — unlike the toggle's own transient window, this
    /// persists indefinitely once written.
    ///
    /// Deliberately NOT a parameter added to `assign_role`/`unassign_role`
    /// themselves — those are store-level primitives with many existing
    /// direct-store-level tests that neither supply nor need a caller
    /// identity; forcing one on would churn every one of them for a check
    /// that is really about REST/MCP call-CONTEXT, not store-level
    /// semantics. This is instead a HANDLER-level convenience: a FRESH,
    /// uncached, lock-free read of the durable `rbac_enabled` flag,
    /// followed by a membership check against whichever authority set that
    /// regime requires — reusing the SAME two sets
    /// `set_rbac_enforcement`'s own source-regime check reads
    /// (`list_authenticatable_admin_grants` while durably on,
    /// `list_active_local_admin_accounts` while durably off), never a third
    /// copy of that logic. Call this AFTER `is_rbac_administrator` and
    /// BEFORE `assign_role`/`unassign_role`, at all four call sites (REST
    /// `POST`/`DELETE .../rbac/roles/{name}/assignments`, MCP
    /// `assign_rbac_role`/`unassign_rbac_role`).
    ///
    /// Point-in-time, not enduring — the SAME accepted residual
    /// `set_rbac_enforcement`'s own source/destination checks carry (#4966):
    /// the durable regime, or the caller's own authority, could change
    /// between this call returning and the actual mutation landing a moment
    /// later. This is not a new gap this method introduces; it is the same
    /// window every other caller-survives-style check in this file already
    /// accepts, just at a different call boundary (handler-to-store instead
    /// of store-internal).
    [[nodiscard]] RbacRegimeAuthority
    check_caller_authorized_under_current_regime(const std::string& caller_username) const;

    /// Takes no caller identity — any REST/MCP handler-layer caller acting on
    /// behalf of a human (`principal_type == "user"`) operator MUST call
    /// `check_caller_authorized_under_current_regime` (above) first and
    /// refuse before reaching here; this method itself enforces no
    /// equivalent check, so skipping that call site re-opens the exact
    /// cross-replica cache-staleness gap it exists to close.
    std::expected<void, std::string> assign_role(const PrincipalRole& pr);

    /// The guard's transaction lives in `RbacAdminAuthorityOwner`
    /// (rbac_admin_authority_owner.cpp), an ADR-0012 §3 query owner; this method
    /// delegates to it.
    ///
    /// A2 last-Administrator guard: when `role_name == "Administrator"`,
    /// refuses (and rolls back) a delete that would leave ZERO
    /// `principal_roles` rows naming `role_name = 'Administrator'` AND
    /// `principal_type = 'user'` for a genuinely AUTHENTICATABLE
    /// administrator — deliberately NOT a bare grant-row count. The guard
    /// JOINs `auth.users` (`u.username = pr.principal_id AND u.is_active`)
    /// so a pre-provisioned grant on a nonexistent username, or a
    /// deactivated/(soft-)deleted account, never counts as a "surviving"
    /// administrator — see rbac_admin_authority_owner.cpp for the full reasoning (this is safe
    /// only because `RbacStore` and `AuthDB` always share one PgPool in
    /// production, ADR-0006). Also matches
    /// `rbac_admin_predicate.hpp::is_rbac_administrator`'s gate exactly on
    /// the `principal_type` axis — it never resolves a group-held
    /// Administrator row either (a documented A2 scope exclusion),
    /// deliberately NOT `principal_type IN ('user', 'group')`. The count
    /// runs INSIDE the same transaction as the delete, under a
    /// `FOR UPDATE OF pr` row lock on the candidate `principal_roles` rows
    /// (the candidate `auth.users` rows are never locked; only the deleted
    /// principal's own row is, by the post-DELETE recheck), so two concurrent
    /// unassigns racing to remove the last two Administrator grants serialize
    /// instead of both observing "1 remaining" and both committing. The
    /// guard does NOT cover an `auth.users` row created concurrently for a
    /// pre-provisioned grant. (Deactivating a surviving Administrator is guarded
    /// separately by `deactivate_account`, which takes the same grant-row locks in the
    /// same order.) Every other
    /// role/principal_type combination — including both existing
    /// engine-only callers (the engine-principal unassign in `rest_api_v1.cpp`
    /// and `mcp_server.cpp`) — is unaffected by this guard and touches no `session_store`
    /// object: a pure idempotent DELETE, exactly as
    /// before (an Administrator grant held by a non-user principal still runs the
    /// candidate lock query but is never counted). The user Administrator removal alone
    /// ALSO ends the target's elevations in the same transaction: see
    /// `unassign_role_detailed` below. The
    /// refusal's error string always contains `kRbacLastAdminRefusalMarker`
    /// (below) — callers that need to distinguish this business-rule
    /// refusal from a genuine store/query failure match on that constant
    /// rather than inventing their own substring.
    ///
    /// Returns `true` iff a row was actually removed (idempotent — an
    /// unassign of a role the principal never held returns `false`, not an
    /// error) — surfaced so a caller's audit trail can distinguish an actual
    /// revoke from a no-op, rather than auditing both identically. This bool form delegates to
    /// `unassign_role_detailed`, so a user Administrator removal through it runs the same
    /// transaction (including the durable elevation clear) and the same post-commit local drop;
    /// only the cleared count is not returned. The production routes that must audit that count
    /// call `unassign_role_detailed`.
    ///
    /// Same caller-identity contract as `assign_role` above: takes none of
    /// its own, so a REST/MCP handler acting on behalf of a human operator
    /// MUST call `check_caller_authorized_under_current_regime` first.
    std::expected<bool, std::string> unassign_role(const std::string& principal_type,
                                                    const std::string& principal_id,
                                                    const std::string& role_name);

    /// What `unassign_role_detailed` reports on a committed unassign.
    struct UnassignResult {
        bool removed{false};         ///< a row was actually removed (same as `unassign_role`)
        int elevations_cleared{0};   ///< durable session rows whose elevation this unassign cleared
    };

    /// `unassign_role`, plus the number of durable elevations the transaction cleared (see below).
    /// `unassign_role` delegates here and keeps its bool-only signature.
    ///
    /// REMOVING A USER'S `Administrator` GRANT ENDS THAT USER'S LIVE JIT ELEVATION in the SAME
    /// transaction (the grant removal and the durable clear commit together or not at all; a
    /// clear/bump failure rolls the removal back and this returns the store error: fail closed).
    /// The durable clear is the DEFAULT; the only opt-out is
    /// `use_no_session_store_for_test()`. It does NOT stop a later re-elevation (`/elevate` checks
    /// eligibility, not the grant).
    ///
    /// The clear runs only when the DELETE removed a grant row (`removed`). Unassigning an
    /// Administrator grant the user does not hold is an idempotent no-op: it answers success with
    /// `removed == false` and `elevations_cleared == 0`, ends no elevation, and does not run the
    /// local drop. A user whose elevated access rests on eligibility alone (no grant) is not
    /// affected by this call; revoking elevation eligibility is what ends that access. (Pinned by
    /// the no-op unassign case in tests/unit/server/test_rbac_account_lifecycle_guard.cpp.)
    ///
    /// After a confirmed commit that removed a row, or after a failure with an empty error text
    /// (see the comment at the call site: that includes, but is wider than, a lost COMMIT
    /// acknowledgement), of a user Administrator unassign, the local-drop callback installed by
    /// `set_local_session_drop` runs once, OUTSIDE the transaction and with no lease held. A
    /// throw from the callback is caught here, logged and counted (`local_session_drop_failures`)
    /// and never changes the result. The production callback
    /// (`AuthManager::drop_local_sessions_of_user`) is `noexcept` and swallows and logs its own
    /// exceptions, so in production this catch is a defensive backstop that the production
    /// callback cannot reach; it is exercised by tests with a throwing callback.
    std::expected<UnassignResult, std::string>
    unassign_role_detailed(const std::string& principal_type, const std::string& principal_id,
                           const std::string& role_name);

    /// Install the in-process callback that drops this replica's cached sessions of one user
    /// (called with the username) after a user Administrator unassign, so the local cache does
    /// not keep serving the ended elevation until the next generation poll. Set ONCE during
    /// single-threaded startup before serving, read without synchronisation on serving
    /// threads (the `set_metrics` precedent); a second non-empty set is refused (returns false,
    /// first one stays). It is NEVER cleared at teardown: the callee must outlive every request
    /// thread. The callback must not block or call back into this store.
    bool set_local_session_drop(std::function<void(const std::string& username)> fn);

    /// Number of times the local-drop callback threw (the unassign still succeeded). A test and
    /// defence signal: it is not exported as a metric, and the production callback cannot move it
    /// (see `unassign_role_detailed`).
    [[nodiscard]] std::uint64_t local_session_drop_failures() const noexcept {
        return local_session_drop_failures_.load(std::memory_order_relaxed);
    }

    /// TEST-ONLY opt-out of the durable elevation clear: switches the unassign to
    /// `SessionGenerationMode::kNoSessionStore`, which issues no `session_store` SQL (for
    /// fixtures that have no `session_store` schema). Production code MUST NEVER call this
    /// (tests/test_session_account_gate_wiring.py pins it): a production store without the
    /// durable clear would answer success while the elevation survives.
    void use_no_session_store_for_test() noexcept {
        session_mode_ = SessionGenerationMode::kNoSessionStore;
    }

    /// Fresh-install RBAC-safe-by-default bootstrap (third
    /// `RbacAdminAuthorityOwner` consumer, same delegation shape as
    /// `unassign_role`/`set_rbac_enforcement` above). Inserts the FIRST
    /// `auth.users` row (iff the table is genuinely empty, TOCTOU-free via
    /// the same advisory lock `AuthDB::seed_admin_if_empty` uses) and grants
    /// that account `Administrator`, atomically in one transaction — see
    /// `RbacAdminAuthorityOwner::provision_first_admin`'s own doc comment
    /// for the full contract. This is the SOLE production seeder;
    /// `AuthDB::seed_admin_if_empty` has no production caller at all (it
    /// stays exported only for AuthDB's own unit tests).
    ///
    /// Returns `true` iff THIS call actually provisioned the account+grant,
    /// `false` on the ordinary no-op (not the first account — not an
    /// error), `unexpected` on a genuine store/query failure OR an invalid
    /// `username`. Safe to call unconditionally on every boot: the no-op
    /// path is cheap and harmless on a non-fresh database.
    std::expected<bool, std::string> provision_first_admin(const std::string& username,
                                                            const std::string& password_hash,
                                                            const std::string& salt_hex);

    /// #4966: the last-Administrator guard for ACCOUNT lifecycle (the sibling of
    /// `unassign_role`'s grant guard). Soft-deletes the local account `username` unless that would
    /// remove the last member of a protected population, in ONE transaction. Thin delegation to
    /// `RbacAdminAuthorityOwner::deactivate_account`, which owns the contract: TWO floors, the
    /// active local `role='admin'` column population in BOTH regimes and the authenticatable
    /// Administrator GRANT population under RBAC ON only. Refuses a mutation that removes the
    /// last member of a protected population; it does NOT prove anyone can still sign in
    /// (lockout, MFA, sso-only accounts and IdP state are outside it). Applies no cache
    /// generation: no `principal_roles` / `rbac_meta` row changes. The caller (AuthManager)
    /// owns the post-commit session wipe and cache erase. `session_mode` has no default: the
    /// caller states whether a `SessionStore` is wired (`SessionGenerationMode`).
    [[nodiscard]] AccountDeactivationResult deactivate_account(const std::string& username,
                                                               SessionGenerationMode session_mode);

    /// #4966: the guarded role-column write behind `AuthManager::update_role_checked` (the
    /// demotion twin of `deactivate_account`). Thin delegation to
    /// `RbacAdminAuthorityOwner::set_local_role`; the column floor applies in both regimes.
    [[nodiscard]] LocalRoleChangeResult set_local_role(const std::string& username,
                                                       auth::Role role);

    /// #4966: read-only, lock-free early-refusal check so a caller can decline a deactivation
    /// BEFORE it does irreversible related work (revoking linked credentials). Best-effort only
    /// (see `WouldStrandResult`): the guard inside `deactivate_account` stays the authority.
    [[nodiscard]] WouldStrandResult would_strand_last_administrator(const std::string& username) const;

    /// #5182: read-only check of the durable administrator authority of an SSO principal. Thin
    /// delegation to `RbacAdminAuthorityOwner::sso_principal_admin_authority`, which owns the
    /// contract. No cache. A closed store or any thrown error is `kUnavailable`.
    [[nodiscard]] SsoAdminAuthority
    sso_principal_admin_authority(const std::string& principal_id,
                                  const std::string& configured_admin_group,
                                  const std::string& configured_issuer,
                                  std::chrono::seconds max_fact_age) const;

    // ── Groups CRUD (minimal — for future AD/Entra) ──────────────────────
    std::vector<RbacGroup> list_groups() const;

    /// Authoritative variant of `list_groups` — same posture as
    /// `get_role_permissions_checked`. Added for the periodic-access-review
    /// export, which must never export a partial grant set as if complete.
    std::expected<std::vector<RbacGroup>, std::string> list_groups_checked() const;

    /// Rejects a `source=="local"` create whose `name` collides with a reserved
    /// IdP or engine-principal namespace prefix (`local:`/`entra:`/`saml:`/
    /// `ad:`/`engine:`). An IdP-sourced create (any other `source`) is exempt.
    std::expected<void, std::string> create_group(const RbacGroup& group);
    std::expected<void, std::string> delete_group(const std::string& name);

    /// Read-only prefix scan over LOCALLY-sourced group names — backs the T8
    /// startup collision-scan preflight. `prefix` must be a code-controlled
    /// literal (e.g. `"engine:"`).
    ///
    /// G3 (governance hardening, UP-2): returns `std::nullopt` on a scan error
    /// (store not open, pool-acquire timeout, or query error) so a scan failure
    /// can never be misread as "no collisions found" by the boot preflight — an
    /// empty-but-`has_value()` result means the scan genuinely completed and
    /// found nothing. Callers MUST treat `nullopt` as fail-closed.
    std::optional<std::vector<std::string>>
    find_local_groups_with_prefix(const std::string& prefix) const;
    std::vector<std::string> get_group_members(const std::string& group_name) const;

    /// Authoritative group names `username` is a member of (the `group_members` rows; IdP
    /// memberships are reconciled into the same table at login). Unlike `get_group_members`, which
    /// collapses a failed read into an empty vector, a failure is an `unexpected` the caller MUST
    /// fail closed on, never read as "not a member". Breaker-gated, `kAuthzAcquireTimeout` budget:
    /// every call feeds the replica's RBAC breaker and a failure bumps
    /// `yuzu_server_rbac_read_degrade_total` (the ADR-0017 admit-then-filter chokepoint's read,
    /// also used by the attestation separation-of-duties gate). Errors: `kRbacErrStoreNotOpen`,
    /// `kRbacErrCircuitBreakerOpen`, `kRbacErrPoolAcquireTimeout`, `"query failed: ..."`.
    [[nodiscard]] std::expected<std::vector<std::string>, std::string>
    user_rbac_group_names_checked(const std::string& username) const;
    std::expected<void, std::string> add_group_member(const std::string& group_name,
                                                      const std::string& username);
    std::expected<void, std::string> remove_group_member(const std::string& group_name,
                                                         const std::string& username);

    /// Upper bound on the number of IdP-asserted groups reconciled for a single
    /// login. Defends `reconcile_idp_memberships` against a malicious/compromised
    /// IdP response turning one login into an unbounded write storm. #1832.
    static constexpr size_t kMaxIdpGroupsPerLogin = 200;

    /// Reconcile the IdP-asserted group memberships for `username` under
    /// `source` ("entra"/"saml"/"ad" — never "local"/empty) against what
    /// `group_members` currently records. See the .cpp for the full contract
    /// (#1832). Returns `unexpected` WITHOUT mutating on an over-cap or
    /// invalid-source call; callers MUST treat any `unexpected` as fail-closed.
    std::expected<ReconcileResult, std::string>
    reconcile_idp_memberships(const std::string& username, const std::string& source,
                              const std::vector<std::pair<std::string, std::string>>& asserted);

    // ── Authorization check ──────────────────────────────────────────────
    /// FAIL-CLOSED: false (deny) on store-not-open / pool timeout / query error. This is the
    /// Boolean compatibility wrapper over `check_permission_checked` (`value_or(false)`), so every
    /// existing caller keeps the same fail-closed answer.
    bool check_permission(const std::string& username, const std::string& securable_type,
                          const std::string& operation) const;

    /// The same decision with an unavailable authorization read told apart from a definitive
    /// denial: `true` = granted, `false` = definitively denied (no allow, an explicit deny, or a
    /// healthy EMPTY role set), `unexpected(msg)` = the answer could not be determined (extend,
    /// never fork; mirrors `role_permission_allowed_checked`). The error text is
    /// `kRbacErrStoreNotOpen`, `kRbacErrCircuitBreakerOpen`, `kRbacErrPoolAcquireTimeout`, or
    /// `"query failed: ..."` (the role read or the permission read). A cache hit is answered first,
    /// before the breaker, exactly as for `check_permission`. A real role-query failure is counted
    /// under `yuzu_server_rbac_read_degrade_total{reason="query_error"}` and booked as a breaker
    /// FAILURE; a healthy empty role set is neither. Only a caller that can act on "unavailable"
    /// differently from "denied" (the Forensics-tier resolver and the software collection settings
    /// per-group routes, through `AuthRoutes::probe_permission_unavailable_aware`, and the
    /// approval read tier and the outbound request read scope, through
    /// `AuthRoutes::probe_permission_for_read_tier`) should use this; every other caller uses the
    /// Boolean wrapper. Those two probes use `check_permission_confirmed` instead in the ordinary
    /// RBAC branch of `require_permission_impl`. The list-read gates (`authorize_list_read`, via
    /// `ListReadAuthorization::read_failed`) and `engine_grant_checked` also use it.
    [[nodiscard]] std::expected<bool, std::string>
    check_permission_checked(const std::string& username, const std::string& securable_type,
                             const std::string& operation) const;

    /// The permission decision for a caller that must tell a missing grant from an unconfirmed
    /// one (extend, never fork): `AuthRoutes::require_permission_impl` under its opt-in 503
    /// mapping, and the outbound sender's submitter check. The grant AND the RBAC setting come
    /// from ONE statement (`read_permission_statement`): the stored `rbac_enabled` value, the
    /// principal's roles and their effects for the pair. A grant with no deny is `true`,
    /// whatever the stored setting says (a found grant admits). Otherwise a "no" is `false` only
    /// when the stored setting is exactly the canonical "true"; off, missing or non-canonical is
    /// `kRbacErrEnforcementUnconfirmed`. A failed read is its own error (`kRbacErrStoreNotOpen`,
    /// `kRbacErrCircuitBreakerOpen`, `kRbacErrPoolAcquireTimeout`, `"query failed: ..."`). It
    /// reads and writes no permission cache, consults no cached view and starts no refresh of its
    /// own (both callers have just read `rbac_enforcement_label()`, whose first read refreshes
    /// the view when it is due). The cost is one query per call by those callers. The callers
    /// that are not on it keep their own reads.
    [[nodiscard]] std::expected<bool, std::string>
    check_permission_confirmed(const std::string& username, const std::string& securable_type,
                               const std::string& operation) const;

    /// Test hook for `check_permission_confirmed`: run `before_statement` right before the one
    /// statement, with no lock held, so a test can change the database or the cached view in
    /// that span. Empty in production; no caller in `server/core/src/**` references it.
    void set_confirmed_check_hook_for_test(std::function<void()> before_statement) {
        before_statement_for_test_ = std::move(before_statement);
    }

    /// Scoped permission check: first tries global, then checks group-scoped
    /// roles. FAIL-CLOSED: false on any store error. Boolean compatibility wrapper over
    /// `check_scoped_permission_checked` (`value_or(false)`), like `check_permission`.
    bool check_scoped_permission(const std::string& username, const std::string& securable_type,
                                 const std::string& operation, const std::string& agent_id,
                                 const ManagementGroupStore* mgmt_store) const;

    /// The same decision with a degrade-driven denial told apart from a definitive one (#3739):
    /// `true` = granted, `false` = definitively denied (no grant among the reads that completed,
    /// an explicit deny-group hit, an empty reachable set, or no mgmt store / agent id wired AND
    /// no earlier read failed), `unexpected(msg)` = the answer is a deny BECAUSE a read failed.
    /// `msg` is `kRbacErrMgmtGroupReadDegraded` when the FIRST failed read belonged to the
    /// management-group store (the assignments, member or ancestor reads), otherwise the
    /// RBAC-side error text (`kRbacErr*` or `"query failed: ..."`). An ALLOW and an explicit
    /// deny-group hit are returned as such even if an earlier read degraded. The decision itself
    /// is identical to the Boolean wrapper's.
    [[nodiscard]] std::expected<bool, std::string>
    check_scoped_permission_checked(const std::string& username, const std::string& securable_type,
                                    const std::string& operation, const std::string& agent_id,
                                    const ManagementGroupStore* mgmt_store) const;

    // ── ADR-0017 admit-then-filter list gate ─────────────────────────────
    /// The single chokepoint for list/fan-out reads of per-agent data under
    /// management-group confinement (ADR-0017). FAIL-CLOSED (INV-1/INV-5): any
    /// store/mgmt-store error, `!is_open()`, or unresolvable scope yields
    /// `DenyAll`, never `AdmitAll`.
    ListReadAuthorization authorize_list_read(const std::string& username,
                                              const std::string& securable_type,
                                              const std::string& operation,
                                              const ManagementGroupStore* mgmt_store) const;

    /// "Does this user hold `<securable>:<op>` via ANY management group?"
    /// FAIL-CLOSED: false on any store error.
    bool holds_permission_via_any_group(const std::string& username,
                                        const std::string& securable_type,
                                        const std::string& operation,
                                        const ManagementGroupStore* mgmt_store) const;

    /// The permission-specific visible set (ADR-0017 INV-4). FAIL-CLOSED
    /// (INV-1/INV-5): `unexpected(msg)` on any store error, so a partial read
    /// never over-discloses.
    std::expected<std::vector<std::string>, std::string>
    visible_agents_for_permission(const std::string& username, const std::string& securable_type,
                                  const std::string& operation,
                                  const ManagementGroupStore* mgmt_store) const;

    /// The ONE read deciding whether a role grants a (securable, operation) pair (extend,
    /// never fork). It reads the single `role_permissions` row for the pair (the table's
    /// primary key is `(role_name, securable_type, operation)`, so there is at most one):
    /// `allow` => true; `deny`, any other effect text, or an absent pair => false; a failed
    /// read => `unexpected(msg)` (never a false allow). `authz::service_ceiling_check`
    /// delegates here.
    /// The read goes through the same breaker and short acquire budget as the hot authz
    /// reads, so a degraded store fails fast instead of pinning a worker: the error is then
    /// `kRbacErrCircuitBreakerOpen` or `kRbacErrPoolAcquireTimeout` (both map to the
    /// `pool_acquire_timeout` degrade label in `authz::ceiling_degrade_reason`), or
    /// `"query failed: ..."`.
    [[nodiscard]] std::expected<bool, std::string>
    role_permission_allowed_checked(const std::string& role_name,
                                    const std::string& securable_type,
                                    const std::string& operation) const;

    /// All effective permissions for a user (for UI display).
    std::vector<Permission> get_effective_permissions(const std::string& username) const;

    // ── Reference data ───────────────────────────────────────────────────
    std::vector<std::string> list_securable_types() const;
    std::vector<std::string> list_operations() const;

    /// Test hook: age THIS instance's local steady-clock readings by `elapsed`, so a
    /// test crosses the refresh gate, the stale-serve bound or the breaker's probe
    /// cooldown without sleeping. Moves `refresh_started_ms_` and
    /// `last_successful_refresh_ms_` (under `cache_mtx_`), then
    /// `breaker_last_probe_started_ms_` (under `breaker_mtx_`) `elapsed` into the
    /// past — two sequential lock scopes, never nested. It ages only the object it is
    /// called on (a second replica sharing the database is a separate instance with
    /// its own readings), and it never touches `generation_valid_`: aging that would
    /// turn a "stale by elapsed time" case into an "invalid view" case and hide the
    /// #2703 bound logic the case exists to prove. Production code MUST NOT call
    /// this — no caller in `server/core/src/**` references it.
    void age_refresh_state_for_test(std::chrono::milliseconds elapsed);

private:
    /// Breaker-gated, `kAuthzAcquireTimeout` read of the one `role_permissions` row for a
    /// (role, securable, operation) triple, for request-path callers
    /// (`role_permission_allowed_checked`): the effect text, or `nullopt` when the role has no
    /// row for the pair. Admin reads keep the wider `get_role_permissions_checked` budget.
    /// Errors: `kRbacErrStoreNotOpen`, `kRbacErrCircuitBreakerOpen`,
    /// `kRbacErrPoolAcquireTimeout`, `"query failed: ..."`.
    std::expected<std::optional<std::string>, std::string>
    role_permission_effect_authz_checked(const std::string& role_name,
                                         const std::string& securable_type,
                                         const std::string& operation) const;

    // #2703 Gate 7 item 3 — same shape as PreflightRoutesTestAccess /
    // DashboardResultsColumnsTestAccess: role_effects_for is legitimately private (an
    // internal helper `resolve_perm_groups` shares; its sibling
    // user_rbac_group_names_checked is public since the attestation gate reads it), but its
    // OWN degrade-emission sites are what this fix adds, and resolve_perm_groups
    // short-circuits on the FIRST failure, so a black-box test through the public
    // `authorize_list_read()` chokepoint can only ever exercise
    // user_rbac_group_names_checked's sites, never role_effects_for's. The friend seam lets
    // the test drive it directly.
    friend struct RbacStoreTestAccess;

    pg::PgPool& pool_;
    const std::chrono::milliseconds lifecycle_lock_timeout_;
    /// Durable-clear mode of the Administrator unassign. Default = the durable clear (a missing
    /// `session_store` schema then fails the statement and the unassign rolls back). Only
    /// `use_no_session_store_for_test()` changes it, before the store is shared across threads.
    /// This is a member, unlike `deactivate_account` / `set_local_role`, which take their
    /// `SessionGenerationMode` per call from `AuthManager`: the REST and MCP unassign handlers
    /// call this store directly, so a per-call argument would have to be threaded through both
    /// and could be forgotten. The member's default is the safe direction (the clear runs), and
    /// the single opt-out is the test-only setter.
    SessionGenerationMode session_mode_{SessionGenerationMode::kBumpSessionGeneration};
    std::function<void(const std::string&)> local_session_drop_; ///< set-once, never cleared
    std::atomic<std::uint64_t> local_session_drop_failures_{0};
    bool open_{false};
    yuzu::MetricsRegistry* metrics_{nullptr};
    // Cached by set_metrics() — see that method's doc comment. Null whenever
    // metrics_ is null (never observed).
    yuzu::Histogram* authz_check_seconds_hist_{nullptr};

    // Durable-generation-validated view of the global enabled flag. The atomic
    // is the hot-path answer; `maybe_refresh_generation()` re-reads the durable
    // `rbac_meta.rbac_enabled` at most once per refresh interval and updates it
    // (never flips it to disabled on a read error — that would be fail-open).
    mutable std::atomic<bool> rbac_enabled_{false};
    // Gate 7 Fix 2 (cpp-safety, CRITICAL): the generation `rbac_enabled_`
    // itself is gated on — DELIBERATELY separate from `cached_generation_`
    // below, which belongs to `perm_cache_` and is bumped by EVERY RBAC
    // writer (assign_role/unassign_role/group CRUD/...), not just a toggle.
    // `perm_cache_` self-heals on the next refresh regardless of who bumped
    // the generation (it is empty until repopulated on demand), but
    // `rbac_enabled_` does not — nothing repopulates it except a toggle's own
    // `publish_local_toggle` or the next periodic refresh's adopt branch. Pre-fix,
    // `publish_local_toggle` gated on the SHARED `cached_generation_`, so an
    // unrelated writer's flag-less generation bump (which advances
    // `cached_generation_` via `apply_local_generation` alone) could race
    // ahead of a toggle's own commit and make the toggle's OWN publish look
    // "behind", silently masking it — this replica's `rbac_enabled_` then
    // stayed wrong until the next refresh interval elapsed. Written ONLY by
    // `publish_local_toggle` and `maybe_refresh_generation`'s flag-adoption
    // branch — the two places that ever change `rbac_enabled_`.
    mutable std::atomic<std::uint64_t> flag_generation_{0};

    // The test hook of `check_permission_confirmed`; empty in production.
    std::function<void()> before_statement_for_test_;

    /// What the one permission statement returns.
    struct PermissionStatement {
        std::optional<bool> stored_enabled; ///< the stored flag; nullopt: missing or non-canonical.
        bool deny = false;                  ///< a role of the principal denies the pair.
        bool allow = false;                 ///< a role of the principal allows the pair.
    };

    /// ONE SQL statement: the stored `rbac_enabled` value and the effects, for one (securable,
    /// operation), of the principal's roles (`kPrincipalRolesUnion`, the text `collect_roles`
    /// uses). Breaker admission, pool timeout, degrade counting and error texts are those of
    /// `check_permission_checked`. Reads no cache and starts no refresh.
    [[nodiscard]] std::expected<PermissionStatement, std::string>
    read_permission_statement(const std::string& username, const std::string& securable_type,
                              const std::string& operation) const;

    void seed_defaults();     // idempotent (ON CONFLICT DO NOTHING)
    // Loads rbac_enabled_ + the generation anchor from the durable rbac_meta
    // rows. Returns false (→ ctor refuses boot, fail-closed) if the flag cannot
    // be read — never leaves rbac_enabled_ at a default while open_ stays true.
    [[nodiscard]] bool load_enabled_flag();

    /// Collect all role names for a principal (direct user grant + via group
    /// membership + direct engine-principal grant, §4.1) using `conn`. A healthy query that finds
    /// no role is `expected(empty)`; a failed query is `unexpected("query failed: ...")`, never
    /// an empty set. Does no accounting: use `collect_roles_accounted`.
    std::expected<std::vector<std::string>, std::string> collect_roles(void* conn,
                                                                        const std::string& username) const;

    /// `collect_roles` plus the failure accounting every caller needs: a failed read bumps
    /// `yuzu_server_rbac_read_degrade_total{reason="query_error"}`, logs (sampled) and is noted as
    /// a breaker failure. The success (including an empty set) is left for the caller to book.
    std::expected<std::vector<std::string>, std::string>
    collect_roles_accounted(void* conn, const std::string& username) const;

    // ── ADR-0017 shared list-gate resolver (INV-7) ───────────────────────
    struct PermGroups {
        std::vector<std::string> allow_groups;
        std::vector<std::string> deny_groups;
    };
    std::expected<PermGroups, std::string> resolve_perm_groups(
        const std::string& username, const std::string& securable_type,
        const std::string& operation, const ManagementGroupStore* mgmt_store) const;

    std::expected<std::vector<std::string>, std::string>
    expand_visible_set(const PermGroups& pg, const ManagementGroupStore* mgmt_store) const;

    std::expected<std::unordered_map<std::string, int>, std::string>
    role_effects_for(const std::string& securable_type, const std::string& operation) const;

    // ── Permission cache — durable generation token (ADR-0041) ───────────
    mutable std::mutex cache_mtx_;
    mutable std::unordered_map<std::string, bool> perm_cache_; // "user:type:op" -> allow/deny
    mutable uint64_t cached_generation_{0};   // durable generation perm_cache_ is valid for
    mutable bool generation_valid_{false};    // false ⇒ assume-changed, do not trust cache
    // fjarvis F3 (#2703): split from a single timestamp. `refresh_started_ms_`
    // gates whether a NEW refresh attempt may begin (stampede/retry-storm
    // prevention) and is bumped BEFORE the query runs. `last_successful_refresh_ms_`
    // is bumped ONLY where the enforcement flag was read from the database (the constructor's
    // load, a refresh that confirmed it) or published by its own toggle
    // (`publish_local_toggle`), never by a local role, grant or group write, and is the honest
    // measure of cache freshness —
    // a single shared timestamp bumped pre-query let a concurrent reader
    // during an in-flight refresh believe the cache was fresh-as-of-now when
    // it was really fresh-as-of-the-PREVIOUS successful refresh, silently
    // falsifying the accepted ~kRbacGenerationRefreshMs staleness bound for
    // however long the in-flight query took.
    mutable int64_t refresh_started_ms_{0};
    mutable int64_t last_successful_refresh_ms_{0};

    /// At most once per `kRbacGenerationRefreshMs`, re-read the durable
    /// `write_generation` + `rbac_enabled` in ONE query; on a generation change
    /// clear `perm_cache_`; on ANY error clear the cache and mark it invalid
    /// (assume-changed — never extend trust). Leaves `rbac_enabled_` unchanged
    /// on a read error (never flips a cached `true` to disabled/fail-open) —
    /// the OTHER direction (a cached `false` while the durable flag has since
    /// become `true`) is left to the caller: `rbac_enforcement_in_effect()`
    /// checks `rbac_enabled_view_degraded()` (which now ALSO checks elapsed
    /// time, not just `generation_valid_` alone — see
    /// `generation_view_stale_locked()`, G11-CPPEXPERT-B2) and treats a
    /// degraded view as enforced, closing that direction without this
    /// function needing to guess at a value it could not read. A concurrent
    /// caller that misses the gate while a refresh is in flight AND finds the
    /// cache already past the accepted bound counts a `stale_beyond_accepted_bound`
    /// degrade (fjarvis F3) — the acceptance is measured, not assumed.
    void maybe_refresh_generation() const;

    /// The single source of truth for "is the generation/perm-cache view
    /// currently trustworthy" — `!generation_valid_`, OR (generation_valid_
    /// but) the last successful refresh is more than `kRbacStaleServeBoundMs`
    /// in the past (G11-CPPEXPERT-B2, #2703 Gate 8: closes the gap where a
    /// refresh stuck in flight past the bound — e.g. PG-side lock contention,
    /// #3016 — left `generation_valid_` true and stale indefinitely, since
    /// nothing else ever completes to flip it). MUST be called with
    /// `cache_mtx_` already held — it does not lock itself, so every raw read
    /// of `generation_valid_` that decides whether to TRUST existing cached
    /// state (as opposed to deciding whether to CACHE a value just fetched
    /// live, which is a different, unaffected question) must route through
    /// this, not the bare field. `rbac_enabled_view_degraded()`,
    /// `check_permission()`'s perm-cache trust check, and
    /// `maybe_refresh_generation()`'s own `within_stale_serve_bound` check
    /// all do.
    [[nodiscard]] bool generation_view_stale_locked() const;

    /// Apply a locally-committed durable generation: clear `perm_cache_`, adopt `new_gen` as
    /// `cached_generation_` (plain assignment: when the stored generation is lower than the cached
    /// one, adopting it is what lets the next role and grant writes be seen) and mark
    /// valid. It touches neither timestamp: a local role, grant or group write says nothing about
    /// whether the cached enforcement flag is current, so the freshness clock and the refresh gate
    /// stay as they were and the next read refreshes when it is due.
    void apply_local_generation(uint64_t new_gen) const;

    /// Publish a locally-committed `(generation, enabled)` pair from
    /// `set_rbac_enabled`/`set_rbac_enforcement`. Generation-gated (A1,
    /// #2703-adjacent): does the same cache-clear work as
    /// `apply_local_generation`, in the SAME critical section, ALWAYS (the
    /// perm-cache half is unconditional except for the pre-existing
    /// not-behind-`cached_generation_` check, untouched by Gate 7 Fix 2)
    /// PLUS a SEPARATELY-gated `rbac_enabled_.store(enabled)` guarded by its
    /// own dedicated `flag_generation_` — `if (new_gen <
    /// flag_generation_.load()) return;` (skip only the flag write)
    /// otherwise `rbac_enabled_.store(enabled); flag_generation_.store(new_gen);`.
    ///
    /// Gate 7 Fix 2 (cpp-safety, CRITICAL — corrected from the original A1
    /// design, which gated the flag write on the SAME `cached_generation_`
    /// the perm-cache half uses): `cached_generation_`/`perm_cache_` SELF-HEAL
    /// on the next refresh regardless of which writer bumped the durable
    /// generation — the cache is just empty until repopulated on demand, so
    /// an unrelated writer racing ahead costs nothing but a redundant clear.
    /// `rbac_enabled_` does NOT share that property: nothing repopulates it
    /// except a toggle's own publish or the next periodic refresh's adopt.
    /// Gating the flag write on the shared `cached_generation_` meant an
    /// UNRELATED, flag-less writer (`assign_role`/`unassign_role`/group
    /// CRUD/...) committing at N+1 and calling `apply_local_generation(N+1)`
    /// on this replica BEFORE a toggle's OWN thread reached
    /// `publish_local_toggle(N, ...)` made the toggle's publish look "behind"
    /// (`N < N+1`) and skip ENTIRELY — this replica's `rbac_enabled_` then
    /// stayed wrong for a full refresh interval, restarted by a commit that
    /// had nothing to do with the toggle. `flag_generation_` is written ONLY
    /// by this method and `maybe_refresh_generation`'s flag-adoption branch,
    /// so a flag-less writer's generation bump can never mask a real toggle's
    /// publish again. `bump_generation_in_txn` runs inside the writer's own
    /// transaction and holds the `write_generation` row lock until COMMIT, so
    /// generation order equals commit order — the same soundness argument
    /// that justified the original `cached_generation_` gate for `perm_cache_`
    /// applies identically to `flag_generation_` for `rbac_enabled_`, just
    /// evaluated against its own counter. The refresh clock advances here only when the flag
    /// itself is published; `apply_local_generation` and its callers never touch
    /// `flag_generation_` or the clock.
    void publish_local_toggle(std::uint64_t new_gen, bool enabled) const;

    /// Publish `yuzu_server_rbac_enforcement_enabled` (gauge, no labels, per
    /// replica) from the current `rbac_enabled_` atomic. Called after
    /// `set_metrics()`, after `publish_local_toggle`'s adopt (outside
    /// `cache_mtx_` — same after-release pattern as the breaker gauge, see
    /// `breaker_note_result`), and from `maybe_refresh_generation`'s adopt
    /// site. Reads the atomic at call time rather than taking a captured
    /// local, so two racing publishes both end up reporting the latest
    /// adopted value.
    void publish_enforcement_gauge() const noexcept;

    std::string perm_cache_key(const std::string& user, const std::string& type,
                               const std::string& op) const;

    // ── Fail-fast breaker (#2703 Gate 7 merge-slice item 1 commit B,
    // operator-adjudicated: trip fast at 2 consecutive failures) ──────────
    // Separate from `cache_mtx_` deliberately: a warm-cache HIT must never
    // contend on breaker state — the ordering this implements is refresh
    // (breaker-gated) -> cache lookup (never breaker-gated) -> pool fallback
    // (breaker-gated), so `breaker_mtx_` is touched only on the two gated
    // paths, never on the fast cache-hit path. Per-process, per-replica
    // state (like `refresh_started_ms_` above) — deliberately NOT
    // cross-replica; this protects only THIS process's own worker pool from
    // wasting `kAuthzAcquireTimeout` on a Postgres it already knows is bad.
    // "Breaker open/closed" (standard circuit-breaker terminology: open =
    // tripped, blocking; closed = healthy, passing) is unrelated to RBAC's
    // own "fail closed" (deny-by-default) — a denial from an OPEN breaker is
    // still a fail-CLOSED (deny) authz outcome, same as any other degrade.
    mutable std::mutex breaker_mtx_;
    mutable int breaker_consecutive_failures_{0}; // >= kBreakerTripThreshold ⇒ open
    mutable int64_t breaker_last_probe_started_ms_{0}; // claim gate, bumped BEFORE the attempt

    /// True (admitted) when the breaker is closed (`breaker_consecutive_failures_
    /// < kBreakerTripThreshold`), OR this call wins the one-probe-per-cooldown
    /// half-open slot (claimed by advancing `breaker_last_probe_started_ms_`
    /// before returning, same claim-then-attempt idiom as
    /// `maybe_refresh_generation`'s `refresh_started_ms_` gate). False
    /// (denied) means: do not touch the pool for this attempt — the caller's
    /// existing fail-closed handling applies without an actual acquire/query.
    bool breaker_admit() const;

    /// Record the outcome of a pool touch this instance's own `breaker_admit()`
    /// admitted (never call for a denied/skipped attempt — there is nothing
    /// to record). `success` resets the streak to 0 (closes the breaker);
    /// failure increments it (opens/keeps it open past the trip threshold).
    /// On a closed<->open TRANSITION, also sets the
    /// `yuzu_server_rbac_breaker_open` gauge (0/1) — AFTER releasing
    /// `breaker_mtx_`, never while holding it (#2703 Gate 7 item 1 commit C).
    void breaker_note_result(bool success) const;
};

/// Visibility policy for device-listing call sites that fall back to the full
/// enrolled fleet when RBAC enforcement is OFF. Returns true when RBAC
/// enforcement is IN EFFECT (caller must use its role-scoped, fail-closed
/// path); false only for a store that is loaded, explicitly disabled, AND
/// whose disabled view is currently FRESH (`is_open()`, `!is_rbac_enabled()`
/// and a snapshot taken after that read that is neither enabled nor stale). A null / load-failed
/// store returns true and so fails CLOSED (#1498); a DEGRADED view (the last durable-generation
/// refresh failed) also returns true — a failed refresh must not extend trust in a cached
/// "disabled" any more than a cached permission verdict (#2703).
[[nodiscard]] bool rbac_enforcement_in_effect(const RbacStore* store) noexcept;

/// Three-way classification of RBAC enforcement state — strictly more
/// granular than `rbac_enforcement_in_effect`'s plain enforced/not-enforced
/// boolean, which deliberately conflates "genuinely enabled" with "degraded
/// view, deny by default" (both gate DENY, so the boolean is right for
/// authorization).
///
/// THE TEST for whether a NEW use of this label is permitted: does it change
/// the SET OF INPUTS THAT ADMIT a request? If yes — forbidden. Use
/// `rbac_enforcement_in_effect()`'s boolean directly; the admit/deny outcome
/// must always equal what that boolean alone gives (see the documented
/// equivalence below). If no — the use only stamps an audit label, or picks
/// between two outcomes that are BOTH already non-admitting — it is
/// permitted, subject to two further conditions: (1) ONE label per logical
/// decision (call `rbac_enforcement_label()` exactly once and
/// branch on that one result — never decompose into this call plus a
/// separate `rbac_enforcement_in_effect()` call, or two calls to this
/// function, "to satisfy the letter" of a narrower use: the underlying view
/// can self-heal between calls — a healthy pool's next refresh clears a
/// stale cache — so two calls can observe two different states across one
/// logical decision). `RbacStore::check_permission_confirmed` reads the stored setting in its
/// own statement and is not a second label; (2) a `security-guardian`
/// review, via this file's routed-concerns row (`.claude/routed-concerns-access-control.md`, the A2
/// row's trigger list names this enum/function explicitly) — adding a new
/// consumer is a security decision, not a routine edit, and that row is
/// where consumers satisfying this test are tracked, not a hardcoded count
/// in this comment.
///
/// ONE EXCEPTION to that test and to the one-snapshot condition:
/// `AuthRoutes::stream_authorities` (in its `read_stream_scope`), the recheck of an already open
/// SSE stream (#7815). It samples the label before AND after the fleet-read gate, and if either
/// sample is `kDegraded` it turns a `Forbidden` into `Degraded` and marks a narrowed admit as from
/// a stale view
/// (`authz::stale_view_unreliable`). So it DOES change what is acted on: a marked admit equal to
/// the attach-time scope confirms the stream, and a different one is not acted on. It adds no admit
/// at attach. Its effect on an open stream with a different answer is to CONTINUE it, with the
/// scope it attached with (possibly wider than that narrowed answer), until the grace runs out:
/// about 40 s from the last good refresh (the 5 s stale bound, then `kStreamRecheckGrace` 30 s
/// and `kStreamRecheckGraceJitterMax` up to 5 s).
///
/// PRIMARY use: an AUDIT-FACING label for export/evidence surfaces
/// (`access_review_model.cpp`, A3, the Periodic Access Review export, SOC 2
/// CC6.2). An auditor reading an evidence export needs the distinction a
/// bare boolean erases: a `kDegraded` stamp says "we could not confirm the
/// state, gates denied defensively" — NOT "an administrator turned RBAC on".
///
/// WORKED EXAMPLE of a sanctioned non-export use, satisfying the test above:
/// `rbac_admin_predicate.hpp`'s `is_rbac_administrator` (Doomgoose external
/// review, PR #4985 IMPORTANT #2, reconciled with A3 above at merge time —
/// both PRs independently built this identical shape against this branch's
/// own primitives before either merged). It reads the label TWICE from one
/// snapshot: once to pick which authority source to consult (`!= kDisabled`
/// — this IS the same routing decision `rbac_enforcement_in_effect()`'s own
/// boolean makes, by the documented equivalence below, so it changes nothing
/// about which inputs admit), and once — only after that source's own row
/// lookup has already found no matching grant, i.e. only on an
/// already-non-admitting path — to choose WHICH non-admitting failure to
/// return: a retryable `kUnavailable` (503) for `kDegraded`, versus a
/// terminal `kDenied` (403) otherwise. It was previously conflating those
/// two "no row" cases and returning a terminal 403 for a transient store
/// hiccup, exactly the failure mode this enum exists to let a caller avoid.
/// Neither read ever returns `kAdmin` by itself — an actual grant/role match
/// is still required on every path.
///
/// Other sanctioned non-export uses: `engine_grant_checked`, which refuses on a degraded label
/// without reading a grant; `schedule_arming_permitted` (`schedule_arming_check.hpp`), where one
/// label chooses the rule and only `kDisabled` chooses the legacy one; the outbound sender's
/// submitter check in `server.cpp`, where the label only chooses which send-time check applies
/// (the grant, or the local admin role with RBAC off) and a degraded label holds the request,
/// its grant read being `check_permission_confirmed`; and
/// `AuthRoutes::require_permission_impl`, ordinary RBAC branch, under its opt-in
/// `RbacDegradeMapping::UnavailableAs503`. That opt-in mapping is reached through
/// `probe_permission_unavailable_aware` and `probe_permission_for_read_tier`. It reads the label
/// ONCE, and the label only chooses the branch (`!= kDisabled`, the routing decision
/// `rbac_enforcement_in_effect()` makes, so no input that admits changes). The permission check
/// itself is `RbacStore::check_permission_confirmed`: a missing grant is definitive only when the
/// stored RBAC setting, read in the same statement as the grant, is on; otherwise the retryable
/// 503 `respond_rbac_unavailable` writes is the answer. While that setting is on, a stale cached
/// view alone causes no 503 when the database answers. Both outcomes are refusals, so the choice is
/// between two non-admitting answers; a grant that is found still admits and a failed check keeps
/// its own 503. Under the default `DenyAs403` mapping the label only routes the branch, the check
/// is `check_permission_checked`, and every status, body and audit text is the one
/// `require_permission` gives.
enum class RbacEnforcementLabel {
    kEnabled,  ///< store open, `is_rbac_enabled() == true` (or, for a first read of false, the
               ///< one snapshot taken after it is enabled and not stale).
    kDisabled, ///< store open, `is_rbac_enabled() == false` and the snapshot taken after it
               ///< disabled and FRESH — the one case `rbac_enforcement_in_effect()` returns
               ///< `false` for.
    kDegraded, ///< everything else `rbac_enforcement_in_effect()` returns
               ///< `true` for WITHOUT a confirmed enable: a null/not-open
               ///< store, or an open store whose first read was `false` and whose snapshot is
               ///< STALE (the snapshot's `stale`, as `rbac_enabled_view_degraded()` reads it),
               ///< whatever flag that snapshot holds.
};

/// Maps `store` to one of the three `RbacEnforcementLabel` states above.
/// `rbac_enforcement_in_effect` is defined as this label `!= kDisabled`, so
/// `rbac_enforcement_in_effect(store) == (rbac_enforcement_label(store) !=
/// RbacEnforcementLabel::kDisabled)` holds for every input. When the first
/// read (`is_rbac_enabled()`) answers `false`, the label is derived from ONE
/// `RbacStore::enforcement_view()` snapshot, so a refresh that lands between
/// the two reads cannot pair the flag of one moment with the freshness of
/// another (`rbac_enforcement_label_of`). One asymmetry worth stating
/// explicitly because a reviewer will ask: a store that is cached-ENABLED but
/// whose generation view also happens to be stale classifies as `kEnabled`,
/// not `kDegraded` — a first read of `true` returns before the view's
/// staleness is consulted;
/// gates still deny either way, so this is the same fail-closed answer, just
/// a less granular label for that one case. `is_rbac_administrator` inherits
/// this asymmetry unchanged (a cached-enabled+stale RBAC-off admin still
/// gets a definitive `kDenied`, never `kUnavailable`) — this is the
/// platform's existing accepted fail-closed posture for that direction
/// (#2703 addressed the cached-*disabled* direction only), not a new gap
/// this reconciliation introduces.
[[nodiscard]] RbacEnforcementLabel rbac_enforcement_label(const RbacStore* store) noexcept;

/// The pure derivation of the label of an open store, from the answer of the first read
/// (`is_rbac_enabled()`) and, for a first read of `false`, one `RbacStore::enforcement_view()`
/// snapshot: `kEnabled` when the first read was `true`; otherwise `kDegraded` when the snapshot's
/// view is stale, whatever flag it holds; otherwise `kEnabled` when the snapshot is enabled and
/// fresh (a refresh landed between the two reads) and `kDisabled` when it is disabled and fresh.
/// So the snapshot only ever moves an answer from `kDisabled` to an enforcing one.
/// `snapshot` is not read when `first_read_enabled` is true.
[[nodiscard]] RbacEnforcementLabel
rbac_enforcement_label_of(bool first_read_enabled,
                          const RbacStore::EnforcementView& snapshot) noexcept;

/// The ONE grant decision of the checked-read engine arms: `AuthRoutes::require_list_read`,
/// the fleet-read gate and (#4990) `AuthRoutes::require_permission`. An engine principal's only
/// authority is an explicit RBAC grant, so it is never admitted on a fresh disabled view. (A
/// cached-ENABLED view that is stale still reads the grant: the documented fail-closed
/// asymmetry above, not covered here.) The engine arm of `require_scoped_permission` alone is
/// deliberately plain deny-on-degrade (ADR-0041, #6437) and does not use this. The
/// username-keyed visibility resolvers (`engine_aware_visibility.hpp`,
/// `RbacStore::authorize_list_read`, `compose_exec_visible`)
/// keep `rbac_enforcement_in_effect()` (#6204): they only narrow or decide dispatch
/// permission, and they are not changed here. The arming check (`schedule_arming_permitted`,
/// schedule_arming_check.hpp) takes one `rbac_enforcement_label()` snapshot: on `kDegraded` it
/// reads the grant, a `true` permits and a `false` is `kRbacErrEnforcementUnconfirmed`.
/// The callers of `RbacStore::check_permission_confirmed` (the opt-in gate in
/// `AuthRoutes::require_permission_impl` and the outbound sender's submitter check) treat a
/// missing grant as a refusal only while the stored RBAC setting, read in the same statement as
/// the grant, is on.
///
/// One `rbac_enforcement_label()` snapshot decides: `kEnabled` returns
/// `check_permission_checked()` (a failed read is the error); `kDisabled` returns `false`
/// (a genuine "no": RBAC is off and the view is fresh); `kDegraded` returns an error (the
/// enforcement state could not be confirmed, a stale cached-disabled view included), so the
/// caller answers a retryable 503 instead of a terminal 403 (`require_permission` answers
/// the 503 only under its opt-in mapping and keeps the 403 by default). It admits exactly when the
/// raw `is_rbac_enabled()` accessor did and the grant read succeeds, so the SET OF INPUTS
/// THAT ADMIT is unchanged; only which non-admitting answer is given differs (the
/// admission-input-set test that the `RbacEnforcementLabel` doc above sets for a new
/// consumer). Do NOT replace the label with
/// `rbac_enforcement_in_effect()` here: that is `true` for a degraded view, and the grant read
/// would then admit an engine while RBAC may be genuinely off.
[[nodiscard]] std::expected<bool, std::string>
engine_grant_checked(const RbacStore* store, const std::string& username,
                     const std::string& securable_type, const std::string& operation);

/// "enabled" | "disabled" | "degraded" — the wire/DB string form of
/// `RbacEnforcementLabel`, used verbatim as the access-review export's
/// `rbac_enforcement` field and the frozen campaign row's column of the same
/// name (`access_review_store.hpp`). `constexpr`, header-inline — matches
/// every other enum-to-string mapper in this codebase
/// (`authz_model.hpp::to_string(Operation/McpTierClass/RiskTier)`,
/// `agent_registry.hpp::to_string(DispatchDenialReason)`,
/// `schedule_params_parsers.hpp::to_string(ScheduleParamsError)`); nothing
/// here depends on anything not visible at header-parse time.
[[nodiscard]] constexpr std::string_view to_string(RbacEnforcementLabel label) noexcept {
    switch (label) {
    case RbacEnforcementLabel::kEnabled:
        return "enabled";
    case RbacEnforcementLabel::kDisabled:
        return "disabled";
    case RbacEnforcementLabel::kDegraded:
        return "degraded";
    }
    return "degraded"; // unreachable for a valid enumerator; fail closed on the label too
}

/// The fixed marker substring `RbacStore::unassign_role`'s error string
/// always contains when refusing the A2 last-Administrator guard (see that
/// method's doc comment). The REST route (POST/DELETE
/// `/api/v1/rbac/roles/{name}/assignments`) and its MCP twin both match
/// against this ONE constant — via `is_rbac_last_admin_refusal` below — to
/// distinguish the business-rule refusal (409/Conflict-class) from a genuine
/// store/query failure (503/Transient-class). EXTEND this, never invent a
/// second copy of the wording to match against.
inline constexpr std::string_view kRbacLastAdminRefusalMarker = "zero administrators";

/// True iff `msg` (an `unassign_role` error string) is the last-Administrator
/// refusal above, rather than a genuine store/query failure.
[[nodiscard]] inline bool is_rbac_last_admin_refusal(const std::string& msg) noexcept {
    return msg.find(kRbacLastAdminRefusalMarker) != std::string::npos;
}

/// True iff `msg` (an `RbacStore::assign_role` error string) is a genuine
/// CLIENT-facing validation rejection — one of `validate_assignment`'s own
/// messages, or `assign_role`'s own built-in-system-role rejection (F1) —
/// rather than a store/query fault (`"database not open"`, a raw
/// `PQerrorMessage` string, or the ambiguous `"assign_role failed"`
/// fallback). Doomgoose external review, PR #4985 IMPORTANT finding #3: both
/// the REST and MCP `assign_rbac_role` twins previously mapped EVERY
/// `!assign_role(...)` outcome to a 400/`kInvalidParams` client error
/// unconditionally — a genuine store fault (a dropped connection, a Postgres
/// error) was misreported as "your input was rejected" rather than the
/// retryable 503/`kInternalError` it actually is.
///
/// ALLOWLIST, not a denylist, by design: an unrecognized FUTURE error string
/// from `assign_role` (one this list has not been updated for) defaults to
/// the SAFER "store fault, retryable" classification rather than silently
/// masquerading as a permanent client rejection. EXTEND this allowlist
/// whenever `validate_assignment`/`assign_role` grows a new genuine
/// client-validation message — match the FIXED, non-interpolated wording
/// only, never a caller-controlled substring (`role_name`/`principal_id` are
/// interpolated into several of these messages).
///
/// Scoped to `assign_role` only — `unassign_role`'s error vocabulary is
/// different (no `validate_assignment` call) and is already correctly
/// classified via `is_rbac_last_admin_refusal` above; do not reuse this
/// helper for unassign's errors.
[[nodiscard]] inline bool rbac_assign_error_is_client_fault(std::string_view msg) noexcept {
    return msg.find("reserved 'engine:' namespace may only be assigned under") !=
               std::string_view::npos ||
           msg.find("unrecognized principal_type '") != std::string_view::npos ||
           msg.find("must be in the reserved 'engine:<slug>' namespace") !=
               std::string_view::npos ||
           msg.find("cannot be granted the admin/full-access role") != std::string_view::npos ||
           msg.find("cannot be granted a built-in system role") != std::string_view::npos;
}

/// Build the `groups.name` used for an IdP-sourced group: `source:external_id`.
/// `source == "local"` groups are NOT namespaced — returns `external_id`
/// unchanged. The confused-deputy fix for #1832.
[[nodiscard]] std::string namespaced_group_name(const std::string& source,
                                                const std::string& external_id);

} // namespace yuzu::server
