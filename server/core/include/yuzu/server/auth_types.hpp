#pragma once

// Value types and free helpers of the auth surface. Include this when a file needs
// Session, Role and the like; include auth.hpp only when it needs AuthManager, so
// that an AuthManager change does not recompile every user of these types.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace yuzu {
class MetricsRegistry;
}
namespace yuzu::server {

/// Typed failure of the enrollment-token / pending-agent store surface
/// (WS-6 slice 6.2), shared by `AuthDB` (the store) and `auth::AuthManager`
/// (which routes every enrollment call to it). Defined here, not in
/// auth_db.hpp, so this header stays free of store headers. Deliberately a
/// closed set of failures (two outages, two caller-input refusals), distinct from
/// "not found"/"rejected"/"absent", which are SUCCESSFUL outcomes carried in the
/// value channel: a caller can never read a store outage as an empty result.
enum class StoreError : std::uint8_t {
    /// The store could not be reached: pool lease not acquired, OR no AuthDB is
    /// attached to the AuthManager (shutdown / never wired) — fail CLOSED.
    Unavailable,
    /// A statement or transaction ran (or the connection broke) and failed.
    QueryFailed,
    /// A caller-supplied value violated a bound (empty/oversize/embedded NUL/
    /// out-of-range). Not a store outage — maps to INVALID_ARGUMENT / 400.
    InvalidInput,
    /// Only from `AuthDB::add_pending` / `ensure_enrolled` called with
    /// `enforce_new_id_charset`: the write WOULD HAVE CREATED a row for an id that
    /// fails `auth::is_valid_new_agent_id`, so it was refused and nothing was
    /// written. Caller input like `InvalidInput`, but kept distinct so a handler can
    /// answer it exactly like the door's charset refusal.
    CharsetRefused,
};

/// True iff `e` is a store outage (fail-closed UNAVAILABLE/503), not bad input.
[[nodiscard]] inline bool is_store_unavailable(StoreError e) noexcept {
    return e != StoreError::InvalidInput && e != StoreError::CharsetRefused;
}

class AuthDB;
class SessionStore;       // HA WS-1/1a — durable operator sessions (Postgres, ADR-2002 §4)
struct SessionRow;        // session_store.hpp — the durable row shape
struct SessionWriteParams; // session_store.hpp — duration-based create params (DB-clock authoring)
struct LocalMfaProof; // session_store.hpp: a carried MFA proof, {factor generation, DB instant}
                      // (#6079)
class CredentialChangeOwner;    // credential_change_owner.hpp — #5342 one-transaction credential change
class RbacStore;                // rbac_store.hpp, #4966 last-Administrator guard for account lifecycle
struct CredentialChangeRequest; // credential_change_owner.hpp
struct CredentialChangeOutcome; // credential_change_owner.hpp
class MfaDisableOwner;          // mfa_disable_owner.hpp: #6079 PR 2c one-transaction MFA factor clear
struct MfaDisableRequest;       // mfa_disable_owner.hpp
struct MfaDisableOutcome;       // mfa_disable_owner.hpp
} // namespace yuzu::server

namespace yuzu::server::auth {

/// Maximum session token length (64 hex chars = 32 bytes random). Reject longer to prevent DoS.
inline constexpr std::size_t kMaxSessionTokenLength = 64;

/// Maximum API token length (raw token before hashing). Raw tokens can be up to 256 chars.
inline constexpr std::size_t kMaxApiTokenLength = 256;

enum class Role { user, admin };

/// Outcome of re-checking a credential that is already in use — the tri-state a
/// HELD-OPEN connection needs and a request does not.
///
/// Ordinary request auth collapses "definitively gone" and "we cannot reach the
/// store to find out" into one answer, because both mean 401. A long-lived
/// stream cannot: a revocation must cut it immediately, while an unreachable
/// auth store must NOT cut every stream on the fleet at the same instant
/// (ADR-1005 Decision 15(c)/(i), chaos CH-4) — the consumer rides out an
/// indeterminate answer for a bounded grace window instead.
///
/// The underlying type is pinned so this can be opaquely forward-declared by
/// consumers (e.g. `mcp_stream.hpp`) without dragging in this header: a later
/// `: std::uint8_t` here would otherwise silently name a different type in every
/// TU that saw only the forward declaration — an ODR violation with no diagnostic.
enum class CredentialCheck : int {
    kValid,
    kRevoked,       ///< definitive: signed out, expired, revoked, rebound, or absent
    kIndeterminate, ///< the auth store could not answer — NOT evidence of revocation
    /// Valid, but the answer came from a cache — nothing was asked of the
    /// authoritative store on this tick (#2367).
    ///
    /// This exists because "still valid" and "re-confirmed valid" are different
    /// facts to a held-open stream, and conflating them silently extends how
    /// long a stream can outlive its credential. A consumer that treats this as
    /// plain `kValid` and resets its grace clock makes cache residency and the
    /// grace window ADD: the stream rides the cache, and only once the cache
    /// expires does a full FRESH grace window start. The consumer must instead
    /// keep measuring its grace budget from the last AUTHORITATIVE `kValid`, so
    /// total survival past a real confirmation stays bounded by the grace
    /// window however much of it was spent on cached answers.
    ///
    /// Not a denial and not a degradation — the credential IS valid. A consumer
    /// that does not model staleness may safely treat this as `kValid`; it will
    /// simply inherit the additive window described above.
    ///
    /// PRODUCER INVARIANT: every site that returns this must be bounded by a
    /// staleness limit the consumer knows about. `McpStreamPump` clamps its
    /// authoritative floor forward by `Config::revalidate_max_staleness`, which
    /// is wired from its ONE producer's cache TTL, the engine liveness cache
    /// (`EnginePrincipalStore::kAuthCacheTtl`). A second producer reaching that
    /// pump with a longer window, added without raising that config, would
    /// silently over-grant grace — the clamp would credit a confirmation that
    /// never happened.
    ///
    /// The other producer is `AuthRoutes::stream_authority`, for a session
    /// cookie served from a cache that was not freshly confirmed
    /// (`kSessionConfirmationFreshness`). It never reaches the pump
    /// (`revalidate_stream` reports such a session as `kValid`); its consumer,
    /// `StreamAuthorityWatch`, rides it like `kIndeterminate`.
    kValidStale,
};

/// Where a credential re-check may take its answer from. Passed explicitly (no default) to
/// `AuthRoutes::revalidate_stream`, so each caller states which question it asks.
///
/// Pinned `: int` like `CredentialCheck`, so a forward declaration elsewhere names the same type.
enum class CredentialReadMode : int {
    /// The MCP stream pumps' tick: the process-local API-token cache (60 s) and the
    /// engine-principal liveness cache (15 s) may answer, and a revoke handled by another
    /// replica is seen only when they age out (#4766, #2367).
    kCached,
    /// A boundary check on an already-authenticated operation (the workflow run's per-step
    /// check): API tokens and the backing engine principal are read from their durable rows,
    /// never from those caches, so a revoke committed by any replica before the read is seen.
    /// A cookie session has no such cache to bypass: it is adjudicated by
    /// `AuthManager::validate_session` in both modes (see `revalidate_stream`).
    kAuthoritative,
};

/// How old the last successful session-generation poll may be for a cached session still to count
/// as freshly confirmed by the database (#7815, stream rechecks only). Above the ~1 s poll
/// interval, so that a validation which lost the single-flight poll to another caller is not called
/// stale.
inline constexpr std::chrono::milliseconds kSessionConfirmationFreshness{5000};

/// Whether a session validation counts as ACTIVITY. Passed explicitly (no default) to
/// `AuthManager::validate_session`, so each caller states whether the read may slide the idle
/// window.
///
/// `kNone` runs the identical adjudication as `kSlide` (the absolute expiry, the idle verdict
/// including the authoritative re-read and the account gate). It fills a cold cache entry and never
/// replaces one, and it skips the two writes that record activity: the in-memory slide of `last_activity_at` /
/// `steady_last_activity`, and the durable `SessionStore::touch_activity` mirror. A held-open
/// stream that rechecks its cookie every tick uses it, so an open page cannot keep an idle
/// session alive (#7815).
enum class SessionTouch : int {
    kSlide, ///< an ordinary request: the read counts as activity
    kNone,  ///< a recheck: adjudicate, never record activity
};

struct UserEntry {
    std::string username;
    Role role;
    std::string salt_hex;
    std::string hash_hex;
    /// #1852 — `'local'` for a password-authenticated account (auth.db
    /// migration v6 default; every pre-v6 row and every row created via
    /// `upsert_user` is `'local'`), `'oidc'`/`'saml'`/`'ad'` for a durable
    /// SSO identity auto-provisioned by `AuthDB::upsert_sso_identity`. Not
    /// populated by every list/read path — see the call site's doc comment.
    std::string identity_source{"local"};
    /// Gate 5 chaos-injector CH-1 (#4020 follow-up): a stamp from
    /// `AuthManager::next_role_version_()`'s single PROCESS-WIDE monotonic
    /// counter, taken every time ANY entry (any username) is created or has
    /// `.role` mutated in place - NOT a per-username counter starting at 0.
    ///
    /// #4107 (row-locking rewrite) REMOVED the only code that ever COMPARED
    /// this stamp - `recheck_role_after_credential_check` now serializes via
    /// a real Postgres row lock instead (see that function's header doc),
    /// and no longer reads `pre_check_version` at all. This field is
    /// retained purely as a write-ordering stamp: every writer still bumps
    /// it in lockstep with `.role` (an invariant several reviewers have
    /// checked for and relied on), which is useful for future consumers and
    /// for reasoning about write ordering, but nothing compares it for
    /// correctness today. The history below (why it's process-wide, not
    /// per-username) explains the counter's DESIGN and remains accurate;
    /// just read every "the compare-guard" reference below as "the retired
    /// compare-guard, historical context for why this field is shaped the
    /// way it is."
    ///
    /// Comparing this stamp instead of `.role` itself in the (retired)
    /// recheck compare-guard closed an ABA hole a role-VALUE compare cannot:
    /// a promote-then-demote back to the same role value inside one PBKDF2
    /// window would satisfy a value-equality guard and let a stale read win
    /// over the demote that already landed. A cpp-safety re-review of the
    /// first version of that fix (which used a per-username counter
    /// carried forward across `upsert_user`/reactivate) found that a
    /// PER-USERNAME scheme reopens the identical class through a different
    /// door: `remove_user()` erases the cache entry outright, and
    /// `reactivate_user()`/a fresh cold hydrate then reinstalls a NEW entry
    /// whose counter restarts at a low value (typically 0) - a stale
    /// in-flight call's captured pre-check version could coincidentally
    /// match that reset value. A single process-wide source stamped at
    /// EVERY write (including first creation, not just later mutation) made
    /// any two equal stamps observed by this process mean the exact same
    /// write event, full stop - erase/reinsert included. Only a u64
    /// wraparound (~2^64 writes across every username combined, over one
    /// process's lifetime) could theoretically repeat a stamp, which was
    /// never a realistic concern.
    ///
    /// One creation path is a carve-out, not covered by "every entry is
    /// stamped": `load_config()`'s cfg-file bulk load builds entries directly
    /// and never calls `next_role_version_()`, so a cfg-seeded entry keeps
    /// this field's struct-default `0`. Safe ONLY because
    /// `role_version_epoch_` starts at 1 and can never (re)issue 0 - see that
    /// field's own doc - and because `load_config()` runs boot-only,
    /// single-threaded, strictly before `set_auth_db()` is ever called on the
    /// same `AuthManager` (`main.cpp`), so no in-flight recheck call can exist
    /// yet to capture a stale `pre_check_version` against one of these
    /// entries. A future config-reload feature reusing `load_config()` at
    /// runtime would need to stamp these entries too, or it would reopen
    /// this exact ABA class for cfg-file-seeded accounts.
    std::uint64_t role_version{0};
};

struct Session {
    /// STABLE authorization principal. For local/API-token auth this is the
    /// login username; for OIDC/SSO auth (#1837) this is `"oidc:" + iss +
    /// "#" + sub` — the IdP-issuer-scoped, immutable subject claim — NEVER a
    /// human-readable label. `check_permission`, `reconcile_idp_memberships`,
    /// elevation eligibility, and every audit `principal` field key on THIS
    /// field. Two SSO users who happen to share a display name (or a display
    /// name that later changes, e.g. after a legal name change) must never
    /// collide or resolve to the same principal — see
    /// docs/auth-architecture.md "Stable principal vs. display name".
    std::string username;
    /// Human-readable label for UI/audit-DETAIL rendering only — NEVER used
    /// for authorization or as a map/store key. For local auth this mirrors
    /// `username`; for OIDC/SSO auth this is the IdP `name` claim (falling
    /// back to `email`) at the time of the most recent login, so it tracks
    /// display-name changes without perturbing the stable `username` above.
    std::string display_name;
    Role role;
    /// Absolute session-lifetime ceiling. WALL-CLOCK (`system_clock`) since
    /// HA WS-1/1a (ADR-2002 §4): sessions are durable Postgres rows, so their
    /// lifetime is an absolute wall-clock instant that any replica compares
    /// against, not a per-process monotonic point. The NTP-step resistance the
    /// former `steady_clock` gave is replaced by (a) the DB-primary clock being
    /// a monitored security dependency (WS-11) and (b) the hard wall-clock
    /// ceilings on the elevation/MFA windows below.
    std::chrono::system_clock::time_point expires_at;
    // "local", "oidc", "saml", "api_token", "mcp_token", or "engine_token" (six values —
    // docs/auth-engine-principals-design.md §6; the sixth is minted only by
    // AuthRoutes::synthesize_token_session for a principal_kind="engine" ApiToken).
    std::string auth_source{"local"};
    std::string oidc_sub;             // OIDC subject claim (empty for local auth)
    std::string token_scope_service;  // Non-empty = token scoped to this service
    std::string mcp_tier;             // "readonly", "operator", "supervised", or "" (not MCP)
    /// The `ApiToken::token_id` of the bearer credential this session was synthesized from
    /// (`AuthRoutes::synthesize_token_session`); empty for every cookie session. Never persisted
    /// (token sessions are synthesized per request). Read only through
    /// `IssuanceCaller::from_session_fields`, so `ApiTokenStore` can recheck the caller's own
    /// token row under the principal lock (token issuance hardening).
    std::string api_token_id;
    /// Discriminator for the session's principal class — "human" (default) or
    /// "engine". Token sessions are synthesized fresh per request and never
    /// persisted (design doc §6); `synthesize_token_session` sets this from the
    /// source `ApiToken::principal_kind` and every other session-creation site
    /// leaves the "human" default. The durable `sessions` row carries the column
    /// (session_store.cpp), and a CHECK on it keeps the stored value inside
    /// {human, engine} and consistent with `auth_source`. Do NOT branch on this
    /// field to decide whether a session is an engine: use `is_engine()` below.
    /// Never infer principal kind from the shape of `username`.
    std::string principal_kind{"human"};

    /// True when `role` is the user floor because the account's role could not be read (the auth
    /// store failed), not because the account holds that role. Set only by
    /// `AuthRoutes::synthesize_token_session`, only for a human token session whose
    /// `AuthManager::get_user_role` answered `DbError`; never set for a missing or invalid
    /// account, and never persisted (token sessions are synthesized per request). The floor stays
    /// in force. Its one reader is the legacy branch of `AuthRoutes::require_permission_impl`,
    /// which answers a retryable 503 instead of a 403 when this is set and the admin role it
    /// would have refused for was the thing that could not be read.
    bool role_unread{false};

    /// True iff this session authenticates as an ADR-0031 engine principal.
    /// The canonical engine-session discriminator (#2343): every decision, gate
    /// and audit-class site on a `Session` uses this, so a session classified as
    /// an engine by either field is an engine everywhere. One helper takes bare
    /// fields instead of a `Session` and copies this predicate by hand:
    /// `principal_quota_gate.hpp`'s `apply_engine_quota_gate`, which must change
    /// together with it. `same_site_write_policy.hpp` and `web_utils.hpp` also take
    /// a bare `auth_source`, but they classify the transport (bearer token or
    /// cookie), not engine-ness.
    [[nodiscard]] bool is_engine() const {
        return principal_kind == "engine" || auth_source == "engine_token";
    }

    /// Timestamp of the most recent successful MFA proof on this session
    /// (login completion or step-up). Default-constructed sentinel means
    /// "no MFA proof yet". WALL-CLOCK (`system_clock`) since HA WS-1/1a
    /// (durable rows). Compared against
    /// `system_clock::now() - cfg.mfa_step_up_window_secs` by high-risk route
    /// handlers, which fail CLOSED on a backward step (a proof timestamped
    /// AFTER `now` is treated as no proof — see mfa_step_up.cpp). SOC 2 CC6.6 —
    /// see docs/auth-mfa-design.md.
    std::chrono::system_clock::time_point mfa_verified_at{};

    /// JIT admin elevation (SOC 2 CC6.3/CC6.6). When `system_clock::now() <
    /// elevated_until` (AND the window is within the `kMaxElevationWindow` hard
    /// ceiling — see `is_elevated()`), this session's EFFECTIVE role is `admin`
    /// regardless of the base `role` — a time-boxed, justified, MFA-gated
    /// activation set by `POST /api/v1/elevate` (eligibility =
    /// `users.elevation_eligible`). The default-constructed sentinel (epoch)
    /// means "not elevated". WALL-CLOCK since HA WS-1/1a (durable rows); the
    /// former monotonic NTP-step resistance is replaced by the paired
    /// `elevation_issued_at` anchor + `kMaxElevationWindow` ceiling below. See
    /// `effective_role()` and docs/auth-architecture.md "JIT admin elevation".
    std::chrono::system_clock::time_point elevated_until{};

    /// Wall-clock instant the current elevation was GRANTED (the max-delta
    /// anchor, ADR-2002 §4). Paired with `elevated_until`: `is_elevated()`
    /// rejects any elevation whose granted window `elevated_until -
    /// elevation_issued_at` exceeds `kMaxElevationWindow`, so a forward clock
    /// corruption (at grant, or a tampered durable row) cannot push admin
    /// beyond the hard ceiling independent of what `elevated_until` holds. Epoch
    /// sentinel when not elevated; set together with `elevated_until` at every
    /// grant site and cleared together on revoke.
    std::chrono::system_clock::time_point elevation_issued_at{};

    /// Inactivity (idle) timeout support (SOC 2 CC6.3). `last_activity_at` is
    /// bumped toward `system_clock::now()` on authenticated requests when the
    /// idle timeout is enabled (`AuthManager::session_inactivity_ > 0`),
    /// throttled to once per touch-granularity; `validate_session` rejects the
    /// session once `now - last_activity_at` exceeds the window — a sliding
    /// window UNDER the absolute `expires_at`. WALL-CLOCK (`system_clock`) since
    /// HA WS-1/1a: the sliding anchor is a durable row column advanced via
    /// `SessionStore::touch_activity` (which deliberately does NOT bump the
    /// write-generation), so any replica ages the session from the same
    /// absolute instant. `last_activity_persisted_at` throttles the durable
    /// mirror to at most one write per session per kActivityPersistGranularity,
    /// keeping the hot path off a per-request SQL write.
    ///
    /// Both are STAMPED at every session-creation and rehydration site. The `{}`
    /// member-init is the EPOCH, which is fail-closed: an unstamped session
    /// reads as instantly-idle (rejected), never a spurious keep-alive.
    /// **Invariant:** any path that inserts a Session into the validate-cache
    /// (creation OR rehydration from a `SessionRow`) MUST stamp
    /// `last_activity_at`, or the restored session is idle-evicted on its first
    /// validate when the feature is on.
    std::chrono::system_clock::time_point last_activity_at{};
    std::chrono::system_clock::time_point last_activity_persisted_at{};

    // ── Local monotonic adjudication (ADR-2002 §4 DB-clock authority, WS-1/1a) ──
    // Per-request authorization is decided against these steady_clock deadlines,
    // derived ONCE at session mint / cache-populate from the AUTHORITY clock
    // (Postgres `now()` for a durable session, this host's wall clock for the
    // legacy no-store path) by `AuthManager::derive_session_deadlines`. They are
    // immune to local wall-clock skew and steps: a +Nh-skewed replica derives the
    // same REMAINING duration and ages it monotonically. The system_clock fields
    // above stay the AUTHORED ABSOLUTE instants — used for display/audit and as
    // the suspend backstop (a steady_clock deadline is blind to host suspend; a
    // generous wall sanity ceiling on the absolute instant is not — see
    // is_elevated / validate). The `{}` (steady-epoch) sentinel is fail-closed:
    // an underived session reads as instantly-expired / not-elevated / no-proof.
    std::chrono::steady_clock::time_point steady_expires{};        ///< base-lifetime deadline
    std::chrono::steady_clock::time_point steady_elevated_until{}; ///< {} = not (validly) elevated
    std::chrono::steady_clock::time_point steady_last_activity{};  ///< idle slide anchor
    std::chrono::steady_clock::time_point steady_mfa_verified{};   ///< {} = no valid MFA proof
    /// Durable-touch throttle marker — the local MONOTONIC instant this replica
    /// last mirrored `last_activity` to the store (seeded at populate from how
    /// stale the durable row already is). The throttle MUST be steady, not wall:
    /// gating the durable write on `system_clock` vs a DB-authored timestamp
    /// (cross clock domains) lets host skew suppress touches so an actively-used
    /// session idles out on another replica / after failover (adversarial-review
    /// CDX-P1-001) — the very cross-host-skew contract WS-1/1a exists to close.
    std::chrono::steady_clock::time_point steady_last_persisted{};
};

/// Defense-in-depth hard ceiling on any JIT elevation window (ADR-2002 §4).
/// With sessions on wall-clock (durable rows), `is_elevated()` additionally
/// rejects any elevation whose granted window (`elevated_until -
/// elevation_issued_at`) exceeds this bound — so a forward clock corruption at
/// grant time, or a tampered durable row, cannot extend admin beyond it,
/// INDEPENDENT of the per-deployment `--jit-max-elevation-secs` clamp the caller
/// applies at grant. Chosen generously so every legitimate grant (default 1h,
/// config-capped) passes while an implausible far-future value is refused.
inline constexpr auto kMaxElevationWindow = std::chrono::hours(24);

/// Wall-clock sanity tolerance for the suspend backstop (ADR-2002 §4, design-
/// review H5). A steady_clock deadline is blind to host/VM suspend
/// (CLOCK_MONOTONIC pauses), so a cached session could out-live its authored
/// expiry by the suspend duration. The absolute `system_clock` deadline is the
/// backstop, consulted with THIS slack. The tradeoff: a replica whose local wall
/// clock is synced within this slack of the DB primary is never wrongly rejected,
/// and only a gross wall jump past expiry (a long suspend) trips it; but a replica
/// whose wall clock LEADS the DB primary by MORE than this slack WILL fail-CLOSED
/// (spurious 401 / re-auth) on a session in its last (skew − slack). That is
/// deliberate and fail-safe — it requires replicas to be roughly NTP-synced within
/// this slack, which is the operational precondition for the suspend backstop
/// (the steady deadline alone handles arbitrary skew; this only backstops
/// suspend). Bounds suspend over-extension to this slack + the residual, negligible
/// against an 8h session / 24h elevation ceiling.
inline constexpr auto kWallSanitySkew = std::chrono::minutes(5);

/// One authoritative read of a session's durable MFA proof (the approver freshness gate,
/// #6079; `AuthManager::read_durable_mfa_proof`). `mfa_verified_ms` is the Postgres-authored
/// proof instant (an OIDC session carries the IdP-asserted instant, clamped at login) and
/// `db_now_ms` the database clock read in the SAME SELECT, so `db_now_ms - mfa_verified_ms`
/// is a proof age that no replica clock, steady or wall, can stretch (ADR-2002 s4). Only
/// `kRow` carries the two instants and the factor generation. A value-initialised result is
/// `kUnavailable`: a caller that forgets to fill it fails closed. So does an `AuthManager` with
/// no SessionStore attached: a serving process always has one (the server refuses to boot
/// without Postgres), so that shape is a wiring fault and is reported as an unavailable read,
/// never aged on a replica clock. A LOCAL session's read is also turned `kUnavailable` by
/// `AuthRoutes::durable_mfa_proof_for` while the session store's rebind guard is not observed in
/// force (`AuthManager::stored_binding_trustworthy`), and for the read whose validation could
/// not run (`guard_unverified`, `AuthManager::stored_binding_read_confirmed`): a binding that
/// cannot be trusted is never read as one. The raw `read_durable_mfa_proof` does not apply that,
/// because an SSO session carries no binding.
struct DurableMfaProof {
    enum class Source {
        kUnavailable, ///< read degraded or no store attached: fail closed, never "no proof"
        kAbsent,      ///< no such durable session, or it belongs to another principal
        kRow,         ///< `mfa_verified_ms` / `db_now_ms` are valid
    };
    Source source{Source::kUnavailable};
    std::int64_t mfa_verified_ms{0}; ///< 0 = the row carries no proof
    std::int64_t db_now_ms{0};
    /// The factor generation the stored proof is bound to
    /// (`session_store.sessions.mfa_factor_gen`). 0 = UNBOUND: a legacy row, a row the rebind guard
    /// unbound, or a proof written before the binding existed. A binding decision treats an unbound
    /// proof as no proof. Meaningful only for `kRow`.
    std::int64_t mfa_factor_gen{0};
    /// With `kUnavailable` only: the read itself succeeded but the stored generation cannot be
    /// trusted because the session store's rebind guard is not observed in force
    /// (`AuthRoutes::durable_mfa_proof_for`). That state is sticky until an operator repairs the
    /// guard and restarts, unlike a failed read, so a caller must not advertise a retry for it.
    bool binding_untrusted{false};
    /// With `kRow` only: the session store's rebind guard could not be validated on this read (a
    /// catalog query that did not run; see `FoundSession::guard_unverified`). The row is real and
    /// an SSO approver may use it, but a LOCAL binding decision must refuse the read as
    /// unavailable and transient (`AuthManager::stored_binding_read_confirmed`).
    bool guard_unverified{false};
};
static_assert(DurableMfaProof{}.source == DurableMfaProof::Source::kUnavailable,
              "a default-constructed DurableMfaProof must refuse (fail closed)");
static_assert(static_cast<int>(DurableMfaProof::Source::kUnavailable) == 0,
              "kUnavailable must stay the zero value");

/// True iff `s` currently holds an unexpired, in-ceiling JIT admin elevation.
/// Decided against the local MONOTONIC steady deadline derived at populate
/// (ADR-2002 §4 DB-clock authority) — immune to local wall skew/steps — with a
/// generous wall-clock sanity backstop for steady_clock's suspend-blindness. The
/// authored-width ceiling and future-issued rejection are pre-applied when
/// `steady_elevated_until` is derived (derive_session_deadlines); {} means not
/// (validly) elevated.
inline bool is_elevated(const Session& s) {
    if (s.steady_elevated_until.time_since_epoch().count() == 0)
        return false;
    if (std::chrono::steady_clock::now() >= s.steady_elevated_until)
        return false;
    // Suspend backstop: the absolute authored instant, consulted only with the
    // generous slack so a skewed-but-not-suspended replica is unaffected.
    if (s.elevated_until.time_since_epoch().count() != 0 &&
        std::chrono::system_clock::now() > s.elevated_until + kWallSanitySkew)
        return false;
    return true;
}

/// The session's EFFECTIVE legacy role: `admin` while a JIT elevation is active,
/// otherwise the base `role`. THE authorization functions
/// (`require_admin`/`require_permission`/`require_scoped_permission`) must gate
/// on this, never the raw `role`, so an elevated session is treated as admin for
/// the window and auto-reverts when it lapses.
inline Role effective_role(const Session& s) { return is_elevated(s) ? Role::admin : s.role; }

// ── Enrollment tokens (Tier 2) ──────────────────────────────────────────────

/// Epoch milliseconds read from the store -> a clock value, SATURATING. A bare
/// `time_point{milliseconds{ms}}` multiplies by the clock's ticks-per-millisecond and wraps for a
/// large `ms`: on a nanosecond system_clock (libstdc++) anything past about year 2262, so a
/// far-future expiry carried in by the legacy .cfg import (the epoch may be any year up to 9999)
/// came back negative and rendered as Expired or as a garbage date, while the SQL consume path
/// still accepted the token. A value above the clock's range is `time_point::max()`, which every
/// enrolment-token reader treats as the "never expires" sentinel (the list shows "Never"), and a
/// value below it is `time_point::min()`. In-range values convert exactly.
[[nodiscard]] inline std::chrono::system_clock::time_point
epoch_ms_to_time_point(std::int64_t ms) noexcept {
    using Clock = std::chrono::system_clock;
    using std::chrono::duration_cast;
    using std::chrono::milliseconds;
    constexpr std::int64_t kMaxMs = duration_cast<milliseconds>((Clock::duration::max)()).count();
    constexpr std::int64_t kMinMs = duration_cast<milliseconds>((Clock::duration::min)()).count();
    if (ms > kMaxMs)
        return (Clock::time_point::max)();
    if (ms < kMinMs)
        return (Clock::time_point::min)();
    return Clock::time_point{duration_cast<Clock::duration>(milliseconds{ms})};
}

struct EnrollmentToken {
    std::string token_id;   // Short display ID (first 8 hex chars)
    std::string token_hash; // SHA-256 hash of the actual token (stored, never raw)
    std::string label;      // Admin-assigned label (e.g. "NYC office rollout")
    int max_uses;           // 0 = unlimited
    int use_count;          // How many times this token has been used
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point expires_at; // time_point::max() = never
    bool revoked;
    /// Last agent_id that consumed this token (W1.4 / #827). Populated on
    /// every successful consume so the lost-race audit detail can name the
    /// winner ("already_consumed_by=<agent_id>"). Empty on a freshly-created
    /// token or on a multi-use token before its first consume. Never the
    /// raw token — only the agent_id presented to `consume_and_enroll`.
    std::string last_consumed_by_agent_id;
};

/// Typed rejection reason for `AuthManager::consume_and_enroll` (the token-half
/// of its outcome; W1.4 / #827, folded into the atomic consume-and-enroll by
/// WS-6 6.2 — see `ConsumeEnrollResult` below). Naming style matches W1.2's
/// `DeviceTokenValidateError`
/// (snake_case variants) so SIEM filters can grep across both. Variants
/// are operator-facing — they surface in audit `detail` rows and as
/// Prometheus label values; the public wire shape is uniform ("invalid,
/// expired, or exhausted enrollment token") so no token-shape oracle leaks.
enum class EnrollmentTokenError {
    /// Empty / oversize / structurally malformed raw token. Length-bound
    /// enforced at handler entry (W1.1 UP-H2 pattern, > 256 chars → reject).
    invalid_input,
    /// Hash does not match any token in the store.
    not_found,
    /// Token row exists but `revoked = true`.
    revoked,
    /// Token row exists but `now > expires_at`.
    expired,
    /// Token row exists, not revoked, not expired, but `use_count >=
    /// max_uses` at consume time — either it was previously exhausted, or
    /// a concurrent consume won the race for the last available use. The
    /// race-lost case is distinguishable from "stale exhausted" by
    /// comparing `claim_when_consumed.last_consumed_by_agent_id` against
    /// the current presenter; the caller surfaces this in audit detail.
    already_consumed,
    /// Internal error during consume (lock unavailable, persistence
    /// failure). Caller treats as a hard reject and pages SRE.
    internal_error,
};

/// Successful claim, carried in `ConsumeEnrollResult::claim` on the `enrolled`
/// outcome of `AuthManager::consume_and_enroll`. Carries enough context for
/// the success-path audit row and for telling
/// "this consume won an actual race" from "this consume was uncontested".
/// `prior_use_count` is the use_count BEFORE this consume — when it's > 0
/// for a max_uses > 1 token, this consume shared the token with prior
/// agents (legitimate multi-use). The token_id is the public-display
/// short ID (8 hex chars), safe to emit in audit detail.
struct EnrollmentClaim {
    std::string token_id;
    int max_uses{0};        // 0 = unlimited
    int use_count_after{0}; // After this consume
    bool single_use{false}; // max_uses == 1 → token is now exhausted
};

/// Result of a successful `create_enrollment_token`. `raw_token` is shown once;
/// `token_id` (8 hex chars of the hash) is the admin-facing handle.
struct CreatedEnrollmentToken {
    std::string raw_token;
    std::string token_id;
};

/// Outcome of the atomic `consume_and_enroll` (WS-6 6.2). Exactly one of:
///  - `enrolled`       : the token use was counted AND the agent row approved,
///                       in one store transaction. `claim` is populated.
///  - `token_rejected` : the token did not admit; `token_error` is the
///                       audit/metric reason (the WIRE message stays uniform)
///                       and `already_consumed_by` names the last consumer when
///                       `token_error == already_consumed`.
///  - `admin_denied`   : the token was valid but an administrator has denied
///                       this agent_id. The whole txn rolled back — the token's
///                       use_count is unchanged (closes #1135).
///  - `charset_refused`: only when the caller asked for `enforce_new_id_charset`
///                       and the upsert would have CREATED a row for an id that
///                       fails `is_valid_new_agent_id`. The whole txn rolled back:
///                       the use_count is unchanged and no row exists.
/// A store outage is NOT a value here — it is the `StoreError` on the outer
/// `std::expected`.
struct ConsumeEnrollResult {
    enum class Kind : std::uint8_t { enrolled, token_rejected, admin_denied, charset_refused };
    Kind kind{Kind::token_rejected};
    EnrollmentClaim claim{};                                        ///< enrolled only
    EnrollmentTokenError token_error{EnrollmentTokenError::not_found}; ///< token_rejected only
    std::string already_consumed_by;                                ///< token_rejected only
    /// token_rejected only: the token is valid but NOT single-use and the caller asked for
    /// `require_single_use` (WP01 re-enrolment). Nothing was consumed (the predicate refused it).
    bool not_single_use{false};
};

/// Maximum raw enrollment token length accepted at handler entry. Raw
/// tokens are 64 hex chars (32-byte CSPRNG output → bytes_to_hex). Tighter
/// than the 256-char W1.1 UP-H2 bound but uses the same `invalid_input_
/// length` audit detail to keep operator filters consistent across the
/// auth surfaces. Rationale: an enrollment token presented over the
/// gRPC Register RPC has no legitimate path that exceeds this bound —
/// anything longer is request-level garbage to be rejected before any
/// SHA-256 / map lookup work.
inline constexpr std::size_t kMaxEnrollmentTokenLength = 256;

/// Maximum agent_id length accepted at handler entry (W1.4 R2 / UP-H1).
/// Caps `RegisterRequest.info.agent_id` at the gRPC Register and gateway
/// ProxyRegister entry, before any audit emission, any auth-mgr lookup,
/// or any SHA-256 work. Without this cap a presenter can supply an
/// arbitrarily long agent_id (the protobuf has no length constraint) and
/// every downstream audit/analytics row carries the full string verbatim,
/// inflating audit-store I/O and SQLite row size into the megabyte range.
/// 256 chars matches `kMaxEnrollmentTokenLength` for parity — any legitimate
/// hostname-derived or UUID-derived agent_id fits in well under 100 chars.
inline constexpr std::size_t kMaxAgentIdLength = 256;

/// The byte rule both audit-trail floors below share: at most `max_len` bytes and no byte below
/// 0x20. Handlers call a floor, never this.
[[nodiscard]] inline bool is_audit_safe_bytes(std::string_view s, std::size_t max_len) noexcept {
    if (s.size() > max_len)
        return false;
    for (const char ch : s) {
        if (static_cast<unsigned char>(ch) < 0x20)
            return false;
    }
    return true;
}

/// The one audit-trail floor for an agent/device id taken raw from a URL, form field, JSON
/// body or tool argument. An id reaches `target_id` on every audit row a surface writes and on
/// the permission-denial audit, and the audit store scrubs NUL and invalid UTF-8 but keeps CR,
/// LF and TAB, so a handler refuses an id that is over `kMaxAgentIdLength` bytes or carries a
/// byte below 0x20 BEFORE any permission check or audit write. An empty id passes (each caller
/// decides whether empty is a refusal of its own). Never copy this predicate into a route:
/// call it.
[[nodiscard]] inline bool agent_id_is_audit_safe(std::string_view id) noexcept {
    return is_audit_safe_bytes(id, kMaxAgentIdLength);
}

/// The longest tag key `TagStore::validate_key` admits (a test pins the two together).
inline constexpr std::size_t kMaxTagKeyLength = 64;

/// The audit-trail floor for a tag KEY taken raw from a URL path, JSON body or tool argument:
/// the key reaches `target_id` (`agent_id:key`) on every tag audit row, so a handler refuses a
/// key that is over `kMaxTagKeyLength` bytes or carries a byte below 0x20 BEFORE any guard,
/// permission check or audit write. A size and control-byte check ONLY, never the key charset:
/// the delete paths must still reach a stored key that `TagStore::validate_key` would refuse.
/// An empty key passes (each caller answers its own "key required").
[[nodiscard]] inline bool tag_key_is_audit_safe(std::string_view key) noexcept {
    return is_audit_safe_bytes(key, kMaxTagKeyLength);
}

/// Charset a NEW agent_id must use at first registration: `[A-Za-z0-9._:-]`,
/// not made only of dots. The agent daemon generates a UUID v4
/// (`identity_store.cpp`, hex + `-`); an operator `--agent-id` is typically a
/// hostname-style name. Anything else (`/ ? # % & space` and so on) never
/// belongs in a page link or a path-routed API id, and a dot-only id is
/// collapsed by browsers. Applied ONLY where the store holds no row for the id
/// yet (`Register`/`ProxyRegister`): an id already enrolled, pending or denied
/// keeps working unchanged, so no existing agent is locked out; renderers
/// percent-encode and refuse dot-only ids for those (`url_path_segment`). The
/// handlers decide this from a single status read, so the row-creating writes
/// (`consume_and_enroll`, `ensure_enrolled`, `add_pending`) re-apply it at the
/// moment they would INSERT, when asked to (`enforce_new_id_charset`): a legacy row
/// removed between the read and the write cannot be re-created under a refused id.
[[nodiscard]] inline bool is_valid_new_agent_id(std::string_view id) noexcept {
    if (id.empty() || id.size() > kMaxAgentIdLength)
        return false;
    bool all_dots = true;
    for (const char ch : id) {
        const auto c = static_cast<unsigned char>(ch);
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-';
        if (!ok)
            return false;
        if (c != '.')
            all_dots = false;
    }
    return !all_dots;
}

/// Maximum length of any free-text field the enrollment/pending store accepts
/// (label, hostname, os, arch, agent_version, acting principal). The store
/// REJECTS longer values (`StoreError::InvalidInput`); the Register/ProxyRegister
/// handlers TRUNCATE agent-supplied descriptive fields to this cap first
/// (`sanitize_enrollment_text`), so an over-long hostname never strands an agent.
inline constexpr std::size_t kMaxEnrollmentTextLength = 256;

/// Defaults for an enrollment-token limit LEFT BLANK on a create surface.
/// The TTL default applies on every surface: the dashboard form and
/// `POST /api/settings/enrollment-tokens`, the batch endpoint's `ttl_hours`, and
/// the server CLI `--generate-tokens --token-ttl-hours`. The max-uses default
/// applies to the dashboard form and the single-token POST ONLY: the batch
/// endpoint and `--generate-tokens` keep their own single-use default
/// (`max_uses` 1). Wherever a default applies, an explicit `0` (including
/// `-0`/`00` on the surfaces that parse numbers that way) stays unlimited uses /
/// no expiry. `create_enrollment_token`'s own API is unchanged -- these are the
/// surfaces' own defaults, applied before the call.
inline constexpr int kDefaultEnrollmentTokenMaxUses = 100;
inline constexpr int kDefaultEnrollmentTokenTtlHours = 72;

// ── Pending agents (Tier 1) ─────────────────────────────────────────────────

enum class PendingStatus { pending, approved, denied };

struct PendingAgent {
    std::string agent_id;
    std::string hostname;
    std::string os;
    std::string arch;
    std::string agent_version;
    std::chrono::system_clock::time_point requested_at;
    PendingStatus status;
};

/// Outcome of `AuthDB::remove_pending`/`AuthManager::remove_pending_agent` (a hard
/// delete). A plain bool cannot distinguish "no such row" from "a row exists but
/// isn't `pending`" — and that distinction is load-bearing: the store only ever
/// hard-deletes a row whose status is `pending`, so a caller (and the audit row)
/// must be able to tell a refused reversal of an admin decision apart from a
/// plain not-found. Removing a `denied` row would delete the very guard
/// `kEnrollUpsertSql`'s `WHERE status <> 'denied'` depends on (the agent's
/// still-valid token could then re-enroll it with no audit trail explaining the
/// reversal); removing an `approved` row would silently deregister an enrolled
/// agent with no admin decision behind it.
enum class RemovePendingOutcome : std::uint8_t {
    removed,      ///< The row existed, was `pending`, and was deleted.
    not_found,    ///< No row exists for this agent_id.
    wrong_status, ///< A row exists but is `approved`/`denied` — refused, not deleted.
};

/// Outcome of `AuthDB::approve_pending`/`deny_pending` (and the `AuthManager` wrappers). Only a
/// `pending` row is ever moved: the decision is a guarded transition
/// (`UPDATE .. WHERE status = 'pending'`), like `bulk_transition` and `remove_pending`. An
/// unguarded UPDATE let a stale Approve on a denied row silently reverse the denial and a stale
/// Deny on an approved row flip an enrolled agent to denied, with nothing in the audit trail
/// to say an earlier decision had been overturned.
enum class PendingTransitionOutcome : std::uint8_t {
    changed,      ///< The row existed, was `pending`, and moved to the requested status.
    not_found,    ///< No row exists for this agent_id.
    wrong_status, ///< A row exists but is already `approved`/`denied` — left untouched.
};

/// Why `AuthManager::verify_password` refused (#5342 Gate 7, sec-3). The two
/// TRANSIENT kinds (`kStoreUnavailable`, `kCredentialChanged`) are NOT a wrong
/// password: a caller must answer them with a retryable 503 and must NEVER
/// count them toward account lockout or write a "login failed" evidence row —
/// a store blip or a concurrent password change is not a guess.
enum class VerifyFailure : std::uint8_t {
    kBadCredential,     ///< the password did not match the stored hash (or was over the max)
    kUnknownUser,       ///< no ACTIVE account by that name (incl. one removed mid-verify)
    kStoreUnavailable,  ///< an AuthDB read failed — transient, fail closed, retry
    kCredentialChanged, ///< the stored hash changed between the read and the row-locked
                        ///< recheck (a password change committed concurrently) — retry
};

/// True for the `VerifyFailure` kinds that are not a credential verdict.
[[nodiscard]] constexpr bool is_transient(VerifyFailure f) noexcept {
    return f == VerifyFailure::kStoreUnavailable || f == VerifyFailure::kCredentialChanged;
}

/// A successful `verify_password`: the DB-confirmed role AND the exact stored
/// hash the password was verified against. The hash is the anchor every later
/// step of the same login carries forward — the session mint's post-mint
/// recheck (`create_local_session`, a row-LOCKED re-read) denies if the stored
/// hash is no longer this one, the MFA enrolment bootstrap binds its guarded
/// UPDATE to it, and the self-service change compares it under the
/// `auth.users` row lock (`CredentialChangeOwner`) — so a password reset that
/// lands mid-flow can never be "completed" with the OLD credential.
/// Credential material: never log, audit, or serialise it.
struct VerifiedCredential {
    Role role{Role::user};
    std::string hash_hex;
};

/// Outcome of `AuthManager::remove_user_checked` (#4966). A closed answer so a caller can tell a
/// last-Administrator refusal and a store fault from "no such user", and can say truthfully what
/// state the account is in.
enum class RemoveUserOutcome : std::uint8_t {
    Removed,                  ///< the account was deactivated; caches and sessions are cleaned up
    NotFound,                 ///< unknown or already inactive: nothing was deactivated by this call
    LastAdministratorRefused, ///< deactivating it would remove the last member of a protected
                              ///< administrator population; NOTHING changed, the account is active
    StoreFailure,             ///< the guarded write did not complete, OR the guard is not wired
                              ///< while an AuthDB is (fail closed, never the unguarded path), OR
                              ///< a retry's session wipe failed on an already-inactive row.
                              ///< The row may or may not be deactivated (a lost COMMIT ack). On
                              ///< a failure of the guarded write itself the target's `users_`
                              ///< entry and sessions are evicted anyway (fail toward
                              ///< re-authentication). A repeated call (the dashboard DELETE)
                              ///< can complete it; an IdP retry of a SCIM request is NOT
                              ///< promised to (#5214)
    RemovedSessionWipeFailed, ///< the account IS deactivated (committed) but the durable session
                              ///< wipe failed, so the session row may survive (a local
                              ///< session is refused at validation): a repeated
                              ///< `remove_user_checked` re-runs the wipe (the dashboard DELETE
                              ///< offers that); a SCIM retry is NOT promised to repeat it
                              ///< (#5214)
};

/// Outcome of `AuthManager::provision_sso_identity` (#5182). The OIDC callback lets the sign-in
/// proceed on `kOk` and `kInvalidPrincipal` only; every other outcome refuses it.
enum class SsoProvisionOutcome : std::uint8_t {
    kOk,               ///< the row was written, or there is no durable store to write
    kInvalidPrincipal, ///< the store refused the principal id shape; no row can exist
    kWriteFailed,      ///< any other store failure (pool, SQL, embedded NUL)
};

/// What one SSO sign-in's write did to the account's administrator-group record (#5182): the
/// recorded group before and after, empty when nothing is recorded. Equal values are not a
/// transition (a re-assertion of the same group only refreshes the time).
struct SsoAdminFactChange {
    std::string previous_group;
    std::string stored_group;
};

/// Outcome of `AuthManager::update_role_checked` (#4966), the demotion twin of `RemoveUserOutcome`.
enum class UpdateRoleOutcome : std::uint8_t {
    Updated,                  ///< the role now equals the requested one (written, or already so)
    NotFound,                 ///< no such account
    LastAdministratorRefused, ///< demoting it would remove the last active local admin; NOTHING
                              ///< changed
    InactivePromotionRefused, ///< an inactive account cannot be made an admin; NOTHING changed
    StoreFailure,             ///< as `RemoveUserOutcome::StoreFailure`
    UpdatedSessionWipeFailed, ///< the role IS changed (committed) but the durable session wipe
                              ///< failed, so a session at the old role may survive. A repeated
                              ///< `update_role_checked` re-runs the wipe, but the dashboard role
                              ///< route answers an unchanged role with a 200 no-op BEFORE calling
                              ///< it, so that route offers no retry: the operator revokes the
                              ///< sessions
};

// OS-appropriate default paths.
std::filesystem::path default_config_path();
std::filesystem::path default_cert_dir();

std::string role_to_string(Role r);
/// "admin" -> Role::admin, "user" -> Role::user. Any other value (incl. empty) fails
/// safe to Role::user and logs a warning naming it (#4072) - never grants elevated
/// privilege, but the drift is not silent.
Role string_to_role(const std::string& s);

/// Shared group→role resolution for federated (OIDC/SAML) session creation.
/// Security-load-bearing: defaults to `Role::user`; promotes to `Role::admin`
/// ONLY on an EXACT match between `admin_group` and one entry of `groups`.
/// Never matches on NameID/email/display_name — those are attacker-controlled
/// values that ride in the same assertion/claims. `admin_group` empty ⇒
/// always `Role::user` (unconfigured deployment stays thin-slice-compatible).
/// Extracted from create_oidc_session's original guard (byte-equivalent
/// behaviour) and reused verbatim by create_saml_session — do not change
/// this function's semantics without security-guardian review.
Role resolve_role_from_groups(const std::vector<std::string>& groups,
                              const std::string& admin_group);

std::string pending_status_to_string(PendingStatus s);

} // namespace yuzu::server::auth
