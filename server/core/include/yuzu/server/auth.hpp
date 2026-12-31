#pragma once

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

class AuthManager {
public:
    static constexpr auto kSessionDuration = std::chrono::hours(8);
    static constexpr int kPbkdf2Iterations = 100'000;
    /// Minimum spacing between best-effort AuthDB `last_activity_at` mirror
    /// writes for one session, so the per-request idle-timeout touch does not
    /// become a per-request SQL write. The in-memory `Session::last_activity_at`
    /// is always fresh; only the durable mirror is throttled. 60 s matches the
    /// AuthDB cleanup-thread cadence.
    static constexpr auto kActivityPersistGranularity = std::chrono::seconds(60);

    /// Load users from config file. Returns false if file missing/corrupt.
    bool load_config(const std::filesystem::path& cfg_path);

    /// Persist current user list to disk.
    bool save_config() const;

    /// Interactive first-run: prompt for the ADMIN credentials only, write config.
    /// (No second account: only the admin cfg entry is provisioned into the auth
    /// store, so a cfg-only user could never sign in - #5343.)
    static bool first_run_setup(const std::filesystem::path& cfg_path);

    /// Authenticate; returns session token on success.
    std::optional<std::string> authenticate(const std::string& username,
                                            const std::string& password);

    /// Verify a username+password without creating a session. On match returns
    /// the DB-confirmed role and the stored hash it verified against
    /// (`VerifiedCredential`); on failure a TYPED reason (#5342 Gate 7) — a
    /// wrong password / unknown user is a credential verdict, an AuthDB read
    /// failure or a concurrent credential change is TRANSIENT (`is_transient`)
    /// and must never be counted or audited as a failed guess. Used by the
    /// MFA-aware login flow at AuthRoutes::POST /login to decide between "mint
    /// full session now" (no MFA enrolled) and "issue a pending token, wait
    /// for TOTP" (MFA enrolled). Histogram metrics observed on every call
    /// using the same labels as authenticate().
    [[nodiscard]] std::expected<VerifiedCredential, VerifyFailure>
    verify_password(const std::string& username, const std::string& password);

    /// Why `create_local_session` returned an empty token, for a caller that needs the cause
    /// for its audit row (#6079). `kNone` while a token was issued.
    enum class MintDenial : std::uint8_t {
        kNone,
        kPersistFailed,           ///< the durable session write failed (or no row came back)
        kVerificationFutureDated, ///< the carried instant was later than the DB clock: refused
        kRoleChanged,             ///< the post-mint recheck found the role changed
        kCredentialChanged,       ///< ... the stored credential changed
        kFactorChanged,           ///< ... the MFA factor generation changed since verification
        kRecheckUnavailable,      ///< ... the recheck itself hit a store error / removed account
    };

    /// Why `stamp_session_mfa_proof` did not leave a fresh bound proof on the session (#6079).
    enum class MfaStampOutcome : std::uint8_t {
        kStamped,       ///< the proof is stored (and, when bound, survived the recheck)
        kNoSession,     ///< no such session
        kStoreError,    ///< the durable write (or the recheck) hit a store error: nothing admitted
        kInvalidProof,  ///< a proof needs an instant > 0 and a non-negative generation
        kFutureDated,   ///< the carried instant was later than the DB clock: stored as no proof
        kFactorChanged, ///< the account's factor generation changed after the stamp: cleared
    };

    /// Create a session for a user who has already cleared the password, with NO MFA proof
    /// (password-only login; a step-up stamps one later). Same contract as the overload below
    /// for everything but the proof. #6079.
    std::string create_local_session(const std::string& username, Role role,
                                     const std::string& expected_hash_hex);

    /// Create a session for a user who has already cleared the password AND an MFA check,
    /// carrying the proof that check produced (#6079): `proof.factor_gen` is the factor
    /// generation the verifier read under the `auth.users` row lock and `proof.verified_ms` the
    /// DATABASE instant its loading statement captured, before any cryptographic check. Both
    /// are stored on the session as given; an instant later than the writing statement's
    /// `now()` is REFUSED (the session is revoked and an empty token returned, `denial` =
    /// `kVerificationFutureDated`), never clamped to an age-zero proof. After the write the
    /// post-mint recheck compares `proof.factor_gen` with the account's current generation
    /// under the row lock and revokes-and-denies on divergence (`kFactorChanged`), exactly as
    /// it does for a role or credential change. `{0, v > 0}` is a legal UNBOUND proof;
    /// `{g > 0, 0}` and negative values are a caller bug and mint nothing.
    ///
    /// Requires the account to already have an AuthDB `users` row when
    /// `auth_db_` is configured: post_mint_role_recheck (see its own doc)
    /// re-reads AuthDB immediately after minting and fails closed - empty
    /// string returned, no session - on ANY read failure, including a
    /// plain UserNotFound (never provisioned, or removed). Every real
    /// production caller (auth_routes.cpp's 3 call sites) is only reached
    /// after a local-auth verify_password() call that already guarantees
    /// the row exists; calling this directly for an account with no row
    /// (e.g. a test synthesizing a session for an OIDC/SCIM-only
    /// principal) will always be denied (#4107 CI finding, 38cc33b88).
    ///
    /// `expected_hash_hex` (#5342 Gate 7, REQUIRED — no default): the stored
    /// hash the caller's `verify_password` verified the password against
    /// (`VerifiedCredential::hash_hex`, carried through any MFA round trip on
    /// the pending entry). The post-mint recheck also requires the stored hash
    /// to STILL be this one, constant-time compared, and revokes-and-denies
    /// otherwise — so a pending login proven with the OLD password cannot be
    /// completed after an admin reset or a self-change committed in between.
    /// An empty value never matches a stored hash and so DENIES (fail closed);
    /// it never disables the check. Ignored in cfg-file-only mode (no AuthDB,
    /// no concurrent credential writer).
    std::string create_local_session(const std::string& username, Role role,
                                     const std::string& expected_hash_hex,
                                     const yuzu::server::LocalMfaProof& proof,
                                     MintDenial* denial = nullptr);

    /// TEST-ONLY: `create_local_session` WITHOUT the credential anchor — the
    /// post-mint role/active recheck still runs, only the stored-hash compare
    /// is skipped. For tests that synthesise a session for a principal whose
    /// password they never verified (fixtures for unrelated route suites).
    /// Production code MUST NOT call this — no caller in `server/core/src/**`
    /// references it; every production mint follows a real password
    /// verification and passes its hash to `create_local_session`.
    ///
    /// `mfa_verified == true` (#6079) binds the proof to the LIVE identity: when an AuthDB knows
    /// the user and it is enrolled, the proof carries that account's current factor generation
    /// and the database clock from the same read; an un-enrolled user gets an UNBOUND proof at
    /// the database clock; any error, no AuthDB, or no SessionStore (the legacy path, judged on
    /// this host's clock) gets an unbound proof at the wall clock (test-only: the store still
    /// refuses an instant later than its own `now()`). So no
    /// existing call site changes. A test that enrols the user AFTER minting holds an unbound
    /// proof by design.
    std::string create_local_session_for_test(const std::string& username, Role role,
                                              bool mfa_verified);

    /// Stamp a carried MFA proof on the named session (#6079) and say why it did not take.
    /// The durable write stores `proof` as given (`{0, v > 0}` is a legal UNBOUND proof); an
    /// instant later than the writing statement's `now()` stores NO proof and NO binding
    /// (`kFutureDated`). A bound proof is then rechecked under the account's `auth.users` row
    /// lock (comparison only): if the factor generation changed since the verification, the
    /// stamp is cleared after the lock releases (`kFactorChanged`); a failed clear leaves a
    /// proof bound to the OLD generation, which a binding gate refuses by equality, and this
    /// replica's cached copy is dropped regardless. Nothing is admitted on any non-`kStamped`
    /// outcome.
    [[nodiscard]] MfaStampOutcome stamp_session_mfa_proof(const std::string& token,
                                                          const yuzu::server::LocalMfaProof& proof);

    /// `stamp_session_mfa_proof(token, proof) == kStamped`.
    bool mark_session_mfa_verified(const std::string& token,
                                   const yuzu::server::LocalMfaProof& proof);

    /// JIT admin elevation: set `elevated_until = min(now + duration,
    /// session.expires_at)` on the named session, so its effective role is admin
    /// for the window (SOC 2 CC6.3/CC6.6). The window is clamped to the
    /// session's own absolute lifetime — an elevation can never outlive the
    /// cookie session that carries it (residual-risk follow-up B, security
    /// review 2026-06-30). The CALLER is responsible for the eligibility +
    /// MFA-step-up gates. With a `SessionStore` the grant is a durable write (authored in
    /// the DB clock domain), after which THIS replica's cached copy of the session is
    /// DROPPED, not re-derived from the row the write returned, so the next validate
    /// re-reads durable state (a re-derive could resurrect an elevation that an
    /// Administrator unassign cleared in between); other replicas pick the grant up on
    /// their next generation refresh. Store-less (unit-test) mode mutates the in-memory
    /// session instead. Returns the
    /// absolute (possibly-clamped) expiry `system_clock::time_point` on success
    /// (so the route can report it), nullopt if the session does not exist OR
    /// is already at/past its own `expires_at` (a dead-window guard, governance
    /// hardening round UP-1/UP-4: a session that crosses its absolute lifetime
    /// between validate_session and this call is REJECTED rather than granted a
    /// zero-or-negative-length window — the session is left unmutated, so no
    /// spurious `role.elevation.granted`/`role.elevation.expired` pair). The
    /// caller's nullopt→401 path already covers this. `duration` is assumed
    /// already clamped to the configured `--jit-max-elevation-secs` cap by the
    /// caller; the durable grant additionally stamps `elevation_issued_at` so
    /// the `kMaxElevationWindow` ceiling (auth.hpp) can bound it wall-clock.
    std::optional<std::chrono::system_clock::time_point>
    elevate_session(const std::string& token, std::chrono::seconds duration);

    /// Revoke an active JIT elevation (manual step-down): clear `elevated_until`
    /// on the named session. On success the value is whether the session existed
    /// AND was elevated (so the route can distinguish a real revoke from a
    /// no-op). Returns `unexpected` ONLY when a durable `SessionStore` clear
    /// FAILED — the route MUST fail closed there (the elevation is still live
    /// durably; reporting success would falsely tell an incident responder the
    /// admin was revoked, governance-missed / adversarial C2). The clear is
    /// attempted even when the pre-clear session read is degraded; if that clear
    /// succeeds the value is true when a session row existed (was_elevated is
    /// then UNKNOWN: an elevation, if there was one, has been ended) and, when
    /// `lookup_degraded` is non-null, `*lookup_degraded` is set true so the caller
    /// can report "unknown" instead of asserting an elevation was ended (it is
    /// false on every other path). On a success the cached session is dropped
    /// (advancing the cache epoch), not zeroed in place. Store-less (legacy) mode
    /// never errors.
    [[nodiscard]] std::expected<bool, std::string> revoke_elevation(const std::string& token,
                                                                    bool* lookup_degraded = nullptr);

    /// Clear any active JIT elevation on EVERY session of `username` (all
    /// devices). Called when an admin removes a user's elevation eligibility so
    /// an in-flight elevation is terminated (at once on this replica, and on the others at
    /// their next session-generation poll: about 1 s, up to about 30 s while that read is
    /// failing or slow; neither bound holds after a database restore or a failover to a
    /// lagging standby, which can bring a cleared elevation back: restart every replica),
    /// symmetric with the session wipe on demote/delete (governance UP-1). On success the value is
    /// the number of sessions whose elevation was cleared. Returns `unexpected`
    /// ONLY when the durable `SessionStore` clear FAILED — the route MUST fail
    /// closed (an in-flight elevation may still be live durably; the eligibility
    /// flip alone does not drop it). After a successful durable clear the user's cached
    /// sessions are dropped (advancing the cache epoch), not zeroed in place, so a validator
    /// that read an elevated row before the clear cannot re-cache it. Store-less (legacy) mode
    /// never errors.
    [[nodiscard]] std::expected<int, std::string> revoke_user_elevations(const std::string& username);

    /// Drop THIS replica's cached copies of `username`'s sessions, in memory only, so the next
    /// `validate_session` re-reads the durable row. The `RbacStore` local-drop callback (wired in
    /// server.cpp) calls this after an Administrator unassign has cleared the durable elevations
    /// inside its own transaction; it repeats no durable work. With a `SessionStore` it goes
    /// through `drop_cached_user_sessions_locked`, which also advances the cache epoch so a
    /// validator that read the row before the clear cannot re-insert it. Store-less (unit-test)
    /// mode zeroes the elevation fields of the user's cached sessions instead. Takes `mu_` only;
    /// never throws.
    void drop_local_sessions_of_user(const std::string& username) noexcept;

    /// Lazily reap a PASSIVELY-lapsed JIT elevation (residual-risk follow-up A,
    /// security review 2026-06-30): if `token`'s session holds an elevation
    /// whose window has elapsed (`elevated_until` set and `now >=
    /// elevated_until`), clears it to the sentinel and returns the session's
    /// username so the caller can emit `role.elevation.expired`. Returns
    /// nullopt when the session does not exist, is oversized, is not elevated,
    /// or its elevation is still live — including when `elevated_until` is
    /// already the sentinel (never-elevated OR already reaped OR manually
    /// revoked via `revoke_elevation`/`revoke_user_elevations`, both of which
    /// also clear to the sentinel — so a manual step-down never ALSO reports a
    /// passive expiry). Clearing on the FIRST observing call makes emission
    /// exactly-once: a second call on the same lapsed window returns nullopt.
    /// Called from `AuthRoutes::resolve_session` (the cookie chokepoint) on
    /// every authenticated request — there is no background reaper thread.
    std::optional<std::string> reap_expired_elevation(const std::string& token);

    /// TEST-ONLY: push `token`'s absolute `expires_at` backward by `offset`
    /// (a positive offset moves it into the past) without sleeping. Governance
    /// hardening round — exercises `elevate_session`'s dead-window guard
    /// (UP-1/UP-4: a session already at/past its own lifetime must be
    /// REJECTED, not granted a zero-or-negative-length elevation). Mirrors
    /// `AgentRegistry::expire_trusted_gateway_for_test`. Production code MUST
    /// NOT call this — no caller in `server/core/src/**` references it. A
    /// no-op if `token` is not a live session.
    void expire_session_for_test(const std::string& token, std::chrono::seconds offset);

    /// TEST-ONLY: push `token`'s idle-slide anchor backward by `elapsed` — both
    /// `last_activity_at` (what the legacy cache-only `validate_session` compares
    /// against `session_inactivity_`) and `steady_last_activity` — so the session
    /// reads as idle for `elapsed` longer without sleeping. Acts on the `sessions_`
    /// cache entry only, exactly like `expire_session_for_test`: a store-backed
    /// AuthManager re-derives its deadlines from the durable row on a cache miss
    /// and would lose the shift, so this is for the store-less harness
    /// (`make_temp_auth`). Production code MUST NOT call this — no caller in
    /// `server/core/src/**` references it. A no-op if `token` is not a live session.
    void idle_session_for_test(const std::string& token, std::chrono::milliseconds elapsed);

    /// TEST-ONLY: push `token`'s JIT-elevation deadline backward by `elapsed` — both
    /// `elevated_until` and the `steady_elevated_until` that `is_elevated` actually
    /// adjudicates against — so an elevation granted for N seconds lapses after
    /// `elapsed >= N` without sleeping. Acts on the `sessions_` cache entry only
    /// (store-less harness, e.g. `JitHarness`), for the same reason as
    /// `idle_session_for_test`. Production code MUST NOT call this — no caller in
    /// `server/core/src/**` references it. A no-op if `token` is not a live session.
    void lapse_elevation_for_test(const std::string& token, std::chrono::milliseconds elapsed);

    /// TEST-ONLY: make the next session validate poll the durable
    /// write-generation immediately, instead of waiting out the ~1 s poll
    /// interval (#6079). Does not touch the cached generation or the stale-serve
    /// anchor. Production code MUST NOT call this.
    void expire_session_generation_poll_for_test();

    /// TEST-ONLY: the opposite of `expire_session_generation_poll_for_test`: suppress the
    /// session generation poll (for an hour of steady time) so a test can assert that a cached
    /// entry is still served without a slow runner's real ~1 s poll falsifying the assertion.
    /// `expire_session_generation_poll_for_test` (or `poll_and_validate`) lifts it. Does not
    /// touch the cached generation or the stale-serve anchor. Production code MUST NOT call this.
    void suppress_session_generation_poll_for_test();

    /// TEST-ONLY: age the last SUCCESSFUL session-generation refresh by `age`, so the
    /// stale-serve bound (`kSessionGenStaleServeBoundMs`) can be crossed without waiting it
    /// out. Does not touch the cached generation or the poll gate. Production code MUST NOT
    /// call this.
    void age_session_generation_refresh_for_test(std::chrono::milliseconds age);

    /// TEST-ONLY: shrink the ledger of admitted sessions (see `session_ledger_max_`).
    void set_session_ledger_max_for_test(std::size_t max);

    /// TEST-ONLY: shrink `signed_out_unadmitted_max_`.
    void set_unadmitted_sign_out_max_for_test(std::size_t max);

    /// TEST-ONLY: installs a callback fired in `persist_new_session` after the durable row is
    /// written and before the cache insert, with NO lock held.
    void set_mint_pre_cache_hook_for_test(std::function<void()> hook) {
        mint_pre_cache_hook_for_test_ = std::move(hook);
    }

    /// TEST-ONLY: run `fn` (no lock held) when a generation poll has found a change, before the
    /// cache is cleared, so a test can read in that span (#7815). Production code MUST NOT call
    /// this.
    void set_before_session_cache_clear_for_test(std::function<void()> fn) {
        before_session_cache_clear_for_test_ = std::move(fn);
    }

    /// TEST-ONLY: installs a callback fired in `validate_session_durable` after the
    /// session to serve has been obtained (from the cache, or from the store on a
    /// miss) and before the tail's cache insert, with NO lock held. It lets a test
    /// hold one validation open while another manager signs the session out or a
    /// generation poll clears this manager's cache, to prove the late insert is
    /// dropped. A hook shared by several threads must select its own thread (it also
    /// fires for the validations the test itself makes). Production code MUST NOT
    /// call this - no caller in `server/core/src/**` references it. A no-op
    /// (nullptr) by default; install it before any concurrent validation starts.
    void set_validate_pre_cache_hook_for_test(std::function<void()> hook);

    /// TEST-ONLY: installs a callback fired by `elevate_session` (op "elevate") and
    /// `stamp_session_mfa_proof` (op "mfa_stamp") on the durable path, AFTER the durable write
    /// succeeded and BEFORE the cache drop, with NO lock held. It lets a test hold a writer
    /// open while another manager revokes the elevation and a validator repopulates the cache,
    /// to prove the late writer cannot resurrect stale state. A hook shared by several threads
    /// must select its own thread. Production code MUST NOT call this - no caller in
    /// `server/core/src/**` references it. A no-op (empty) by default; install it before any
    /// concurrent writer starts.
    void set_post_durable_write_hook_for_test(std::function<void(std::string_view op)> hook);

    /// TEST-ONLY: installs a callback fired in `reactivate_user` and `update_role_checked`
    /// BETWEEN the local cache erase and the durable session wipe, with NO lock held. It lets a
    /// test run a validation inside that gap, which reads the still-present row and caches the
    /// pre-change session, to prove the cache is dropped again after the wipe. It also fires for
    /// the validations the test itself makes there. Production code MUST NOT call this - no
    /// caller in `server/core/src/**` references it. A no-op (nullptr) by default; install it
    /// before the call under test.
    void set_between_local_erase_and_wipe_hook_for_test(std::function<void()> hook);

    /// TEST-ONLY: installs a callback fired inside
    /// `recheck_role_after_credential_check`, BEFORE it starts its row-locked
    /// AuthDB re-check (`AuthDB::recheck_role_locked`). Originally fired
    /// between an unlocked DB read and a plain `mu_` acquire (Gate 5
    /// chaos-injector's CH-1 window); #4107's row-locking rewrite moved the
    /// firing point earlier, because a hook that synchronously called
    /// `update_role()` at the OLD point would now self-deadlock (this
    /// thread would go on to hold the row lock its own hook is blocked
    /// trying to acquire). A hook that needs to simulate a GENUINE
    /// concurrent write racing the row lock must spawn a separate
    /// `std::thread` to do it (join it before the test ends) - see
    /// `tests/unit/server/test_auth.cpp` for the pattern. Production code
    /// MUST NOT call this - no caller in `server/core/src/**` references it.
    /// A no-op (nullptr) by default.
    void set_role_recheck_race_hook_for_test(std::function<void()> hook);

    /// TEST-ONLY: installs a callback fired INSIDE
    /// `recheck_role_after_credential_check`'s `AuthDB::recheck_role_locked`
    /// callback - i.e. while AuthDB genuinely holds the row lock, immediately
    /// before the in-process cache write. Lets a test spawn a writer thread
    /// here and confirm its `update_role()` call genuinely blocks (proving
    /// the row lock is real, not just documented) before letting this hook
    /// return, which lets the enclosing transaction commit and the writer
    /// unblock. Must NOT synchronously call anything that itself needs this
    /// row's lock (self-deadlock - same reason
    /// `set_role_recheck_race_hook_for_test` moved its own firing point) -
    /// spawn a thread and join it AFTER `recheck_role_after_credential_check`
    /// returns, never inside this callback. Production code MUST NOT call
    /// this - no caller in `server/core/src/**` references it. A no-op
    /// (nullptr) by default.
    void set_role_recheck_inside_lock_hook_for_test(std::function<void()> hook);

    /// TEST-ONLY: installs a callback fired in `authenticate()` (cpp-safety
    /// Gate 8 catch: NOT in `create_local_session()` - that function has no
    /// pre-mint recheck of its own to race against, since its `role`
    /// parameter comes from an EARLIER caller-side check; see the doc on
    /// `test_auth.cpp`'s parameter-based stale-role test for that path's
    /// coverage instead), AFTER the row lock has already been released
    /// (`recheck_role_after_credential_check` has returned) but BEFORE
    /// `persist_new_session` mints the session - i.e. squarely inside the
    /// #4107 check-then-mint window `post_mint_role_recheck` exists to
    /// close. Unlike the two hooks
    /// above, there is no lock held at this firing point, so a hook MAY
    /// safely call `update_role()` (or spawn+join a thread that does)
    /// synchronously and wait for it to fully complete before returning -
    /// this lets a test force a demote to land, fully committed, strictly
    /// inside the gap, with no race/timing dependence at all (deterministic
    /// red/green, unlike the row-lock-blocking test's genuinely-racy
    /// coverage of this same window). Production code MUST NOT call this -
    /// no caller in `server/core/src/**` references it. A no-op (nullptr) by
    /// default.
    void set_post_mint_race_hook_for_test(std::function<void()> hook);

    /// TEST-ONLY: raw `users_` cache peek, bypassing AuthDB entirely (unlike
    /// `get_user_role()`, which is DB-authoritative and so cannot observe
    /// cache staleness at all). Lets a test confirm the version-guard in
    /// `recheck_role_after_credential_check` actually left the cache alone
    /// rather than clobbering it with a stale read (Gate 5 CH-1 regression).
    /// Returns nullopt if the username isn't cached (cold or evicted).
    /// Production code MUST NOT call this - no caller in `server/core/src/**`
    /// references it.
    [[nodiscard]] std::optional<Role> cached_role_for_test(const std::string& username) const;

    /// TEST-ONLY: raw `users_` cache peek of `role_version` - the version-side
    /// twin of `cached_role_for_test`. Returns nullopt if the username isn't
    /// cached. Production code MUST NOT call this - no caller in
    /// `server/core/src/**` references it.
    [[nodiscard]] std::optional<std::uint64_t>
    cached_role_version_for_test(const std::string& username) const;

    /// Derive a cache `Session`'s adjudication deadlines from the DB-authored
    /// timestamps and the AUTHORITY clock `now_ms` (Postgres `now()` for a durable
    /// session; this host's wall clock for the legacy no-store path). Sets the
    /// wall-clock absolutes (display/audit + suspend backstop) and the local
    /// monotonic steady deadlines, CLAMPING every derived remaining so a backward
    /// `now_ms` cannot inflate the lived duration past its authored maximum
    /// (design-review H2). Returns false iff the base lifetime is already past at
    /// `now_ms` (the caller must NOT cache or honor it — H4 underflow guard).
    /// PUBLIC because the clamps are security-critical and unit-tested directly.
    [[nodiscard]] static bool
    derive_session_deadlines(Session& s, std::int64_t created_ms, std::int64_t expires_ms,
                             std::int64_t last_activity_ms, std::int64_t mfa_verified_ms,
                             std::int64_t elevated_until_ms, std::int64_t elevation_issued_ms,
                             std::int64_t now_ms);

    /// Look up a session by cookie token. An empty token (no cookie) and an over-long one
    /// never match; both return nullopt before any cache or store access. `touch` says whether
    /// a valid answer counts as activity (`SessionTouch`); the verdict is the same either way.
    ///
    /// `unreadable`, when non-null, is set to true if the nullopt says nothing about the session
    /// (its row, or its account's state, could not be read), and to false otherwise: a definite
    /// "no" is absent, expired, idled out on a row that was read, an inactive account, or a
    /// session this server was told to end (see `session_ledger_`), readable store or not. An
    /// unreadable store never yields a session.
    ///
    /// `confirmation_age`, when non-null, is set to how long ago the database confirmed the
    /// answer: zero for a session just read from the store (and for the store-less deployment),
    /// otherwise the age of the last successful session-generation poll, which is what a cache
    /// hit or an unreadable answer rests on. Reading it costs no database round trip.
    ///
    /// `unnarrowed` is the sign-out's own read (`POST /logout`): it leaves every unanswered read
    /// unreadable (the sign-out must not answer as signed out for a session the full record could
    /// not take), and it alone may still admit a session in `signed_out_unadmitted_`.
    std::optional<Session> validate_session(const std::string& token, SessionTouch touch,
                                            bool* unreadable = nullptr,
                                            std::chrono::milliseconds* confirmation_age = nullptr,
                                            bool unnarrowed = false) const;

    /// Authoritative read of `token`'s durable MFA proof for the approver freshness gate
    /// (#6079). Always goes to `SessionStore::find` (never the validate cache), so a cached
    /// session on a replica whose steady clock was paused by a suspend cannot vouch for itself.
    /// `kUnavailable` when no store is wired (a wiring fault, not counted) or on a degraded
    /// read (counted under the existing `validate` op); `kAbsent` for an empty / oversized
    /// token, a missing row, or a row whose principal is not `expected_username`. Read-only:
    /// no mutation, no cache write.
    [[nodiscard]] DurableMfaProof read_durable_mfa_proof(const std::string& token,
                                                         std::string_view expected_username) const;

    /// Whether a `kRow` read's stored factor generation may be judged as a binding: true only
    /// while the session store's rebind guard is observed in force (`rebind_guard_ok()`). The
    /// binding applies to LOCAL sessions, so only `AuthRoutes::durable_mfa_proof_for` asks; an
    /// SSO approver reading its IdP-seeded proof does not. A false answer is logged and counted
    /// here (`yuzu_auth_session_store_degrade_total{op="rebind_guard"}`), the one site that does.
    [[nodiscard]] bool stored_binding_trustworthy() const;

    /// The per-read companion of `stored_binding_trustworthy`: false when THIS read's rebind-guard
    /// validation could not run (`DurableMfaProof::guard_unverified`), a transient condition the
    /// next read re-checks. Logged and counted as a `validate` degrade, not as the sticky
    /// `rebind_guard` latch. Same caller: `AuthRoutes::durable_mfa_proof_for`, local sessions only.
    [[nodiscard]] bool stored_binding_read_confirmed(const DurableMfaProof& proof) const;

private:
    /// Store-backed validate path (HA WS-1/1a): cache-first, then authoritative
    /// `SessionStore::find`, with the same absolute-expiry + idle-timeout gates
    /// as the legacy in-memory path. Only reached when `session_store_` is set;
    /// the store-less deployment keeps the legacy body unchanged. A degraded
    /// authoritative read for an uncached token fails the request (401), never a
    /// silent grant.
    std::optional<Session>
    validate_session_durable(const std::string& token, bool idle_enabled, SessionTouch touch,
                             bool* unreadable, std::chrono::milliseconds* confirmation_age,
                             bool sign_out_read) const;

    /// Account gate for a session built from a store row (the only way a session reaches the
    /// `validate_session_durable` cache). Closed three-way on `auth_source`: `local` is
    /// served only while its `auth.users` account is active (skipped when no AuthDB is wired,
    /// test wiring only); `oidc` and `saml` pass (their principal need not be a local
    /// account); ANY other value, empty included, is refused. On every refusal the cache entry
    /// for `key` is also erased, so a copy cached before a stale-distrust window cannot flip
    /// a refusal back to a grant when trust returns. `unreadable` as on `validate_session`: set
    /// when the refusal is only that the account store could not be read. Called with no lock held.
    [[nodiscard]] bool session_account_admits(const std::string& key, const Session& session,
                                              bool* unreadable) const;

public:

    /// Destroy a session (logout).
    /// Destroy a session (logout). Returns whether the durable delete
    /// persisted: true when no store is configured OR the durable row was
    /// deleted; FALSE on a durable-delete store error (the local cache is still
    /// erased, but the durable row survives and can rehydrate a valid session on
    /// another replica / from a copied cookie, so the caller MUST NOT report a
    /// clean logout — adversarial-round blocker #3).
    [[nodiscard]] bool invalidate_session(const std::string& token);

    /// What an explicit sign-out achieved.
    enum class SignOut {
        kDone,        ///< gone: deleted, or absent and the existence read failed or was skipped
        kNoSession,   ///< the store answered that there is no such session: nothing to delete
        kRefusedHere, ///< the delete failed: this server refuses the session from now on
        kNotDone,     ///< the delete failed and this server has no record of the session to mark
    };
    /// The explicit sign-out (`POST /logout`), and only that: `invalidate_session`, plus, when
    /// the durable delete fails and this server has a record of the session, it refuses the
    /// session until its absolute expiry or a restart, readable store or not; with no record it
    /// returns kNotDone and refuses nothing. Calling it again retries the delete. No other way
    /// of ending a session refuses one like this.
    ///
    /// `store_unreadable_this_request` is true when the caller has already found the session or
    /// its account unreadable for this very request. The "does this row exist" read is then
    /// skipped and the delete is attempted at once: the read would most likely fail again, and
    /// each repeat holds a web worker for a further store timeout. When the delete succeeds the
    /// outcome is kDone, never kNoSession, even if the row was already absent (the store has
    /// answered again, or another server deleted it): that delete advances the store generation,
    /// so every server drops its cache, and the caller writes an `auth.logout` row for it.
    [[nodiscard]] SignOut sign_out_session(const std::string& token,
                                           bool store_unreadable_this_request);
    /// True when this server has admitted this cookie and still has its record (see
    /// `session_ledger_`), ended sessions included. Never asks the store.
    [[nodiscard]] bool session_admitted_here(const std::string& token) const;
    /// The account this server admitted this cookie as, from the same record; empty when there is
    /// none. Never asks the store. A sign-out retry that finds the session already refused here
    /// has nothing to resolve, so this is how its audit row still names the account.
    [[nodiscard]] std::string session_admitted_username(const std::string& token) const;
    /// A sign-out of a cookie this server never admitted, taken while the store could not be
    /// read for it. The caller has already applied the same-site rule. Memory only: this server
    /// then refuses the cookie on every read but the sign-out's own, so a retry deletes the row.
    /// At most `signed_out_unadmitted_max_` entries; when full, nothing changes.
    void record_unadmitted_sign_out(const std::string& token);

    /// Outcome of `invalidate_user_sessions`. The in-memory `count` is the
    /// number of session cookies erased; `db_persisted` is true iff the
    /// AuthDB DELETE returned success (or the deployment is config-file
    /// only and AuthDB is not configured). When `db_persisted=false` the
    /// caller MUST surface the partial outcome in any audit row — a
    /// "success" audit row that hides a DB write failure produces fictional
    /// SOC 2 CC6.3/CC6.6 evidence (Gate 6 COMPL-H1 / authdb-H1 / UP-3).
    struct RevokeResult {
        std::size_t count{0};
        bool db_persisted{true};
    };

    /// Wipe every session for a username, both in-memory and (if AuthDB
    /// is configured) persisted in `auth.db`. The DB DELETE happens
    /// FIRST, outside `mu_`, mirroring the lock-ordering of `remove_user`
    /// and `update_role`. The in-memory wipe runs unconditionally — even
    /// after a DB failure — so the actively-validating session is killed
    /// immediately for the operator's "stop NOW" use case; the caller is
    /// responsible for surfacing `db_persisted=false` so the operator
    /// knows a server restart may resurrect persisted rows.
    ///
    /// Caller is responsible for audit emission; this method does no
    /// logging or event publishing so it can run while the caller holds
    /// unrelated locks.
    [[nodiscard]] RevokeResult invalidate_user_sessions(const std::string& username);

    /// List all configured users (password hashes omitted from caller view).
    std::vector<UserEntry> list_users() const;

    /// Create a user (or, in config-file-only mode, add-or-overwrite the
    /// in-memory/cfg entry). Returns false when the password fails the length
    /// policy (`password_policy.hpp`) OR the store write fails — the two are
    /// indistinguishable here (historical contract; the #5342 password routes
    /// use the typed `commit_password_change` instead).
    ///
    /// With AuthDB configured this NEVER changes an existing account's
    /// password: `AuthDB::upsert_user` is INSERT-only (`ON CONFLICT DO
    /// NOTHING` → `UserAlreadyExists` → this returns false). Password changes
    /// go through `commit_password_change` (#5342).
    bool upsert_user(const std::string& username, const std::string& password, Role role);

    /// Wire the #5342 credential-change query owner (server.cpp, built after
    /// the audit store on the shared pool). Null (the default, and cfg-file-only
    /// mode) ⇒ `commit_password_change` answers `kStoreUnavailable`. The owner
    /// must outlive every call; server.cpp nulls this at teardown before the
    /// owner destructs (same contract as `set_auth_db`). Set during
    /// single-threaded startup only.
    void set_credential_change_owner(CredentialChangeOwner* owner) noexcept {
        credential_change_owner_ = owner;
    }

    /// The ONE local-account credential write (#5342, Gate 8 class fix) —
    /// self-service change AND administrative reset. Delegates to
    /// `CredentialChangeOwner::commit`: the credential, every durable session,
    /// the provisional MFA state, the lockout (admin reset) and the audit
    /// row(s) commit or abort together in one transaction under the
    /// `auth.users` row lock (see credential_change_owner.hpp). On `kOk` only,
    /// AFTER the commit and outside every lock it took, refreshes this
    /// process's caches: the `users_` entry's hash/salt (if cached) and every
    /// in-memory `sessions_` entry of the account (other replicas drop theirs
    /// via the bumped session write-generation). The caller computes the new
    /// hash (PBKDF2, no lock held) and enforces the length policy before
    /// calling. Caller must NOT hold `mu_` or any database lock.
    [[nodiscard]] CredentialChangeOutcome
    commit_password_change(const CredentialChangeRequest& request);

    /// Wire the #6079 PR 2c MFA-disable query owner (server.cpp, built beside the
    /// credential-change owner on the same pool and audit store). Null (the
    /// default, and cfg-file-only mode) ⇒ `commit_mfa_disable` answers
    /// `kStoreUnavailable` and writes nothing. The owner must outlive every call;
    /// server.cpp nulls this at teardown before the owner destructs. Set during
    /// single-threaded startup only.
    void set_mfa_disable_owner(MfaDisableOwner* owner) noexcept { mfa_disable_owner_ = owner; }

    /// The ONE local-account factor clear for the Settings disable route (#6079
    /// PR 2c). Delegates to `MfaDisableOwner::commit`: the factor clear, every
    /// durable session of the account and the OUTCOME audit row commit or abort
    /// together in one transaction under the `auth.users` row lock (see
    /// mfa_disable_owner.hpp). On `kOk` only, AFTER the commit and outside every
    /// lock it took, drops this process's in-memory `sessions_` entries of the
    /// account (the durable rows were already deleted in the transaction and the
    /// bumped write-generation makes every OTHER replica drop its cached copies;
    /// this is NOT a second durable wipe). The same drop also runs on `kStoreUnavailable`:
    /// the connection can be lost exactly at COMMIT after everything landed, so this
    /// replica's cached sessions are over-invalidated (idempotent; a still-valid session
    /// re-reads its durable row). It does NOT run for `kNotFound`, `kAuditUnavailable` or
    /// `kFactorChanged`, where nothing was written. Caller must NOT hold `mu_` or any
    /// database lock.
    [[nodiscard]] MfaDisableOutcome commit_mfa_disable(const MfaDisableRequest& request);

    /// #5274 boot signal (#5342 Gate 7): with AuthDB wired, `yuzu-server.cfg`
    /// is seed-only and the stored credential always wins. Compares every
    /// cfg-seeded `users_` entry against its `auth.users` row and, for each
    /// one whose hash DIFFERS (a dead cfg password an operator may still think
    /// is live), logs a `spdlog::warn` naming the user. Sets the
    /// `yuzu_auth_cfg_credentials_stale` gauge to the count and returns it.
    /// A cfg user with no row, or whose row read fails, is not counted (the
    /// latter is logged). Call once at boot, right after `set_auth_db`, before
    /// any login can hydrate `users_`. 0 in cfg-file-only mode. Caller must
    /// NOT hold `mu_`.
    std::size_t report_stale_cfg_credentials();

    /// Wire the #4966 last-Administrator guard (server.cpp, after `RbacStore` opens on the SAME
    /// pool as `AuthDB`). `AuthManager` borrows the store and reaches the guard through
    /// `RbacStore::deactivate_account` / `set_local_role`: the owner class is deliberately not
    /// injected (its constructor is private to `RbacStore`). Must outlive every call; server.cpp
    /// nulls it at teardown beside `set_credential_change_owner(nullptr)`. Single-threaded
    /// startup only. FAIL CLOSED: with an AuthDB set and this unset, `remove_user_checked` /
    /// `update_role_checked` answer `StoreFailure` and NEVER fall back to the unguarded
    /// `AuthDB::remove_user` / `update_role`.
    void set_rbac_store(RbacStore* store) noexcept { rbac_store_ = store; }
    [[nodiscard]] bool has_rbac_store() const noexcept { return rbac_store_ != nullptr; }

    /// The ONE decision "the lifecycle guard is required but not wired": an AuthDB is set and the
    /// RbacStore is not. Shared by the runtime fail-closed arms and the boot self-check in
    /// server.cpp (which refuses to start on it), so they cannot disagree. Config-file-only mode
    /// (no AuthDB) never needs the guard.
    [[nodiscard]] static constexpr bool lifecycle_guard_unwired(bool auth_db_set,
                                                                bool rbac_store_set) noexcept {
        return auth_db_set && !rbac_store_set;
    }

    /// Remove a user by name, guarded by the last-Administrator floors (#4966) when an AuthDB is
    /// configured: the soft delete runs in the owner's transaction BEFORE any cache or session
    /// change, and `mu_` is NEVER held across it (the file-wide "no mu_ across a DB call" rule,
    /// which `recheck_role_after_credential_check`'s mu_-inside-row-lock acquisition depends on).
    /// The `users_` erase and the session wipe (in-memory, then durable) run only AFTER a
    /// committed deactivation, and are re-attempted on `NotFound`, so a repeat re-runs the guarded
    /// write and the session wipe. Config-file mode (no AuthDB) keeps the in-memory path unchanged.
    [[nodiscard]] RemoveUserOutcome remove_user_checked(const std::string& username);

    /// #4966 best-effort EARLY refusal for a deactivation: true iff removing `username` would
    /// exhaust a protected administrator population right now, so a caller can decline BEFORE it
    /// revokes linked credentials. Read-only, takes no lock, and is NOT the authority: a
    /// concurrent change can invalidate either answer, and `remove_user_checked` still decides.
    /// `nullopt` = could not be answered (no AuthDB or no RbacStore wired, or a store fault):
    /// the caller proceeds and lets the guard decide.
    [[nodiscard]] std::optional<bool> would_strand_last_administrator(const std::string& username) const;

    /// #4966 pre-create check for SCIM: does the local account name `username` already hold an
    /// `Administrator` role grant (RBAC `principal_roles`, principal type "user")? A SCIM slug may
    /// never become a counted administrator, so provisioning refuses a name that already holds one.
    /// `nullopt` = could not be answered (RbacStore not wired or a store fault): callers refuse.
    [[nodiscard]] std::optional<bool> holds_administrator_grant(const std::string& username) const;

    /// PR 1.6 sender submitter check: `holds_administrator_grant` AND the account is active. A
    /// grant row survives a deactivation, so the grant alone is not enough for a send. A
    /// federated id (contains ':') has no `auth.users` row and is answered by the grant alone.
    /// `nullopt` = could not be answered (grant or account read failed, or no AuthDB): a hold.
    [[nodiscard]] std::optional<bool>
    holds_active_administrator_grant(const std::string& username) const;

    /// Is the local account `username` ACTIVE (the same active-only predicate session admission
    /// uses)? `nullopt` = could not be answered (no AuthDB, or the read failed): a hold, never a
    /// yes.
    [[nodiscard]] std::optional<bool> account_is_active(const std::string& username) const;

    /// Is the local account `username`'s role column `admin`? The record submit admission reads
    /// under RBAC-off (`get_user_role`), not the `Administrator` grant row. Same answer as
    /// `get_user_role`: with an AuthDB it is read from the database on every call; without one
    /// (config-file mode) from the in-memory user table. `Role::admin` is true, any other role and
    /// an unknown or removed account (`NotFound`) are false, and a store error (`DbError`) is
    /// `nullopt`: a hold, never a yes.
    [[nodiscard]] std::optional<bool> holds_local_admin_role(const std::string& username) const;

    /// Bool wrapper over `remove_user_checked` (GUARDED: it delegates). It has no production
    /// caller (production uses the checked form); it exists for tests. True iff `Removed`. Every refusal, absence and
    /// failure (including `RemovedSessionWipeFailed`, which was `false` before this wrapper
    /// existed) is false; a caller that must tell them apart uses the checked form.
    bool remove_user(const std::string& username);

    /// Reactivate a user previously soft-deleted via `remove_user` — the
    /// SCIM v2 PATCH/PUT `active: true` (un-suspend) path (AuthDB::
    /// reactivate_user's the only writer of `is_active = 1` on an existing
    /// row; see its header doc for the full semantics: clears lockout
    /// state, does NOT restore MFA, leaves provisioning_source/role
    /// untouched). Requires AuthDB (config-file-only deployments have no
    /// soft-delete concept to reverse) — returns false without one. On
    /// success, re-reads the row from AuthDB and repopulates the in-memory
    /// `users_` cache (which `remove_user` erased) so `get_user_role` /
    /// `list_users` reflect the reactivated account immediately, without
    /// requiring a fresh login. Returns false if AuthDB reports no such
    /// user (active or not).
    bool reactivate_user(const std::string& username);

    /// Change a user's role. Uses AuthDB if available (through the #4966 guarded owner write,
    /// same ordering and `mu_` rule as `remove_user_checked`), otherwise updates in-memory +
    /// config. The cache entry and sessions are refreshed after the commit, also when the row
    /// already held the requested role, so a repeated CALL of this function re-runs a failed
    /// wipe. That does not make a route-level retry safe: the dashboard role route returns a
    /// 200 no-op for an unchanged role before it reaches here, and a retry after a lost COMMIT
    /// acknowledgement is not promised to converge.
    [[nodiscard]] UpdateRoleOutcome update_role_checked(const std::string& username, Role new_role);

    /// Bool wrapper over `update_role_checked` (GUARDED: it delegates). It has no production
    /// caller (production uses the checked form); it exists for tests. True iff `Updated`.
    /// Returns false if user not found, refused, or failed.
    bool update_role(const std::string& username, Role new_role);

    /// Why `get_user_role()` has no role to return (#4068). `NotFound` is a
    /// SUCCESSFUL negative answer (no such user, soft-deleted, or a rejected
    /// username shape); `DbError` means the store could not answer, so the
    /// caller does NOT know whether the user exists and must not treat it as
    /// "absent" (a fail-open on any "absent => proceed/no-op" branch).
    enum class GetUserRoleError { NotFound, DbError };

    /// Look up a user's legacy role. The error channel distinguishes a genuine
    /// miss (`NotFound`) from an AuthDB store error (`DbError`, which never
    /// falls back to a cached value). AuthDB-authoritative on
    /// EVERY call when configured (no cache, no cache fallback) - see the
    /// .cpp definition's doc for why (Gate 3 governance BLOCKING finding,
    /// #4020: this is the call auth_routes.cpp's legacy API-token session
    /// synthesis makes on every request, so a stale cached role here was a
    /// live stale-privilege gap after a demotion, independent of
    /// authenticate()/verify_password() entirely). Config-file mode (no
    /// AuthDB) remains cache-only, unchanged.
    [[nodiscard]] std::expected<Role, GetUserRoleError>
    get_user_role(const std::string& username) const;

    /// Check whether any users are configured.
    bool has_users() const;

    /// Set the AuthDB instance to use for persistence.
    /// If set, user operations go through the DB instead of config file.
    /// If not set, falls back to config file I/O (backwards compatible).
    void set_auth_db(yuzu::server::AuthDB* db) { auth_db_ = db; }
    /// Is a durable account store (AuthDB) attached? False only for a bare manager in a unit test
    /// or config-file mode; the server refuses to boot without one.
    [[nodiscard]] bool has_auth_db() const noexcept { return auth_db_ != nullptr; }

    /// Set the durable session store (HA WS-1/1a, ADR-2002 §4). When set,
    /// operator sessions are written-through to Postgres and validated
    /// against it, with the in-memory `sessions_` map serving as a
    /// generation-gated process-local cache; a session then survives a
    /// core-replica restart/failover and validates on any replica. When
    /// NULL (config-file-only deployments, and unit tests that do not wire
    /// a pool) the legacy in-memory-only behavior is preserved unchanged —
    /// the same optional-backing pattern as `set_auth_db`. Wired at startup
    /// before any request is served.
    void set_session_store(yuzu::server::SessionStore* s) { session_store_ = s; }

    /// True iff a durable SessionStore is attached. Lets a caller tell the store-less legacy
    /// wiring (no durable row exists to require) from a degraded read of an attached store:
    /// `read_durable_mfa_proof` reports both as `kUnavailable`. Read-only. A test and
    /// legacy-wiring concession: production always wires a store, so no production branch
    /// should depend on this returning false.
    [[nodiscard]] bool has_session_store() const noexcept { return session_store_ != nullptr; }

    /// True iff a durable SessionStore is set AND reports open. Wired into
    /// /readyz alongside `is_auth_db_ok()`: with sessions durable, a
    /// half-open/failed session store is a readiness failure (the node cannot
    /// mint or validate durable sessions). Returns true in the legacy
    /// in-memory path (no store configured) so the signal only fires on an
    /// actual store failure. Fail-closed like `is_auth_db_ok`.
    bool is_session_store_ok() const noexcept;

    /// Configure the idle (inactivity) session timeout (SOC 2 CC6.3). When > 0,
    /// `validate_session` rejects a cookie session idle longer than `window` and
    /// bumps `last_activity_at` on each authenticated touch. 0 (default)
    /// disables the feature — only the absolute `kSessionDuration` applies.
    /// Wired from Config::session_inactivity_secs at startup.
    void set_session_inactivity(std::chrono::seconds window) { session_inactivity_ = window; }

    /// Non-owning AuthDB pointer (or nullptr if not configured). Exposed
    /// for the MFA-aware login flow at AuthRoutes::POST /login, which
    /// needs to call mfa_status / mfa_verify_login_code without taking
    /// AuthDB as a new constructor parameter. AuthManager remains the
    /// owner of the wiring decision.
    yuzu::server::AuthDB* auth_db_ptr() const noexcept { return auth_db_; }

    /// True iff a configured AuthDB is set AND it reports `is_ready()`.
    /// Wired into /readyz; operators rely on this to detect a corrupt or
    /// half-migrated auth.db without having to scrape spdlog. Returns
    /// true in the legacy config-file-only path (auth_db_ == nullptr is
    /// fine — the deployment isn't using AuthDB) so the readyz signal
    /// only fires on an actual AuthDB integrity failure.
    bool is_auth_db_ok() const noexcept;

    /// Set the metrics registry for emitting login-latency histograms.
    /// Optional; if null, authenticate() emits no metric (used by tests
    /// that don't construct the server's MetricsRegistry).
    void set_metrics_registry(yuzu::MetricsRegistry* m) { metrics_ = m; }

    /// Non-owning MetricsRegistry pointer (or nullptr in test/cli
    /// contexts). Exposed so AuthRoutes can emit MFA-domain counters
    /// without taking MetricsRegistry as another constructor parameter.
    yuzu::MetricsRegistry* metrics_registry() const noexcept { return metrics_; }

    /// Create a session for an externally-authenticated user (OIDC).
    /// Role: admin if user is in the admin group, or email/name matches a local admin.
    ///
    /// `mfa_verified_at` seeds the new session's MFA-proof timestamp. The
    /// caller passes a non-default `system_clock` value only when the IdP
    /// attested a multi-factor login via the `amr` claim (PR3 / SOC 2
    /// CC6.6). A default-constructed value leaves the session un-stepped-up,
    /// so the local step-up gate prompts for a TOTP code on the first
    /// high-risk action. Wall-clock (`system_clock`) since HA WS-1/1a (durable
    /// rows); the step-up window is short and fails CLOSED on a backward clock
    /// step (see mfa_step_up.cpp) — docs/auth-mfa-design.md hard invariant #5.
    ///
    /// #1837 — the session's STABLE `username` (authorization principal) is
    /// derived from `"oidc:" + iss + "#" + oidc_sub`, NOT `display_name`: a
    /// display name is a mutable, IdP-side, human-editable label (two users
    /// can share one, and a rename must not sever an existing user's group
    /// memberships/roles). `iss` is the token issuer that scopes `sub` to a
    /// specific IdP (RFC 7519 — `sub` is only unique per-issuer). `display_name`
    /// is retained on the `Session` purely for human-readable rendering. There
    /// is no persistent principal→display-name directory for rendering a
    /// principal outside a live session (e.g. an admin user list, or audit-row
    /// rendering) — the human name for such a case is recovered from that
    /// specific SSO audit row's `display=`/`email=` detail field instead (see
    /// /auth/callback's `audit_log_for_principal` calls). A durable directory
    /// is tracked in #1852.
    /// `resolved_admin_group`, when non-null, receives the group this session was minted
    /// `admin` through, or empty for `user`: the one admin decision of the sign-in (#5182).
    std::string create_oidc_session(const std::string& display_name, const std::string& email,
                                    const std::string& oidc_sub, const std::string& iss,
                                    const std::vector<std::string>& groups = {},
                                    const std::string& admin_group_id = {},
                                    std::chrono::system_clock::time_point mfa_verified_at = {},
                                    std::string* resolved_admin_group = nullptr);

    /// Create an ephemeral session for a verified SAML assertion's NameID.
    /// Role: admin if `groups` contains `admin_group` (exact match), user
    /// otherwise — mirrors create_oidc_session's admin_group_id guard exactly.
    /// Both `groups` and `admin_group` default-empty, so an unconfigured
    /// deployment still mints `user` unconditionally (thin-slice-compatible).
    /// The session's `auth_source` is `"saml"`. `last_activity_at` is stamped
    /// per the standing invariant: any new session-creation site MUST stamp it
    /// or the idle-eviction gate will instantly expire the session (auth.hpp §78).
    ///
    /// ADR-2001 PR4a — the session's STABLE `username` (authorization
    /// principal) is `saml::saml_principal_id(entity_id, name_id)`
    /// (`"saml:" + entity_id + "#" + name_id`, saml_principal.hpp), NOT the
    /// raw NameID: mirrors #1837's OIDC split exactly (`oidc_principal_id
    /// (iss, sub)`) — a NameID is only unique per-IdP, so a bare NameID is
    /// unsafe as a durable cross-IdP join key, and the same collision-risk
    /// argument OIDC's split closes applies here. `display_name` stays the
    /// raw `name_id` (human-readable rendering only — dashboard, audit
    /// detail). `entity_id` is the operator-configured, boot-validated IdP
    /// entityID (`Config::saml_idp_entity_id`) — already verified by
    /// `SamlProvider::validate_response` to equal the assertion's signed
    /// `<saml:Issuer>` before this is called (see the ACS handler,
    /// auth_routes.cpp).
    /// `saml_display_name` / `saml_email` are the session-enrichment attribute
    /// values parsed from the same XSW-verified assertion (empty when the
    /// `--saml-name-attribute`/`--saml-email-attribute` flags are unset). They
    /// only derive `Session::display_name` (name -> email -> raw NameID,
    /// mirroring `create_oidc_session`). The name also seeds the SAML account row's display
    /// name; the email is never written to the account row (it can be the session's display
    /// name for the life of the session). Neither is ever an identity/authz/SCIM-linkage input.
    std::string create_saml_session(const std::string& name_id, const std::string& entity_id,
                                    const std::vector<std::string>& groups = {},
                                    const std::string& admin_group = {},
                                    const std::string& saml_display_name = {},
                                    const std::string& saml_email = {});

    /// Forwards to `AuthDB::clear_sso_admin_fact`; true with no AuthDB or on success. A false
    /// answer means the record may still stand. Same lock-ordering contract as
    /// `provision_sso_identity`.
    [[nodiscard]] bool clear_sso_admin_fact(const std::string& principal,
                                            SsoAdminFactChange* fact_change);

    /// #1852 — auto-provision (or refresh) a durable `users` row for an
    /// OIDC-authenticated principal, so JIT admin elevation (which reads
    /// `auth.db users.elevation_eligible`) has something to key on. Forwards
    /// to `AuthDB::upsert_sso_identity(..., "oidc", idp_admin_group)` when
    /// `auth_db_` is set (a legacy config-file-only deployment has no durable
    /// store: `kOk`, nothing written). `principal` is the stable
    /// `"oidc:" + iss + "#" + sub` form (matches `create_oidc_session`'s
    /// construction exactly: pass the SAME string). Call this AFTER
    /// `create_oidc_session` at the route layer, NOT from inside
    /// `create_oidc_session` itself: that method holds `mu_` for the
    /// in-memory session map, and this performs independent auth.db I/O that
    /// must not serialize behind it.
    ///
    /// `idp_admin_group` is the administrator group the sign-in resolved admin
    /// through, or empty when it resolved `user` for any reason. The caller
    /// passes what `create_oidc_session` reported in `resolved_admin_group`,
    /// never a second derivation. A non-empty value is recorded with the
    /// database clock, an empty one clears the record; an inactive row, or one
    /// written by a newer sign-in, does not take an assertion (see
    /// `AuthDB::upsert_sso_identity`). `fact_change`, when non-null, is filled on
    /// a successful durable write, for the caller's transition audit row.
    ///
    /// Outcome: `kOk` (written, or no durable store), `kInvalidPrincipal` (the
    /// store refused the id shape: no row can exist, the sign-in proceeds) or
    /// `kWriteFailed` (any other store failure: the caller MUST refuse the
    /// sign-in and invalidate the session it just minted, because a demoting
    /// sign-in whose write failed would leave an earlier administrator record
    /// in place). This method is OIDC only; a SAML sign-in writes its row through
    /// `provision_saml_identity` below.
    [[nodiscard]] SsoProvisionOutcome
    provision_sso_identity(const std::string& principal, const std::string& iss,
                           const std::string& sub, const std::string& display_name,
                           const std::string& idp_admin_group,
                           SsoAdminFactChange* fact_change = nullptr);

    /// The SAML twin: write (or refresh) the durable `users` row of a SAML-authenticated
    /// principal, so the row an account's state is read from exists for every SSO identity (the
    /// service-token creator check judges a `saml:` creator by it, as it does an `oidc:` one).
    /// Forwards to `AuthDB::upsert_sso_identity(..., "saml", "")`: `iss` is the SAML entity id,
    /// `sub` the NameID, and no administrator-group fact is recorded (SAML records none: the
    /// empty value is the "not attested" direction). First sign-in INSERTs `role='user'`,
    /// `elevation_eligible=false`; later sign-ins refresh only the display name and last-seen
    /// time and never touch role, eligibility or `is_active`, as for OIDC. The row grants no
    /// elevation: the `/api/v1/elevate` handler refuses a SAML session outright.
    ///
    /// Same lock-ordering contract as `provision_sso_identity` (call it after
    /// `create_saml_session` returns, never from inside it) and the same outcome contract: `kOk`
    /// (written, or no durable store) and `kInvalidPrincipal` let the sign-in proceed, anything
    /// else refuses it and the caller invalidates the session it just minted.
    [[nodiscard]] SsoProvisionOutcome provision_saml_identity(const std::string& principal,
                                                              const std::string& entity_id,
                                                              const std::string& name_id,
                                                              const std::string& display_name);

    const std::filesystem::path& config_path() const { return cfg_path_; }

    // -- Enrollment tokens + pending agents (WS-6 slice 6.2, ADR-2002 §8) --------
    //
    // Every method below routes to the attached `AuthDB` (Postgres, shared by
    // every replica) and FAILS CLOSED: with no AuthDB attached (shutdown calls
    // `set_auth_db(nullptr)`; or never wired) or on any store error the result
    // is the typed `StoreError` — NEVER an empty list, a `0`, "absent" or
    // "rejected". There is deliberately no in-memory or file fallback (the
    // pre-6.2 per-replica .cfg mode was deleted): a fall-through-to-memory on a
    // store error would let a denied agent re-enroll or a spent token replay.
    // Each store-side failure bumps `yuzu_auth_enrollment_store_degrade_total`.
    // `by`/`created_by`/`principal` are the acting principal recorded on the row.

    /// Create a token. `max_uses` 0 = unlimited; `ttl` 0 = never expires.
    [[nodiscard]] std::expected<CreatedEnrollmentToken, StoreError>
    create_enrollment_token(const std::string& label, int max_uses, std::chrono::seconds ttl,
                            const std::string& created_by);

    /// THE atomic enrollment claim (one store transaction): count a token use,
    /// then approve the agent unless an admin denied it (a denial rolls the use
    /// back). See `ConsumeEnrollResult`. `enforce_new_id_charset` makes the store
    /// refuse (`Kind::charset_refused`, nothing consumed) a write that would CREATE
    /// the row for an id failing `is_valid_new_agent_id`; an existing row is always
    /// updated as before. A handler passes it because its own charset check reads
    /// the status once, and the row can disappear before this write.
    /// Production registration doors must pass true (pinned by test_agent_service_impl.cpp).
    [[nodiscard]] std::expected<ConsumeEnrollResult, StoreError>
    consume_and_enroll(std::string_view raw_token, const std::string& agent_id,
                       const std::string& hostname, const std::string& os,
                       const std::string& arch, const std::string& agent_version,
                       bool enforce_new_id_charset = false, bool require_single_use = false);

    /// All enrollment tokens, newest first (admin UI).
    [[nodiscard]] std::expected<std::vector<EnrollmentToken>, StoreError>
    list_enrollment_tokens();

    /// Revoke a token by its token_id. `true` = the token exists (idempotent).
    [[nodiscard]] std::expected<bool, StoreError> revoke_enrollment_token(const std::string& token_id);

    // -- Pending agents (Tier 1) ------------------------------------------

    /// Queue an unenrolled agent as pending. `true` = NEWLY added (gates the
    /// analytics event + SSE publish); `false` = a row already existed.
    /// `enforce_new_id_charset`: refuse with `StoreError::CharsetRefused` when this
    /// would CREATE the row for an id failing `is_valid_new_agent_id` (an existing
    /// row still yields `false`); see `consume_and_enroll`. Production registration
    /// doors must pass true (pinned by test_agent_service_impl.cpp).
    [[nodiscard]] std::expected<bool, StoreError>
    add_pending_agent(const std::string& agent_id, const std::string& hostname,
                      const std::string& os, const std::string& arch,
                      const std::string& agent_version, bool enforce_new_id_charset = false);

    /// Mark an agent as enrolled (approved), creating the row if absent.
    /// `true` = enrolled; `false` = the agent was explicitly denied by an admin
    /// (tokens and auto-approve never override an admin denial). `by` is
    /// recorded as the row's `status_changed_by`. `enforce_new_id_charset`: refuse
    /// with `StoreError::CharsetRefused` (rolled back, no row) when this would
    /// CREATE the row for an id failing `is_valid_new_agent_id`; see
    /// `consume_and_enroll`. Production registration doors must pass true (pinned by
    /// test_agent_service_impl.cpp).
    [[nodiscard]] std::expected<bool, StoreError>
    ensure_enrolled(const std::string& agent_id, const std::string& hostname,
                    const std::string& os, const std::string& arch,
                    const std::string& agent_version, const std::string& by,
                    bool enforce_new_id_charset = false);

    /// Five-state lookup: a value = pending/approved/denied; `nullopt` = absent;
    /// `unexpected(StoreError)` = ERROR. A caller MUST NOT treat the error as
    /// "absent" (an unreadable denied row would fall through to add/consume).
    [[nodiscard]] std::expected<std::optional<PendingStatus>, StoreError>
    get_pending_status(const std::string& agent_id);

    /// All pending-agent rows (any status), newest first (admin UI).
    [[nodiscard]] std::expected<std::vector<PendingAgent>, StoreError> list_pending_agents();

    /// Approve / deny a pending agent. Only a `pending` row moves; an already-decided row is
    /// `wrong_status` and is left as it was — see `PendingTransitionOutcome`.
    [[nodiscard]] std::expected<PendingTransitionOutcome, StoreError>
    approve_pending_agent(const std::string& agent_id, const std::string& principal);
    [[nodiscard]] std::expected<PendingTransitionOutcome, StoreError>
    deny_pending_agent(const std::string& agent_id, const std::string& principal);

    /// Bulk approve / deny: every row that is `pending` AT THE TIME OF THE
    /// STATEMENT moves in one atomic `UPDATE .. WHERE status='pending' RETURNING`,
    /// so a row a concurrent admin denied/approved (or another replica moved) is
    /// never overwritten. Returns the agent_ids THIS call transitioned — the
    /// authoritative count and audit set.
    [[nodiscard]] std::expected<std::vector<std::string>, StoreError>
    approve_all_pending_agents(const std::string& principal);
    [[nodiscard]] std::expected<std::vector<std::string>, StoreError>
    deny_all_pending_agents(const std::string& principal);

    /// Remove a pending agent entry (hard delete). Only a `pending` row is ever
    /// deleted — see `RemovePendingOutcome`'s doc comment for why an
    /// `approved`/`denied` row must be REFUSED, not silently reversed.
    [[nodiscard]] std::expected<RemovePendingOutcome, StoreError>
    remove_pending_agent(const std::string& agent_id);

    // -- Crypto primitives (platform-abstracted) --------------------------

    static std::vector<uint8_t> random_bytes(std::size_t n);
    /// `random_bytes` into a buffer the caller owns (so a secret is never in an unwiped copy).
    /// Throws on CSPRNG failure.
    static void random_fill(std::span<uint8_t> out);
    static std::string bytes_to_hex(const std::vector<uint8_t>& v);
    static std::vector<uint8_t> hex_to_bytes(const std::string& hex);
    static std::string pbkdf2_sha256(const std::string& password, const std::vector<uint8_t>& salt,
                                     int iterations);
    static std::string sha256_hex(const std::string& input);

    /// Constant-time comparison of two hex strings (timing-attack safe).
    static bool constant_time_compare(const std::string& a, const std::string& b);

private:
    static std::string generate_session_token();

    /// Why a `users_` credential lookup produced no entry (#4020): "no such
    /// active row" vs "AuthDB could not answer". Kept distinct so a DB outage
    /// is never logged or counted as a bad username.
    enum class UserLookupMiss { NotFound, DbError };

    /// Look a user up for a credential check.
    ///
    /// AuthDB mode (#5274): DB-FIRST on every call — the credential (hash +
    /// salt) and role come from `AuthDB::get_user`, NEVER from `users_`
    /// (precedent: `get_user_role`, "ALWAYS authoritative"). `users_` is seeded
    /// at boot from `yuzu-server.cfg` by `load_config()` and is never
    /// invalidated across replicas, so a cache-first read let (a) every restart
    /// re-seed a pre-change cfg hash that then shadowed a password changed in
    /// AuthDB, and (b) a second replica keep accepting the old password until
    /// it restarted. The cfg file is therefore seed-only by construction. A
    /// store error fails closed (`DbError`) — never a cache fallback, which
    /// would reopen exactly that gap while the store degrades. On a miss the
    /// row is still `try_emplace`d into `users_` (the #4020 warm-up other
    /// readers rely on); an existing entry is left alone (the write paths own
    /// cache refresh), since its credentials are never consulted here.
    ///
    /// Config-file-only mode (no AuthDB): unchanged — the map IS the truth.
    ///
    /// PG I/O runs OUTSIDE `mu_`. Returns a COPY so callers run PBKDF2 without
    /// holding `mu_`. Caller must NOT hold `mu_`.
    [[nodiscard]] std::expected<UserEntry, UserLookupMiss>
    find_user_or_hydrate(const std::string& username);

    /// A fresh, process-wide-unique stamp for `UserEntry::role_version` - see
    /// that field's doc comment. Cheap (single atomic increment), callable
    /// with or without `mu_` held (the counter is independent of it).
    [[nodiscard]] std::uint64_t next_role_version_();

    /// Shared by authenticate()/verify_password(): the post-password-check
    /// re-read of AuthDB (already firing to catch a soft-deleted user) made
    /// authoritative for role too (#4020 Gate 2 adversarial-review/governance
    /// follow-up). Went through several hardening rounds against increasingly
    /// subtle same-process races (compare-by-role-value -> compare-by-version
    /// -> return-value-follows-the-guard -> re-verify-on-divergence -> this
    /// one) - see `git log -p` on this function for the blow-by-blow if the
    /// history matters; this comment describes only the CURRENT mechanism.
    ///
    /// #4107: re-verifies via `AuthDB::recheck_role_locked`, which takes a
    /// `SELECT ... FOR UPDATE` row lock and holds it across the callback
    /// below (where the in-process cache write happens) before committing.
    /// This SERIALIZES against any concurrent `update_role()` write to this
    /// user's row, and against `reactivate_user()` too WHEN the row is
    /// active at read time (authdb Gate 8: `reactivate_user`'s UPDATE has no
    /// `is_active` filter, so it contends for the same lock; but if the row's
    /// last-COMMITTED state is already inactive, its own `is_active = TRUE`
    /// filter excludes it under READ COMMITTED's own snapshot rules,
    /// regardless of whether a `reactivate_user()` happens to be
    /// concurrently uncommitted at that instant - correct fail-closed
    /// denial, not a missed serialization - see `recheck_role_locked`'s own
    /// doc in `auth_db.hpp` for the full asymmetry). This is by construction, not by
    /// detecting a race after the fact - closing the whole class of
    /// same-process divergence residuals every EARLIER version of this
    /// function's version-counter guard could only narrow, never eliminate
    /// (a version counter can tell you something changed since you looked;
    /// it cannot make your look happen atomically with the change). No more
    /// case-2/case-3 split, no more `pre_check_version` comparison - a role
    /// this call observes under the row lock is provably not stale relative
    /// to any OTHER writer's commit, full stop. `pre_check_version` stays in
    /// the signature (now used only by the cfg-file-mode early return above,
    /// which doesn't touch it either) rather than reworking both call sites
    /// in the same round as this rewrite - signature cleanup is a follow-up.
    ///
    /// What this does NOT close: the gap between THIS function returning and
    /// the caller (`authenticate()`/`verify_password()`) actually minting a
    /// session via `persist_new_session` - a separate, later step that is not
    /// itself inside the row lock. A demote committing in that specific
    /// window still mints a stale session, surviving that demote's own sweep
    /// (`update_role`'s `std::erase_if(sessions_, ...)`, which already ran
    /// before the new session existed). External adversarial review
    /// (fjarvis, PR #4076, "C1") named this the "inherent check-then-mint gap
    /// no non-serialized recheck can close" - true of every version of this
    /// function including this one; only serializing all the way through
    /// session creation would close it, which is a materially bigger change
    /// (would need `persist_new_session`, and its own DB write in HA mode, to
    /// run inside the same transaction/lock). This is NOT a same-process-only
    /// gap: Postgres row locks serialize at the DATABASE-ENGINE level, not
    /// per-process or per-connection, so a racing writer from a DIFFERENT
    /// replica sharing the same Postgres primary is serialized against this
    /// function's own row-locked read exactly like a same-process writer
    /// (security-guardian Gate 8 re-review verified this empirically against
    /// a live instance, in both directions - a corrected earlier draft of
    /// this doc wrongly described a separate "cross-replica" residual here;
    /// there isn't one - the check-then-mint window is the one remaining gap,
    /// same mechanism regardless of which process the racing writer runs in).
    /// This is the CURRENT scope of issue #4107 (re-scoped from its original
    /// case-2/case-3 framing, which this commit closes) - `validate_session`
    /// still performs no per-request AuthDB re-verification, so a session
    /// minted via this gap still carries a stale role for its full lifetime,
    /// not one request.
    ///
    /// Returns the current role on success (cfg-file mode, no `auth_db_`,
    /// trivially returns `pre_check_role` unchanged - there's no DB to
    /// re-check against). Returns nullopt if AuthDB reports the user no
    /// longer active (soft-deleted/removed) - in which case the stale cache
    /// entry is ALSO evicted, mirroring remove_user()'s own eviction: a
    /// removal made through a DIFFERENT AuthManager never touches this
    /// process's map, so without this a removed principal stays "active,
    /// role R" forever in any consumer of that stale `users_` entry -
    /// reachable via a still-valid API token, since remove_user() only wipes
    /// sessions, never tokens. (get_user_role() itself is no longer such a
    /// consumer - a later fix made it AuthDB-authoritative on every call,
    /// independent of this eviction entirely.)
    ///
    /// CALLER-SIDE NOTE: every `nullopt` this function returns (store error,
    /// or a genuine `UserNotFound`) is indistinguishable from a genuine bad
    /// password to `verify_password`'s REST caller (`auth_routes.cpp`), which
    /// counts ANY `nullopt` toward the account lockout threshold
    /// (`AuthDB::record_failed_login`). Pre-existing (present since the
    /// original C1 fix), not this round's concern; no new capability for an
    /// attacker (only affects legitimate concurrent operations on the SAME
    /// already-authenticating principal), so LOW availability impact,
    /// disclose-don't-fix is proportionate. Distinguishing "denied by a
    /// detected race, retry" from "wrong password" would need a richer
    /// return type than `std::optional<Role>` threaded through both callers.
    ///
    /// `context` is the log-message prefix ("Auth failed" / "verify_password
    /// failed") so both callers keep their existing distinct wording. Caller
    /// must NOT hold `mu_`.
    ///
    /// #5274: `verified_hash_hex` is the stored hash the caller just verified
    /// the supplied password against. The row-locked read also returns the
    /// row's CURRENT `password_hash`; if it differs (a password change
    /// committed between the caller's read and this lock) the check DENIES —
    /// no re-verify against the new hash; the user simply retries. Ignored in
    /// cfg-file mode.
    ///
    /// Typed (#5342 Gate 7): `kUnknownUser` when the row is no longer active
    /// (a credential verdict, like an unknown name), `kStoreUnavailable` on a
    /// store error, `kCredentialChanged` on the hash mismatch above — the last
    /// two are transient and never a failed guess.
    [[nodiscard]] std::expected<Role, VerifyFailure>
    recheck_role_after_credential_check(const std::string& username, Role pre_check_role,
                                        std::uint64_t pre_check_version,
                                        const std::string& verified_hash_hex,
                                        std::string_view context);

    /// Closes the #4107 check-then-mint gap: `recheck_role_after_credential_
    /// check`'s row-locked read (or, for `create_local_session`'s callers, an
    /// even earlier `verify_password()` call) can be stale by the time a
    /// session actually finishes minting - `persist_new_session` is a
    /// separate, later step, not itself inside any row lock. Call this
    /// immediately after a successful `persist_new_session`, passing the
    /// role the just-minted session was stamped with; on divergence (or a
    /// store error) it revokes that session via `invalidate_user_sessions`
    /// and returns `false` - the caller must then treat the mint as denied
    /// (return `nullopt`/`{}` per its own contract), never hand out a token
    /// past this point.
    ///
    /// This is the SAME pattern (mint, then post-mint re-check, then revoke-
    /// and-deny on divergence) `docs/auth-architecture.md` already documents
    /// for the structurally identical OIDC/SAML deprovision-race - chosen
    /// over serializing the mint inside AuthDB's row lock, which that doc's
    /// §3 explicitly rejects for this race class ("never hold one store's
    /// pool lease while calling another" - `SessionStore`'s shared write-
    /// generation row is exactly the cross-store lock that discipline
    /// exists to avoid). See this method's own `.cpp` doc for the ordering
    /// proof that this closes the race rather than merely narrowing it.
    ///
    /// Returns `true` unconditionally in cfg-file mode (`!auth_db_`) - no
    /// separate authority exists to diverge from. Caller must NOT hold `mu_`.
    ///
    /// `expected_hash_hex` (#5342 Gate 7): when engaged, the stored hash must
    /// ALSO still equal it (constant-time compare) — a password change/reset
    /// that committed after the caller verified the password revokes and
    /// denies exactly like a role divergence. Disengaged only for
    /// `create_local_session_for_test` (no password was ever verified).
    ///
    /// #5342 Gate 8 (M1): the re-read is ROW-LOCKED
    /// (`AuthDB::recheck_role_locked`, `SELECT ... FOR UPDATE`, bounded
    /// `lock_timeout`), never a plain autocommit read — so a credential change
    /// whose UPDATE has executed but not yet committed makes this call WAIT for
    /// that commit and then see the new hash (deny + revoke), instead of
    /// reading the old hash past an uncommitted write whose session DELETE
    /// already ran before this session existed.
    ///
    /// #6079: `expected_factor_gen` (engaged only for a BOUND local proof) is the factor
    /// generation the MFA verifier read under the row lock. The same locked read hands the
    /// account's CURRENT generation to the callback, which compares it (a value compare, no
    /// I/O) and treats a difference like a role change: revoke-and-deny, the token is never
    /// released. `why` (optional) receives the cause.
    [[nodiscard]] bool post_mint_role_recheck(const std::string& username, Role minted_role,
                                              const std::optional<std::string>& expected_hash_hex,
                                              std::optional<std::int64_t> expected_factor_gen,
                                              std::string_view context, MintDenial* why = nullptr);

    /// Outcome of the post-stamp recheck (#6079).
    enum class StampRecheck : std::uint8_t { kHolds, kFactorChanged, kUnverifiable };

    /// The stamp half of the same pattern, for `stamp_session_mfa_proof` (#6079): after the
    /// stamp commits, re-read the account's factor generation under its `auth.users` row lock
    /// (comparison only: no I/O, no mutex in the callback) and, when it is not `stamped_gen`
    /// (or cannot be read), clear the proof with `SessionStore::clear_mfa_proof` AFTER the
    /// lock has released. The clear is hygiene: the stored generation already differs from the
    /// account's, which a binding gate refuses by equality, so after a CHANGED factor a clear
    /// that fails leaves a refused proof, never an admissible one. After an UNVERIFIABLE
    /// recheck the stored proof stays bound to the verifier's generation, which a binding gate
    /// would admit unless a change raced; that is benign (the proof was earned with a valid
    /// code) and the withdrawal is best-effort. This replica's cached proof is blanked or
    /// re-derived in place, not erased (the cache epoch advances with that edit). Returns `kHolds` when the generation still matches.
    [[nodiscard]] StampRecheck post_stamp_factor_recheck(const std::string& username,
                                                         const std::string& token_hash,
                                                         std::int64_t stamped_gen);

    /// Live MFA state for `create_local_session_for_test`: one `AuthDB::mfa_status` read.
    /// nullopt when no AuthDB is attached or the read fails.
    struct LiveMfaState {
        bool enrolled{false};
        std::int64_t factor_gen{0};
        std::int64_t db_now_ms{0};
    };
    [[nodiscard]] std::optional<LiveMfaState>
    read_live_mfa_state(const std::string& username) const;

    /// Drop the proof from this replica's cached copy of `key` (no durable write). Advances
    /// `session_cache_epoch_` in the same critical section, whether or not `key` is cached,
    /// so a validation held across the drop does not cache its pre-drop copy (#8010). It is
    /// one of the in-place edits that move the epoch; the others are the proof re-derives
    /// after a stamp or a post-stamp clear and the elevation clears in `revoke_elevation` and
    /// `revoke_user_elevations`. `elevate_session`'s re-derive (a grant) and the legacy
    /// no-store stamp tail do not.
    void drop_cached_mfa_proof(const std::string& key);

    /// The username of the session behind `key`: the cache first, else the durable row.
    [[nodiscard]] std::optional<std::string> session_username_for_key(const std::string& key) const;

    /// Shared body of `create_local_session` / `create_local_session_for_test`. `proof` is
    /// nullptr for no proof; otherwise it is stored as given (see the public doc).
    [[nodiscard]] std::string mint_local_session(
        const std::string& username, Role role, const yuzu::server::LocalMfaProof* proof,
        const std::optional<std::string>& expected_hash_hex, MintDenial* denial = nullptr);

    /// Backing field for `set_role_recheck_race_hook_for_test` - see that
    /// method's doc. Invoked (if set) from inside
    /// `recheck_role_after_credential_check`.
    std::function<void()> role_recheck_race_hook_for_test_;

    /// Backing field for `set_role_recheck_inside_lock_hook_for_test` - see
    /// that method's doc. Invoked (if set) from inside
    /// `recheck_role_after_credential_check`'s `AuthDB::recheck_role_locked`
    /// callback, i.e. while the row lock is held. Same shape/lifetime/
    /// production-reachability as `role_recheck_race_hook_for_test_` above -
    /// see that field's Resource Ledger entry, which covers this one too.
    std::function<void()> role_recheck_inside_lock_hook_for_test_;

    /// Backing field for `set_post_mint_race_hook_for_test` - see that
    /// method's doc. Invoked (if set) from inside `authenticate()` only
    /// (NOT `create_local_session()` - see the setter's doc), after the row
    /// lock releases but before `persist_new_session`. Same shape/lifetime/
    /// production-reachability
    /// as `role_recheck_race_hook_for_test_` above - see that field's
    /// Resource Ledger entry, which covers this one too.
    std::function<void()> post_mint_race_hook_for_test_;

    /// Backing field for `set_validate_pre_cache_hook_for_test` - see that method's
    /// doc. Invoked (if set) from `validate_session_durable` only. Same shape/
    /// lifetime/production-reachability as `role_recheck_race_hook_for_test_` above.
    std::function<void()> validate_pre_cache_hook_for_test_;

    /// Backing field for `set_post_durable_write_hook_for_test` - see that method's doc.
    /// Invoked (if set) from `elevate_session` and `stamp_session_mfa_proof` only, with no lock
    /// held. Same shape/lifetime/production-reachability as `validate_pre_cache_hook_for_test_`.
    std::function<void(std::string_view)> post_durable_write_hook_for_test_;

    /// Backing field for `set_between_local_erase_and_wipe_hook_for_test` - see that method's
    /// doc. Invoked (if set) from `reactivate_user` and `update_role_checked` only, with no lock
    /// held. Same shape/lifetime/production-reachability as the hooks above.
    std::function<void()> between_local_erase_and_wipe_hook_for_test_;

    /// #5342: the credential-change query owner (`set_credential_change_owner`).
    /// Borrowed, never owned; null ⇒ no credential writes.
    CredentialChangeOwner* credential_change_owner_{nullptr};

    /// #6079 PR 2c: the MFA-disable query owner (`set_mfa_disable_owner`).
    /// Borrowed, never owned; null ⇒ no factor clears.
    MfaDisableOwner* mfa_disable_owner_{nullptr};

    /// #4966: the last-Administrator guard (`set_rbac_store`). Borrowed, never owned.
    yuzu::server::RbacStore* rbac_store_{nullptr};

    /// Backing counter for `next_role_version_()` - see `UserEntry::role_version`'s
    /// doc for why this is process-wide, not per-username. `std::atomic` since
    /// it's drawn from both under `mu_` (most call sites) and without it
    /// (`find_user_or_hydrate`/`reactivate_user` stamp a LOCAL copy before ever
    /// taking `mu_`) - safe either way, since uniqueness comes from `fetch_add`'s
    /// atomicity alone (no two RMWs on one atomic ever observe the same prior
    /// value, independent of memory order) and cross-thread visibility of the
    /// stamped value, once published into `users_`, comes from `mu_` itself, not
    /// from this counter's ordering. Starts at 1, not 0: `load_config()`
    /// (cfg-file bulk load, boot-only, always before `set_auth_db()` - see that
    /// call's doc) seeds entries at the struct default `role_version{0}`
    /// without drawing a stamp at all, and 0 must stay a value this counter can
    /// never (re)issue - historically (pre-#4107) so such an entry's version
    /// could never coincidentally match a stale in-flight caller's
    /// `pre_check_version` in the now-retired recheck compare-guard; kept
    /// unconditionally true today even though nothing compares this value
    /// anymore (see `UserEntry::role_version`'s doc).
    std::atomic<std::uint64_t> role_version_epoch_{1};

    // ── Durable session store integration (HA WS-1/1a) ─────────────────────────
    // These are all no-ops / pure-in-memory when `session_store_ == nullptr`.

    /// SHA-256 (hex) of a raw session token — the SessionStore row key. Secrets
    /// at rest: the store never sees the raw bearer token (session_store.hpp).
    static std::string hash_token(const std::string& raw_token);

    /// Count a degraded durable-session operation on the auth hot path
    /// (yuzu_auth_session_store_degrade_total{op}) so a PG blip/failover is
    /// observable without log-grepping (mirrors the rbac/login degrade
    /// counters). No-op when no MetricsRegistry is wired (tests/CLI).
    void note_session_store_degrade(const char* op) const;

    /// `stored_binding_read_confirmed` logs its first refusal and every this-many-th after it.
    static constexpr std::uint64_t kUnverifiedReadLogEvery = 100;
    mutable std::atomic<std::uint64_t> unverified_read_refusals_{0};

    /// Reconstruct a cache `Session` from a durable `SessionRow` PLUS the DB
    /// clock at read time (`db_now_ms`, from `SessionStore::find`). Sets the
    /// authored wall-clock absolutes AND the local monotonic steady deadlines
    /// (via `derive_session_deadlines`) so is_elevated/idle/MFA read a
    /// fully-formed, DB-clock-adjudicated session (ADR-2002 §4).
    static Session session_from_row(const yuzu::server::SessionRow& row, std::int64_t db_now_ms);

    /// Write-through a newly-created session from DB-clock-authored params: when
    /// a durable store is configured, `create()` FIRST (outside `mu_`, authoring
    /// timestamps from Postgres `now()`) and FAIL CLOSED on a store error — a
    /// login whose session cannot be made durable is not honored (ADR-0007). The
    /// cached `Session` is built from the RETURNED authored times so it matches
    /// the durable row exactly. In the legacy no-store path the timestamps are
    /// authored from this host's wall clock. Returns false on durable-write
    /// failure; always true legacy. Caller must NOT hold `mu_`.
    ///
    /// #6079: a carried local proof instant (`params.local_mfa.verified_ms > 0`) later than the
    /// authoring clock's `now()` is stored as NO proof by the store (never clamped). That is a
    /// REFUSAL, not a session: the just-written row is deleted (this token only), nothing is
    /// cached, `yuzu_auth_mfa_verification_future_dated_total` counts it, and this returns
    /// false with `*future_dated` set so the caller can name the cause.
    [[nodiscard]] bool persist_new_session(const std::string& raw_token,
                                           const yuzu::server::SessionWriteParams& params,
                                           bool* future_dated = nullptr);

    /// Durably delete every session for a username (bumps the generation so all
    /// replicas drop the cached copies). Called from the role-change / demote /
    /// delete paths ALONGSIDE the local-cache wipe, so a stale-role session
    /// cannot survive on another replica or across a restart.
    ///
    /// Returns true when there is nothing durable to fail (no store configured)
    /// OR the durable delete succeeded; FALSE on a durable-delete error. A false
    /// return MUST fail the enclosing role-change/remove operation closed: in
    /// store mode the local `sessions_` erase is only cache eviction — a
    /// cache-missed token is re-served from the authoritative row — so if the
    /// durable delete did not land, the stale-(higher-)role session survives and
    /// the generation was NOT bumped (other replicas keep serving it). Reporting
    /// success there would grant a demoted/removed operator their old privilege
    /// past the change (governance authdb-BLOCKING). `invalidate_user` is
    /// idempotent, so an operator retry after a false return is safe. No-op
    /// (true) without a store. Caller must NOT hold `mu_`.
    [[nodiscard]] bool wipe_user_sessions_durable(const std::string& username);

    /// `wipe_user_sessions_durable`, then drop the user's cached sessions AGAIN (and advance the
    /// cache epoch) once it has returned, success or not. A cold validation that began after
    /// the caller's first local erase can read the row before the durable delete commits, pass
    /// the account gate and cache the pre-change session; the second drop erases whatever such a
    /// validation inserted and makes one still in flight drop its insert. Other replicas clear
    /// at their next generation poll. Same return and `mu_` contract as the wrapped call.
    [[nodiscard]] bool wipe_user_sessions_then_drop_cache(const std::string& username);

    /// #4966: after a guarded lifecycle write answered StoreFailure (it MAY have committed: a
    /// lost COMMIT ack), evict the TARGET's `users_` entry and in-memory sessions and attempt the
    /// durable wipe, so a possibly-committed removal or demotion is not served stale. Fails
    /// toward re-authentication; the caller still answers StoreFailure. Caller must NOT hold
    /// `mu_`.
    void evict_target_after_indeterminate_write(const std::string& username);

    /// #4966: `yuzu_server_rbac_lifecycle_store_failure_total{op}` (deactivate | set_role |
    /// would_strand | grant_read; the fifth op, `unassign`, is counted by `RbacStore`, not here).
    /// No-op without a MetricsRegistry.
    void note_lifecycle_store_failure(const char* op) const;

    /// Poll the durable write-generation on an interval; when it has changed
    /// (advanced: a create/invalidate/elevate/mfa mutation landed, possibly on
    /// another replica; or regressed after a restore or failover; #6079), clear the process-local `sessions_` cache so the next lookup
    /// re-reads authoritative state. Interval-gated + single-flight (mirrors
    /// RbacStore::maybe_refresh_generation); a refresh FAILURE keeps serving the
    /// existing cache (the absolute `expires_at` on every session is the
    /// backstop). No-op without a store. Caller must NOT hold `mu_`.
    ///
    /// Coherence does NOT depend on anchoring a locally-committed write: a
    /// mutation bumps the durable generation, so within one refresh interval
    /// this same poll observes the change and clears the cache, re-reading
    /// authoritative state — write-through to the local cache only covers the
    /// sub-interval window until then.
    void maybe_refresh_session_generation() const;

    /// True when the validate-cache's generation view is too stale to trust — the
    /// generation was never confirmed, OR the last SUCCESSFUL refresh is older
    /// than kSessionGenStaleServeBoundMs (a sustained refresh outage). A cache
    /// hit is served only when this is false; past the bound, validate falls to
    /// the authoritative store and fails closed if it too is degraded (the
    /// rbac_store bounded-stale-serve pattern, ADR-2002 §4). No-op-false without
    /// a store. Takes `session_gen_mtx_`; caller must NOT hold it.
    [[nodiscard]] bool session_generation_view_stale() const;

    /// Age of the last successful session-generation poll; nullopt if none ever succeeded.
    [[nodiscard]] std::optional<std::chrono::milliseconds> session_generation_age() const;

    /// Shared body of every enrollment/pending store call: resolves the attached
    /// AuthDB (null => `StoreError::Unavailable`, fail closed) and counts a
    /// degrade (`yuzu_auth_enrollment_store_degrade_total{op,reason}`) on any
    /// store-side failure. `op` is a short literal.
    template <typename R, typename Fn>
    [[nodiscard]] std::expected<R, StoreError> enrollment_store_call(const char* op, Fn&& fn);
    void note_enrollment_store_degrade(const char* op, const char* reason) const;

    mutable std::shared_mutex mu_;
    std::filesystem::path cfg_path_;
    std::unordered_map<std::string, UserEntry> users_;
    // Keyed by the token HASH when a durable store is configured (it is the
    // store row key too), by the raw token in the legacy in-memory-only mode.
    // Serves as the generation-gated validate cache when `session_store_` is set.
    mutable std::unordered_map<std::string, Session> sessions_;
    // Cache epoch (guarded by `mu_`): incremented in the same unique-lock critical
    // section as every `sessions_.clear()` (the generation poll), every targeted
    // erase that revokes a session (`drop_cached_session_locked`,
    // `drop_cached_user_sessions_locked`) and every in-place edit of a cached entry that
    // REMOVES a proof or privilege (`drop_cached_mfa_proof`, the re-derives in
    // `stamp_session_mfa_proof` and `post_stamp_factor_recheck`, and the elevation clears in
    // `revoke_elevation` and `revoke_user_elevations`; bumped whether or not the entry is
    // cached, #8010). It does NOT move for: expiry and idle hygiene drops; `elevate_session`'s
    // re-derive (a grant: a stale pre-elevation copy under-grants and self-heals at the next
    // generation poll); `reap_expired_elevation` (clears an already-lapsed elevation only);
    // and the legacy no-store stamp tail and test helpers (no durable cache to race).
    // `validate_session_durable` captures it under its step-1 shared lock and inserts
    // its session at the tail only if it is unchanged, so a validation that straddles
    // a clear or a revoke cannot put the session back (ADR-0012 section 4, rule 2). The
    // generation poll alone cannot do that for a revoke on THIS replica: it sees its own
    // bump only on the next poll.
    mutable std::uint64_t session_cache_epoch_ = 0;

    /// Targeted cache erase for a revoke, wipe, account removal or gate refusal: erases
    /// from `sessions_` AND advances `session_cache_epoch_` in the SAME critical section.
    /// The caller MUST hold `mu_` exclusively. Never erase `sessions_` for one of those
    /// purposes directly: a validation held across the erase would re-insert its session.
    void drop_cached_session_locked(const std::string& key) const;

    /// As `drop_cached_session_locked`, for every cached session of `username`. Returns
    /// how many entries were erased. The epoch advances even when none were.
    std::size_t drop_cached_user_sessions_locked(const std::string& username) const;

    // ── Which sessions still get the unreadable-store grace ─────────────────────────────────
    //
    // `validate_session` reports `unreadable` when the store cannot say whether a session is
    // live, and an open event stream then keeps running for a grace window. A session this
    // replica was TOLD to end, or has itself read as gone, must not get that window, and the
    // validate cache cannot remember it (a revoke erases the entry, and the generation poll
    // clears the whole map). So every admission records token key -> account here. An entry
    // turns clean only on an admission that asked the store (a mint or a store read) with no
    // invalidation during it, never on a cache hit. A key this replica never admitted has no
    // entry and stays "unknown": no stream of it is open here. Guarded by `mu_`.
    //
    // A sign-out whose durable delete failed (`sign_out_session`) is stronger: the session is
    // refused outright (kSignedOut). A cookie with no entry gets no entry here for that; its
    // sign-out goes to `signed_out_unadmitted_`, so that junk cookies cannot take the place of
    // admitted sessions.
    //
    // Bound: an entry is kept until its session's absolute expiry (pruned every
    // kSessionLedgerPruneEvery inserts) and there are at most kSessionLedgerMax. A session that
    // does not fit is logged, and until it would have expired every key WITHOUT an entry is
    // refused the grace (fail closed: a revoke of an unrecorded session could not be told apart).
    enum class GraceState : std::uint8_t {
        kClean,     ///< admitted, and no revocation seen since
        kDoubtful,  ///< not confirmed since a cache invalidation: no grace until a later
                    ///< uncontested admission that asks the store
        kEnded,     ///< signed out, revoked, idled out or read as gone: never grace again
        kSignedOut, ///< signed out here and the delete failed: refused outright
    };
    struct SessionLedgerEntry {
        std::string username;
        std::chrono::steady_clock::time_point expires;
        GraceState state{GraceState::kDoubtful};
    };
    static constexpr std::size_t kSessionLedgerMax = 100'000;
    static constexpr std::size_t kSessionLedgerPruneEvery = 1024;

    /// Record that `key` was admitted as `s`. `confirmed`: this admission asked the store and no
    /// cache invalidation ran since it started (`session_cache_epoch_` unchanged). Caller holds
    /// `mu_` exclusively.
    void note_session_admitted_locked(const std::string& key, const Session& s,
                                      bool confirmed) const;
    /// `key` is gone for good. No-op without an entry. Caller holds `mu_` exclusively.
    void mark_session_ended_locked(const std::string& key) const;
    /// A sign-out or revoke of one session: mark it ended and drop it from the cache. Called
    /// whether or not the durable delete succeeded. Caller holds `mu_` exclusively.
    void end_session_locked(const std::string& key) const;
    /// The revoke-all form, by account. Every path that ENDS an account's sessions calls this,
    /// never `drop_cached_user_sessions_locked` alone (that one is for changes the sessions
    /// survive, such as an elevation clear). Returns the number of cache entries erased.
    std::size_t end_user_sessions_locked(const std::string& username) const;
    /// False when an unreadable answer for `key` must be reported as a definite refusal.
    /// Takes `mu_` (shared); caller must NOT hold it.
    [[nodiscard]] bool session_grace_allowed(const std::string& key) const;

    mutable std::unordered_map<std::string, SessionLedgerEntry> session_ledger_;
    mutable std::size_t session_ledger_inserts_ = 0;
    mutable std::chrono::steady_clock::time_point session_ledger_untracked_until_{};
    std::size_t session_ledger_max_ = kSessionLedgerMax;

    // Token hash (fixed size) -> the time no session can outlive (`record_unadmitted_sign_out`).
    // An entry leaves when the sign-out completes or, once expired, to make room; a live one is
    // never evicted. Guarded by `mu_`.
    static constexpr std::size_t kSignedOutUnadmittedMax = 10'000;
    mutable std::unordered_map<std::string, std::chrono::steady_clock::time_point>
        signed_out_unadmitted_;
    std::size_t signed_out_unadmitted_max_ = kSignedOutUnadmittedMax;
    std::chrono::steady_clock::time_point signed_out_unadmitted_prune_at_{};
    bool signed_out_unadmitted_full_logged_ = false;

    std::function<void()> mint_pre_cache_hook_for_test_;

    // Non-owning pointer to AuthDB; if set, persistence goes through DB.
    yuzu::server::AuthDB* auth_db_ = nullptr;

    // Non-owning pointer to the durable SessionStore (HA WS-1/1a). Null =
    // legacy in-memory-only sessions. Set once at startup before serving.
    yuzu::server::SessionStore* session_store_ = nullptr;

    // Validate-cache generation state (guarded by `session_gen_mtx_`, a
    // dedicated mutex so a generation poll never contends on the session-map
    // `mu_`). `cached_session_gen_` is the durable write-generation this
    // replica's `sessions_` cache is coherent with; `session_gen_valid_` is
    // false until the first successful anchor. `last_session_gen_refresh_ms_`
    // interval-gates the poll (single-flight claim, like RbacStore).
    mutable std::mutex session_gen_mtx_;
    mutable std::uint64_t cached_session_gen_ = 0;
    mutable bool session_gen_valid_ = false;
    std::function<void()> before_session_cache_clear_for_test_;
    mutable std::int64_t last_session_gen_refresh_ms_ = 0;
    // steady-ms of the last SUCCESSFUL generation read (bounded stale-serve, the
    // rbac_store pattern). 0 = never succeeded. Read by
    // session_generation_view_stale() to decide when a cache hit is too stale to
    // trust during a refresh outage.
    mutable std::int64_t last_successful_session_gen_refresh_ms_ = 0;

    /// Idle-timeout window (SOC 2 CC6.3). 0 = disabled (absolute expiry only).
    /// Read on the validate_session hot path; set once at startup before any
    /// request is served, so a plain member (no extra lock) is sufficient.
    std::chrono::seconds session_inactivity_{0};

    // Non-owning pointer to MetricsRegistry; null in tests/CLI tools.
    yuzu::MetricsRegistry* metrics_ = nullptr;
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
