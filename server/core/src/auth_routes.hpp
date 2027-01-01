#pragma once

#include "client_key.hpp"
#include "device_cookie.hpp"
#include "pbkdf2_budget.hpp"
#include <thread>
#include <algorithm>
#include <yuzu/server/auth_types.hpp>
#include <yuzu/server/auth_db.hpp> // AuthDBError (the refund test seam)

#include "analytics_event.hpp"
#include "analytics_event_store.hpp"
#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "authz_gates.hpp"
#include "management_group_store.hpp"
#include "oidc_provider.hpp"
#include "saml_provider.hpp"
#include "rbac_store.hpp"
#include "scoped_gate_outcome.hpp"
#include "service_minter_authority.hpp" // authz::MinterResult (refuse_service_minter's argument)
#include "service_scope_policy.hpp" // authz::PermPair — the test-override seam's element type
#include "stream_revalidate.hpp"    // stream_revalidate::ScopeTarget (#7815)
#include "tag_store.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

namespace yuzu::server::auth {
class AuthManager;
}

namespace yuzu::server {

namespace detail {

/// Sanitises an externally-controlled string (the motivating case is an
/// OIDC `display`/`email`/`sub` claim — a hostile or misconfigured IdP, or a
/// user-set display name, is not trusted input) before it is concatenated
/// into an audit `detail` string or an emit_event JSON attribute. `detail`
/// is a flat "k=v;k=v" string parsed by SIEM tooling and rendered on the
/// dashboard audit log; an unsanitised value could inject `;`/`=` to forge
/// additional fields, or `\r`/`\n`/other control bytes to inject fake log
/// lines or corrupt terminal/log-viewer rendering. First folds the value
/// through `yuzu::log_key_token` (C0 controls, DEL, well-formed C1 U+0080-U+009F,
/// U+2028 and U+2029 become `_`; input over 256 bytes is shortened there), then
/// replaces `;`, `=`, `\r`, `\n` and any remaining control byte with `_`, then
/// truncates to 128 bytes — backing up to a UTF-8 code-point boundary so a
/// multi-byte value never ends mid-sequence. Depends only on the header-only
/// `log_token.hpp`. Exposed in
/// `yuzu::server::detail` (mirrors the rest_a4_envelope.hpp pattern) so unit
/// tests can call it directly.
///
/// This is audit-detail-field-injection defense ONLY — it does NOT strip
/// HTML markup, so it is not by itself a stored-XSS defense. An IdP-supplied
/// value with no control bytes (e.g. `<script>...</script>` as a display
/// name) passes through unchanged; the audit-log dashboard render layer's
/// HTML-escaping (`html_escape`) is what neutralises markup when this value
/// is later rendered. Never rely on this function alone to make a value
/// HTML-safe.
std::string sanitize_detail_value(std::string_view v);

/// Neutralise a SamlProvider::validate_response error for the log line AND the
/// `auth.saml_login_failed` audit detail / event (F72, CWE-117). The text embeds values read
/// from the posted XML (the unsigned samlp:StatusCode/@Value, the Assertion ID), and an XML
/// character reference such as `&#10;` decodes to a real line feed. Folds CR/LF/C0/C1 and the
/// Unicode line separators (yuzu::log_key_token, which also caps the length), then the
/// audit-detail delimiters (sanitize_detail_value).
std::string neutralise_saml_error(std::string_view err);

} // namespace detail

struct Config;
class EnginePrincipalStore;
class ScimStore;

/// Result of `AuthRoutes::require_list_read` — the transport-layer twin of
/// `RbacStore::ListReadAuthorization` (ADR-0017). Lives here, not in
/// rbac_store.hpp, because it carries a `Session` (an auth/transport concept;
/// RbacStore is a data-layer primitive and must not depend on it) and at
/// namespace scope, not nested in `AuthRoutes`, for consistency with its
/// sibling `ListReadDecision`/`ListReadAuthorization`.
struct ListReadGate {
    /// false ⇒ the response is already fully rendered (401/403/503) —
    /// mirrors require_permission/require_scoped_permission's bool contract.
    bool admitted{false};
    /// nullopt = unfiltered (whole fleet); engaged (including empty, INV-2)
    /// = filter to exactly these agents.
    std::optional<std::vector<std::string>> scope;
    /// The resolved session, so a caller doesn't have to re-resolve it.
    std::optional<auth::Session> session;
};

/// Callback shape for `AuthRoutes::require_tier_policy` (#5047) — closes the
/// cross-transport gap where an MCP-tiered bearer token could skip the C8
/// tier/approval belt on a route by calling REST instead of `/mcp/v1/`
/// (result-set create/pin/unpin/delete were reachable via `auth_fn` +
/// ownership only, no `perm_fn`/tier check at all). Session-taking, not
/// request-resolving — mirrors `mfa_step_up.hpp`'s `StepUpFn`: the caller has
/// already resolved `session` via its own `auth_fn`/`require_auth` call, so
/// this does not re-authenticate.
///
/// Empty/default `{}` (unwired): pass-through (`true`) when the session's
/// `mcp_tier` is empty (not an MCP token — nothing this belt enforces), but
/// the CALL SITE must fail closed (503) when `mcp_tier` is non-empty and no
/// function is wired — an unwired belt must never silently let a tiered
/// bearer through on a route this PR specifically closes. Production always
/// wires this from `AuthRoutes::require_tier_policy`; the unwired case is a
/// test-harness/misconfiguration concern only.
using TierPolicyFn =
    std::function<bool(const httplib::Request&, httplib::Response&, const auth::Session&,
                       const std::string& securable_type, const std::string& operation)>;

/// Outcome of `AuthRoutes::verify_password_with_lockout` (#5342) — the ONE
/// lockout-accounted password check, shared by `POST /login` and the
/// self-service `POST /api/v1/users/me/password` current-password proof.
enum class PasswordCheckOutcome : std::uint8_t {
    /// Password matched (`PasswordCheckResult::role` engaged, DB-confirmed by
    /// `AuthManager::verify_password`'s row-locked recheck). A non-zero (or
    /// unknown) failure counter was given back (and audited when it was non-zero).
    kVerified,
    /// This source, or the account for an unrecognised source, is locked: PBKDF2 skipped,
    /// nothing audited (the metric + rate-limited log line are the per-attempt signal; the
    /// once-per-lock `auth.lockout.applied` row is the durable evidence).
    kLocked,
    /// The caller's `pre_verify_gate` refused (it has already written the
    /// response). Neither verified nor counted as a failure.
    kGateRejected,
    /// Wrong password, unknown user, or an over-max password (#5342 — refused
    /// without PBKDF2, indistinguishable from a wrong one). The failure was
    /// counted at reservation (and `auth.lockout.applied` audited on the
    /// threshold-crossing attempt, after its verify failed).
    kBadCredential,
    /// The attempt could NOT be reserved (counted) because the auth store is unavailable or its
    /// row lock was too contended (#8215): nothing was verified. Fail CLOSED (503 + retry hint):
    /// verifying anyway would be an UNcounted attempt - a free guess while the store is degraded.
    kStoreUnavailable,
    /// WP03 perf-F1: the process-wide PBKDF2 concurrency budget was full, so no hash ran and
    /// nothing was counted. Answer 429 + Retry-After (uniform: reveals nothing about the name).
    kBusy,
    /// #5342 Gate 7 (sec-3): the password could not be VERIFIED at all — an
    /// AuthDB read failed (`VerifyFailure::kStoreUnavailable`) or the stored
    /// credential changed mid-verify (`kCredentialChanged`, a concurrent
    /// password change). Not a credential verdict: `on_bad_credential` is NOT
    /// run, nothing is counted toward lockout, no "login failed" evidence is
    /// written. The caller answers a retryable 503. A store-unavailable read
    /// also bumps `yuzu_auth_secret_unavailable_total` + `yuzu_auth_read_degrade_total`
    /// for `opts.metric_route`; a credential change is counted by
    /// `yuzu_auth_credential_changed_during_verify_total` (AuthManager).
    kTransient,
};

struct PasswordCheckResult {
    PasswordCheckOutcome outcome{PasswordCheckOutcome::kBadCredential};
    std::optional<auth::Role> role; ///< engaged iff kVerified
    /// kVerified only: the stored hash the password was verified against
    /// (`VerifiedCredential::hash_hex`) — the anchor a session mint
    /// (`create_local_session`) and a self-change CAS carry forward. Credential
    /// material: never log, audit, or serialise it.
    std::string verified_hash_hex;
    /// kVerified only: the client key this attempt was counted against; empty when lockout
    /// does not count the attempt. A self-change keeps this source recognised.
    std::string source{};
};

/// Per-call knobs for `verify_password_with_lockout`. The defaults are the
/// non-login shape; `POST /login` sets every field.
struct PasswordCheckOptions {
    /// Skip lockout accounting entirely for this call (the sso-only
    /// break-glass exemption — see `POST /login`). The attempt is still
    /// verified; a failure is still the caller's to audit.
    bool lockout_exempt{false};
    /// Runs FIRST: before any PBKDF2 slot or lockout reservation.
    /// Return false to refuse (having written the
    /// response) → `kGateRejected`. `/login` uses this for its sso-only gate.
    std::function<bool()> pre_verify_gate;
    /// Runs on a bad credential (the attempt is already counted at its reservation), BEFORE the
    /// `auth.lockout.applied` row, so a route's own failure evidence precedes it (the historical
    /// `/login` ordering).
    std::function<void()> on_bad_credential;
    /// `route` label for the store-unavailable counters
    /// (`yuzu_auth_secret_unavailable_total`, `yuzu_auth_read_degrade_total`).
    std::string metric_route{"login"};
    /// Audit `detail` of the `auth.lockout.cleared` row written on success.
    std::string cleared_detail{"reset_on_successful_login"};
};

/// The current-password proof handed to `RestApiV1` (#5342): bound by
/// `AuthRoutes::password_change_verify_fn()` to `verify_password_with_lockout`
/// with the self-change route's options, so RestApiV1 never re-implements the
/// reservation section.
using PasswordVerifyFn = std::function<PasswordCheckResult(
    const std::string& username, const std::string& password, const httplib::Request& req)>;

/// State of `AuthRoutes::sso_only_local_password_gate` (#5342 Gate 7, C8):
/// may a LOCAL password be evaluated for this username right now?
enum class SsoOnlyLocalGate : std::uint8_t {
    kOpen,            ///< not in `--auth-mode=sso-only`: local passwords are live
    kBreakGlassArmed, ///< sso-only, this is the configured break-glass account AND a database
                      ///< read at most kArmSnapshotMaxAge old says it is armed
    kRefused,         ///< a DEFINITIVE answer: not the break-glass name, or the arm state was read
                      ///< and the account is not armed, or its window has ended
    kTransient,       ///< the arm state could NOT be established (a refresh in flight with an old
                      ///< cache, a failed read, an armed read that is too old). Never an admission
                      ///< on its own: every caller refuses, except the MFA step's second re-check
                      ///< under its bounded rule
};

/// Why the gate answered `kRefused`.
enum class SsoOnlyRefusedWhy : std::uint8_t { kNotBreakGlass, kDisarmed, kWindowEnded };

/// Why the gate answered `kTransient`.
enum class SsoOnlyTransientCause : std::uint8_t { kNone, kRefreshBusy, kReadFailed, kStaleRead };

/// What `AuthRoutes::sso_only_local_password_gate` returns. It has NO comparison operator and NO
/// conversion to `SsoOnlyLocalGate` on purpose (the assertion below): a caller must name the
/// states it admits, so `gate(...) != kRefused`, which would admit `kTransient`, does not compile.
struct SsoOnlyGateResult {
    SsoOnlyLocalGate state{SsoOnlyLocalGate::kRefused};
    SsoOnlyRefusedWhy why{SsoOnlyRefusedWhy::kNotBreakGlass};         ///< kRefused only
    SsoOnlyTransientCause cause{SsoOnlyTransientCause::kNone};        ///< kTransient only
    /// kBreakGlassArmed: the `armed_until` text of the arm window this answer is about.
    /// kTransient: the id of the last DEFINITIVE armed read on this server ("" when none).
    std::string arm_id;
    std::chrono::steady_clock::time_point deadline{}; ///< kBreakGlassArmed: local end of the window
    /// kBreakGlassArmed: when the database read behind this answer STARTED (the snapshot it saw is
    /// at or after this instant).
    std::chrono::steady_clock::time_point read_at{};
    /// kBreakGlassArmed from the cached (single-flight) mode: the WALL time when that same read
    /// STARTED. The MFA step's second check measures wall time from it, so a host suspend between
    /// the read and the first check is seen too. Not set by the second check's own read.
    std::chrono::system_clock::time_point read_wall_at{};
    /// The newest "not armed" time this server holds (unset when there was none): an own read
    /// records when it ENDED, a shared refresh when it STARTED, and the time never moves back
    /// (only the test seam `reset_break_glass_arm_cache_for_test` clears it).
    std::optional<std::chrono::steady_clock::time_point> last_not_armed_at;

    /// The ONE admit set for "evaluate a local password": open mode or an armed break-glass
    /// account. `kRefused` and `kTransient` are both refusals.
    [[nodiscard]] bool admits_password_evaluation() const noexcept {
        return state == SsoOnlyLocalGate::kOpen || state == SsoOnlyLocalGate::kBreakGlassArmed;
    }
};
// (Concepts, because a requires-expression outside a template is ill-formed when it fails.)
template <class A, class B>
concept SsoGateEqComparable = requires(const A& a, const B& b) { a == b; };
template <class A, class B>
concept SsoGateNeComparable = requires(const A& a, const B& b) { a != b; };
static_assert(!SsoGateEqComparable<SsoOnlyGateResult, SsoOnlyLocalGate> &&
              !SsoGateNeComparable<SsoOnlyGateResult, SsoOnlyLocalGate> &&
              !SsoGateEqComparable<SsoOnlyLocalGate, SsoOnlyGateResult> &&
              !SsoGateNeComparable<SsoOnlyLocalGate, SsoOnlyGateResult> &&
              !std::is_convertible_v<SsoOnlyGateResult, SsoOnlyLocalGate> &&
              !std::is_constructible_v<SsoOnlyLocalGate, SsoOnlyGateResult>,
              "SsoOnlyGateResult must not compare with or convert to SsoOnlyLocalGate");

/// How `AuthRoutes::sso_only_local_password_gate` obtains the break-glass arm state.
enum class SsoOnlyArmRead : std::uint8_t {
    kCachedSingleFlight, ///< the shared 1 s cache, refreshed by one request at a time
    kOwnFreshRead,       ///< this call reads the database itself: no cache, no single flight.
                         ///< ONLY the MFA step's second re-check uses it (it is reached only
                         ///< after a code was verified, so it cannot be driven by a flood)
};

/// One break-glass arm-state read, as the gate consumes it (test seam shape; production fills it
/// from `AuthDB::break_glass_status`). `ok == false` is a failed read.
struct BreakGlassArmRead {
    bool ok{true};
    bool armed{false};
    std::string armed_until;
    std::int64_t remaining_ms{0};
};

/// Whether a probe may withhold this caller's denial rows. Only an interactive cookie session
/// qualifies (local, OIDC or SAML sign-in); an API/MCP/engine token or an engine principal that
/// reaches a panel URL is anomalous and keeps the auditing behaviour, so a revoked or
/// low-tier machine credential probing the Dashboard still leaves its row (PR #5859 review).
[[nodiscard]] inline bool denial_row_may_be_withheld(const auth::Session& s) noexcept {
    if (s.is_engine())
        return false;
    return s.auth_source == "local" || s.auth_source == "oidc" || s.auth_source == "saml";
}

/// What `AuthRoutes::stream_authority` answers for a held-open stream's recheck: whether the
/// stream's credential still authenticates as the stream's principal, and, only when it does,
/// what the fleet-read gate admits for that caller right now.
///
/// `scope` is meaningful only when `credential` is `kValid` or `kValidStale`. In every other
/// case it carries a failure (`Unauthenticated` for a revoked credential, `Degraded` for an
/// unreadable store or an answer nobody interpreted), so a consumer that forgets to look at
/// `credential` first still fails closed. `scope` holds the same `VisibleSet` a request would
/// have received from `require_fleet_read` (`nullopt` unfiltered, a present set a filter, a
/// present empty set deny-all), never a `ListAuthority`.
struct StreamAuthority {
    auth::CredentialCheck credential = auth::CredentialCheck::kIndeterminate;
    std::expected<authz::VisibleSet, authz::GateFailure> scope =
        std::unexpected(authz::GateFailure::Degraded);
    /// How long ago the database confirmed a session-cookie verdict (`validate_session`); zero
    /// for a token. A cookie verdict older than `kSessionConfirmationFreshness` is `kValidStale`.
    std::chrono::milliseconds confirmation_age{0};
    /// `scope` holds a narrowed admit composed while the RBAC enforcement view was stale, so it may
    /// be narrower than a fresh answer only because of that. The watch takes it as confirmation
    /// only when it equals the attach-time scope, and otherwise does not act on it.
    bool narrowed_on_stale_view = false;
    /// Which credential answered (`stream_attach::credential_id`); empty when no session was read.
    std::string credential_id{};
    /// Engaged when a session cookie on the request could not be read, with the age of the
    /// database confirmation behind that: another credential may then be answering for it.
    std::optional<std::chrono::milliseconds> unread_cookie_age{};
};

/// Extracted auth helpers and route handlers (Phase 2 of god-object decomposition).
///
/// AuthRoutes owns the core authentication/authorization/audit primitives that
/// are used throughout the server: require_auth, require_admin, require_permission,
/// require_scoped_permission, audit_log, emit_event, etc.
///
/// ServerImpl creates an AuthRoutes instance early, then builds lightweight lambda
/// callbacks from its public methods to inject into RestApiV1, McpServer,
/// SettingsRoutes, and its own remaining route handlers.
class AuthRoutes {
public:
    AuthRoutes(Config& cfg, auth::AuthManager& auth_mgr, RbacStore* rbac_store,
               ApiTokenStore* api_token_store, AuditStore* audit_store,
               ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
               AnalyticsEventStore* analytics_store, std::shared_mutex& oidc_mu,
               std::unique_ptr<oidc::OidcProvider>& oidc_provider,
               saml::SamlProvider* saml_provider = nullptr);

    /// Size the process-wide PBKDF2 concurrency budget (server.cpp: a quarter of the httplib
    /// worker pool, floor 8, never above half the pool). Default is hardware_concurrency/4, at
    /// least 4 (the budget's own minimum).
    void set_pbkdf2_cap(int cap) { pbkdf2_budget_.set_cap(cap); }
    Pbkdf2Budget& pbkdf2_budget() { return pbkdf2_budget_; }
    /// #8307: load (or create) the known-device cookie key from the auth store. Call once, after
    /// the store is wired and before any request is served. Never fails boot: on failure no
    /// cookie is issued or honoured, with a warning and `yuzu_auth_device_key_ready` 0. Does
    /// nothing under sso-only.
    void load_device_cookie_key();
    /// Set by the pre-routing handler for the login request it is about to hand to a route:
    /// whether only the known-device bucket admitted it. Per worker thread; the route consumes it.
    static void note_device_only_admission(bool device_only);
    /// The pre-routing limiter's device key for `req`: non-empty only for POST /login and
    /// /login/mfa whose known-device cookie verifies (MAC and expiry, no database).
    [[nodiscard]] std::string device_cookie_limiter_key(const httplib::Request& req) const;
    /// #8307: the boot-time trusted-proxy posture `acquire_pbkdf2` keys its per-source and
    /// break-glass slots on (the same value the pre-routing login limiter uses; server.cpp sets
    /// both from one validated config). Default: none trusted, the key is the TCP peer.
    void set_client_key_config(client_key::TrustedProxyConfig c) { client_key_cfg_ = std::move(c); }
    /// Test seam: forget the cached break-glass arm state (a test that arms or disarms through
    /// the database wants the next gate call to read it).
    void reset_break_glass_arm_cache_for_test() {
        std::lock_guard lk(bg_arm_mu_);
        bg_arm_valid_ = false;
        bg_arm_id_.clear();
        bg_last_armed_id_.clear();
        bg_last_not_armed_at_.reset();
        bg_arm_read_failing_.store(false);
        bg_arm_last_warn_ms_.store(0);
        bg_arm_warns_emitted_.store(0);
    }
    /// Test seam: replace the ONE database read inside the gate's refresh. The hook returns the
    /// read's result (`ok == false` is a failed read) and may block. Set it before any thread
    /// calls the gate, or from the request thread itself; never set in production.
    void set_break_glass_status_hook_for_test(std::function<BreakGlassArmRead()> fn) {
        set_break_glass_status_named_hook_for_test(
            fn ? std::function<BreakGlassArmRead(const std::string&)>(
                     [f = std::move(fn)](const std::string&) { return f(); })
               : std::function<BreakGlassArmRead(const std::string&)>{});
    }
    /// Same seam, but the hook is also given the name production would query (#8632: a test pins
    /// that the shared refresh asks for the configured break-glass user, never the submitted name).
    void set_break_glass_status_named_hook_for_test(
        std::function<BreakGlassArmRead(const std::string&)> fn) {
        std::lock_guard lk(bg_arm_mu_);
        bg_arm_read_hook_for_test_ = std::move(fn);
    }
    /// Test seam: how many "arm-state read failed" warnings were actually emitted (the rest were
    /// rate-limited away).
    [[nodiscard]] int arm_read_warnings_emitted_for_test() const { return bg_arm_warns_emitted_.load(); }
    /// Test seam: run `fn` on the calling thread after the gate found its cache too old and
    /// released the cache mutex, and BEFORE it tries to take the refresh. It lets a test put
    /// another request's whole refresh inside that gap, which no ordinary scheduling can do
    /// reliably. Same rules as the read hook; never set in production.
    void set_break_glass_after_cache_miss_hook_for_test(std::function<void()> fn) {
        std::lock_guard lk(bg_arm_mu_);
        bg_arm_after_cache_miss_hook_for_test_ = std::move(fn);
    }
    /// Test seam: a hook run right after the reservation succeeds (throw from it to drive the
    /// reservation guard). Set it before any request; never set in production.
    void set_after_reserve_hook_for_test(std::function<void()> fn) {
        after_reserve_hook_for_test_ = std::move(fn);
    }
    void set_refund_hook_for_test(std::function<std::optional<AuthDBError>(int)> fn) {
        refund_hook_for_test_ = std::move(fn);
    }
    /// Test seam: freeze the clock the arm gate and the MFA step's re-checks read, at `ms` after
    /// the steady-clock epoch, and move it by hand. Atomic, so a test may advance it while request
    /// threads run. Never set in production (a negative value means the real clock). Move it
    /// FORWARD only, or call `reset_break_glass_arm_cache_for_test()` first: the "not armed" time
    /// never moves back, so a clock set behind it refuses every armed read.
    void set_arm_clock_for_test(std::int64_t ms) { arm_clock_test_ms_.store(ms); }
    void advance_arm_clock_for_test(std::int64_t ms) { arm_clock_test_ms_.fetch_add(ms); }
    /// Test seam: freeze the WALL clock the MFA step's second re-check reads (see
    /// `arm_wall_clock_now`) at `ms` after the system-clock epoch (a value of 0 or more; a
    /// negative value means the real clock), and move it by hand. Never set in production.
    void set_arm_wall_clock_for_test(std::int64_t ms) { arm_wall_clock_test_ms_.store(ms); }
    /// Moves a FROZEN wall clock; a no-op while the wall clock is the real one, so it cannot
    /// freeze it by accident.
    void advance_arm_wall_clock_for_test(std::int64_t ms) {
        auto t = arm_wall_clock_test_ms_.load();
        while (t >= 0 && !arm_wall_clock_test_ms_.compare_exchange_weak(t, t + ms)) {
        }
    }
    // -- Auth helpers (called by server.cpp to create callbacks for other modules) --

    /// Validate session cookie, Bearer token, or X-Yuzu-Token header.
    /// Returns a Session on success, or sets 401 and returns nullopt.
    std::optional<auth::Session> require_auth(const httplib::Request& req, httplib::Response& res);

    /// Resolve the authenticated session from a request without writing a response.
    /// Tries cookie, then `Authorization: Bearer`, then `X-Yuzu-Token`. Returns
    /// nullopt if none match. Use this when you need the principal name for
    /// provenance (e.g. `created_by`, audit event annotation) on a code path
    /// that has already cleared its authorization gate via require_auth or
    /// require_permission and just needs to know who's calling.
    ///
    /// One credential per request: the first resolution that succeeds in a request scope pins its
    /// credential, and a later one that lands on any other credential (of the same user or
    /// another) returns nullopt, the caller's ordinary "no session" answer
    /// (`request_credential_pin.hpp`).
    std::optional<auth::Session> resolve_session(const httplib::Request& req);

    /// For the pre-routing handler and nothing else: `resolve_session`, except that
    /// `POST /logout` carrying a session cookie that this server admitted earlier and cannot
    /// resolve now (store unreadable, signed out here with the row still stored, or ended) is
    /// let through to its handler with a placeholder that names no principal. A cookie this
    /// server never admitted is not let through; while the store cannot be read, a same-site
    /// sign-out of one is recorded (`AuthManager::record_unadmitted_sign_out`). The
    /// placeholder's empty
    /// `auth_source` reads as a cookie session, so the same-site gate still applies to it.
    /// Never call this from a route's own gate.
    std::optional<auth::Session> resolve_session_or_sign_out(const httplib::Request& req);

    /// True when the last `resolve_session` on this thread was for `req`, `req` is one the
    /// dashboard made by itself (`session_touch_for_request` answers kNone) or `POST /logout`,
    /// and its cookie's session or account could not be read. Ask straight after that call
    /// returned no session. Such a request is answered with a retryable 503: the session is not
    /// known to have ended, and a redirect to sign-in discards what the operator had typed, or
    /// reads as a completed sign-out.
    [[nodiscard]] static bool session_unreadable(const httplib::Request& req) noexcept;

    /// Re-validate the credential on a HELD-OPEN stream (MCP `GET /mcp/v1/`),
    /// against the principal that stream is bound to. Called once per heartbeat
    /// tick from the SSE pump, so a revoked credential cuts a LIVE stream — not
    /// merely future attaches (ADR-1005 Decision 15(c)).
    ///
    /// Tri-state on purpose (Decision 15(i) / chaos CH-4): an unreachable auth
    /// backend is NOT a revocation, and must not cut every stream on the fleet at
    /// the same instant — it yields kIndeterminate, which the pump rides out for a
    /// bounded grace window. Anything definitive (no credential, unknown/expired
    /// cookie, revoked/expired token, credential now bound to a DIFFERENT
    /// principal) is kRevoked and kills the stream on the spot.
    ///
    /// Credential precedence mirrors `resolve_session` (cookie → Bearer →
    /// X-Yuzu-Token) but deliberately skips its lazy elevation-reap side effect —
    /// re-validation is a read, not a request. Inside a request scope pinned to one
    /// credential (a live request, or an MCP stream recheck through
    /// `mcp::revalidate_attached`), only that credential is accepted.
    ///
    /// NOTE (accepted, documented for security review): a cookie-authenticated
    /// stream under `kCached` or `kAuthoritative` slides the session's INACTIVITY window on every
    /// tick. MCP admission refuses cookie sessions, so no MCP stream pump holds one; a
    /// synchronous workflow run does slide its caller's session. The SSE execution streams use
    /// `stream_authority`, which reads with `SessionTouch::kNone`.
    ///
    /// `mode` has no default. `kCached` is the stream pump's question (the token and engine
    /// liveness caches may answer). `kAuthoritative` is the workflow run's per-step question:
    /// the API-token row (a human, MCP or engine token alike) and an engine token's backing
    /// principal are read from Postgres, so a revoke committed on any replica before the read is
    /// seen. It costs one indexed `api_tokens` read per call, plus one `engine_principals` read
    /// for an engine token. A cookie session is adjudicated the same way in these two modes
    /// (`AuthManager::validate_session`: the durable generation, polled at most once per second,
    /// and trusted for up to 30 s while that poll is failing).
    auth::CredentialCheck revalidate_stream(const httplib::Request& req,
                                            const std::string& expected_principal,
                                            auth::CredentialReadMode mode);

    /// A held-open SSE execution stream's per-tick authority recheck (#7815): the credential
    /// verdict AND the fleet-read scope a fresh request carrying `req`'s headers would receive on
    /// `securable_type:operation`. Unlike a request it slides no idle window and writes no audit
    /// row; the gate's own log lines and counters still run. With RBAC enforcement off and a view
    /// this replica cannot refresh, a `Forbidden` reads as a Degraded scope and a narrowed admit is
    /// marked `narrowed_on_stale_view`.
    ///
    /// Always `kAuthoritative` (the token row and an engine token's backing principal are read
    /// from Postgres, never a cache). The credential walk is the one `revalidate_stream` runs
    /// (cookie, then Bearer, then X-Yuzu-Token), with two differences: a cookie session is read
    /// with `SessionTouch::kNone`, so the recheck never slides the session's idle window, and the
    /// session the walk resolved is handed to the UNCHANGED `require_fleet_read` through the
    /// file-local probe scope, so the scope is decided by the gate's own code (service scope,
    /// management groups, tag store, topology floor, JIT elevation, RBAC toggle) and cannot drift
    /// from it. The gate's response goes to a scratch object; the gate writes NO audit row, for
    /// any caller class (the stream's close row names the attach-time principal instead).
    ///
    /// `expected_principal` is the principal the stream was admitted for; a credential that now
    /// resolves to anyone else is `kRevoked`. `req` must be the stream's own copy of the original
    /// request. Never throws: an exception is reported as an unreadable store.
    [[nodiscard]] StreamAuthority stream_authority(const httplib::Request& req,
                                                   const std::string& expected_principal,
                                                   const std::string& securable_type,
                                                   const std::string& operation);

    /// `stream_authority` for several pairs on ONE credential read: one answer per target, in
    /// order, all carrying the same credential verdict and confirmation age. `stop` (empty =
    /// never) is asked before every pair but the first; a pair not read keeps a Degraded scope.
    /// A gate read that throws leaves that pair's scope Degraded and the verdict as read. Never
    /// throws except on allocating the result vector.
    [[nodiscard]] std::vector<StreamAuthority>
    stream_authorities(const httplib::Request& req, const std::string& expected_principal,
                       std::span<const stream_revalidate::ScopeTarget> targets,
                       const std::function<bool()>& stop);

    /// Calls require_auth, then checks session.role == admin.
    /// Returns true if admin; sets 403 and returns false otherwise.
    bool require_admin(const httplib::Request& req, httplib::Response& res);

    /// RBAC-aware permission check. Falls back to legacy admin/user check if RBAC is disabled.
    bool require_permission(const httplib::Request& req, httplib::Response& res,
                            const std::string& securable_type, const std::string& operation);

    /// Whether the caller holds `securable_type:operation`, for deciding what to DRAW. It runs
    /// `require_permission`'s own decision path (elevation, engine principals, MCP tier,
    /// service scope, RBAC, legacy role), so the answer cannot drift from the gate's, but it
    /// writes no response, and no `auth.permission_required` denial row for an interactive cookie
    /// session (`denial_row_may_be_withheld`): nobody attempted anything, and a page that
    /// refreshes every few seconds would otherwise fill the audit log with denials. A token or
    /// engine caller keeps its row (it is `probe_permission` with the response discarded). NEVER
    /// a gate: an action must still pass `require_permission` (or a scoped variant) on the
    /// request that performs it. (#5792 asks for this on the shared auth seam; callers that
    /// still probe with the loud gate are listed there and in #5830.)
    [[nodiscard]] bool has_permission(const httplib::Request& req,
                                      const std::string& securable_type,
                                      const std::string& operation);

    /// `require_admin`'s own decision with the `auth.admin_required` denial row withheld for an
    /// interactive cookie session (`denial_row_may_be_withheld`); a token or engine caller keeps
    /// it. For a page whose panels auto-load, where a non-administrator opening the page is not
    /// an attempt to administer anything. `res` receives the gate's 401/403. NEVER a gate for an
    /// action route, which must keep the loud `require_admin`.
    [[nodiscard]] bool probe_admin(const httplib::Request& req, httplib::Response& res);

    /// `has_permission` with the gate's own response kept: `res` receives the 401/403/503 that
    /// `require_permission` would write, so a caller can tell "denied" from "store unavailable".
    /// The denial row is withheld for an interactive cookie session only
    /// (`denial_row_may_be_withheld`); a token or engine caller keeps it. The decision is the
    /// gate's own, so a route that binds this instead of `require_permission` accepts that a
    /// refused cookie session leaves no `auth.permission_required` row. The Dashboard panels
    /// do, by decision; an action route must not.
    [[nodiscard]] bool probe_permission(const httplib::Request& req, httplib::Response& res,
                                        const std::string& securable_type,
                                        const std::string& operation);

    /// `probe_permission` with ONE difference: an answer that could not be completed is a
    /// retryable 503 (`retry_after_ms`, no `permission` field) instead of the fail-closed 403 that
    /// `require_permission` gives every route (ADR-0041). Three things count as not completed:
    /// an RBAC read that failed (store not open, circuit breaker open, pool acquire timeout, a
    /// failed role or permission query); in the ordinary RBAC branch of `require_permission_impl`,
    /// a missing grant while the stored RBAC setting, read in the same statement as the grant
    /// (`RbacStore::check_permission_confirmed`), is not on: with RBAC off an administrator holds
    /// the permission without a grant row, so the missing grant is not yet a refusal; and, when
    /// RBAC is off, a refusal for lack of the admin role where the token owner's role could not be
    /// read (`Session::role_unread`). An engine principal is not in the second case: its grant
    /// read is `engine_grant_checked`, and with the flag cached on and a stale view it reads the
    /// grant, and its refusal is definitive (an engine holds nothing with RBAC off); with the flag
    /// cached off and a stale view no grant is read and its answer is the 503.
    /// A grant that is found still admits. Same decision path otherwise (elevation, engine
    /// principals, MCP tier, service scope, RBAC, legacy floor), same `AuditProbeScope`. NOT a
    /// parallel evaluator and NOT a gate: it exists for the consumers
    /// whose correctness depends on telling "could not determine" from "definitively denied": the
    /// Forensics-tier resolver (`resolve_forensics_visible`), where a collapsed answer would
    /// silently serve a 200 with the Forensics rows missing, and the collection settings authority
    /// (`global_authority` in `software_collection_settings_routes.cpp`), which writes its own
    /// audited refusal and re-checks the write grant behind its `requested` audit row, where a
    /// collapsed answer would record an RBAC outage as a refused or withdrawn grant instead of
    /// answering 503.
    /// `probe_permission_for_read_tier` below is the third opt-in caller of the same path. A new
    /// caller needs the same justification; do not switch `require_permission` itself (about a
    /// hundred routes document the 403).
    [[nodiscard]] bool probe_permission_unavailable_aware(const httplib::Request& req,
                                                          httplib::Response& res,
                                                          const std::string& securable_type,
                                                          const std::string& operation);

    /// The answer of `probe_permission_for_read_tier`: the credential holds the pair, is refused
    /// it, or the decision could not be made (an RBAC read that failed, an enforcement state that
    /// could not be confirmed, an account role that could not be read, or the probe's own session
    /// lookup found no session; the caller answers 503).
    enum class TierProbe : std::uint8_t { kAllowed, kDenied, kUnavailable };

    /// Whether the CALLER'S CURRENT CREDENTIAL passes `securable_type:operation`, for choosing the
    /// approval read tier (`approval_read_tier.hpp`, #4654), for deciding whether the approval
    /// reads fall to OWNER ADMISSION (`approval_read_admission.hpp`, R8), and for choosing whose
    /// outbound requests a read returns (`resolve_request_read_scope`), and for nothing else. It is
    /// `probe_permission_unavailable_aware`'s decision path (`require_permission_impl` with
    /// `RbacDegradeMapping::UnavailableAs503`) with the response discarded: a 503 is `kUnavailable`,
    /// and so is a 401 (the probe's own session lookup, a second one after the route's, found no
    /// session: a SessionStore degrade, or a session or token that expired mid-request; every
    /// caller has already authenticated, so this is "could not confirm", never "lacks the
    /// permission", #4654 adb-1). A 403 (the MCP tier belt, service-scope default-deny, a
    /// definitive RBAC refusal) is `kDenied`.
    /// Because it runs the evaluator, a readonly or operator MCP token is `kDenied` for
    /// `Approval:Approve` even when its owner holds the grant.
    ///
    /// NOT a gate: never use it to admit a request or an action. The route must still pass its own
    /// gate; this only decides how much of a row a permitted reader sees, or whose rows. The one
    /// place a refusal leads to an admission is `admit_approval_read`, where a definitive
    /// `kDenied` for `Approval:Read` lets
    /// a non-empty-username, non-service-scoped, non-engine session read only its OWN tickets;
    /// `kUnavailable` never admits anyone.
    ///
    /// It writes no row for the permission decision, for EVERY credential class (cookie, API
    /// token, MCP token, engine). (The cookie lookup the gate runs can still write the row that
    /// records a lapsed elevation window.) This is a deliberate exception to the PR #5859 stance
    /// that a token or engine caller keeps its probe denial row (`denial_row_may_be_withheld`, and
    /// `probe_permission` above, which still keeps it): #4654 owner ruling R6, 2026-12-12. A tier
    /// answer is a projection choice, not an access attempt, so a refusal here is not a refused
    /// attempt and a row per list view would bury the real denials. The outbound request read
    /// scope is the same kind of answer and writes no row for it either; its read's own gate
    /// writes its denied row.
    /// An approval read is audited by the route, with the tier recorded.
    [[nodiscard]] TierProbe probe_permission_for_read_tier(const httplib::Request& req,
                                                           const std::string& securable_type,
                                                           const std::string& operation);

    /// `require_list_read` for a resource that is NOT agent-scoped (plugin configuration): the same
    /// decision (ADR-0017 admit-then-filter, elevation, engine principals, MCP tier, service
    /// scope, RBAC, legacy), except that a management-group-CONFINED admission is refused here as
    /// a denial: 403, `auth.permission_required` row, `admitted=false`. Such a grant has no
    /// per-agent filter to apply, and serving the list unfiltered would widen a device-scoped
    /// grant to fleet-wide platform configuration. The refusal is audited HERE, at the one place
    /// that knows it is a denial: `require_list_read` rightly writes nothing for an admission,
    /// so a route that refused the scope itself would leave the denial off the record. Sole gate
    /// for its route; never stack it with `require_permission` or `probe_permission` for the same
    /// securable.
    [[nodiscard]] ListReadGate require_global_list_read(const httplib::Request& req,
                                                        httplib::Response& res,
                                                        const std::string& securable_type,
                                                        const std::string& operation);

    /// `require_global_list_read` with the `auth.permission_required` denial row withheld for an
    /// interactive cookie session only (`denial_row_may_be_withheld`); a token or engine caller
    /// keeps it. For a page fragment that loads by itself and decides what to DRAW from the same
    /// list authority its REST and MCP twins use. `res` is meant to be a scratch response: a 503
    /// there is an unavailable authorization store (engine principals), any other refusal a denial.
    [[nodiscard]] ListReadGate probe_global_list_read(const httplib::Request& req,
                                                      httplib::Response& res,
                                                      const std::string& securable_type,
                                                      const std::string& operation);

    /// `has_permission`'s twin for the fleet-read gate: `require_fleet_read`'s own decision path
    /// (so the verdict and the scope cannot drift from the gate's), with its
    /// `auth.fleet_read_required` denial rows withheld. For a page that decides what to DRAW from
    /// the caller's scope. The decision is the gate's own; the row is withheld for an interactive
    /// cookie session only (`denial_row_may_be_withheld`), and a caller that uses this instead of
    /// the loud gate accepts that a refused cookie session leaves no `auth.fleet_read_required`
    /// row. Store-outage rows on this path are withheld too (the 503 and the
    /// `yuzu_server_rbac_read_degrade_total` counter remain).
    /// `res` receives the gate's 401/403/503 and is meant to be a scratch response.
    [[nodiscard]] std::expected<authz::ListAuthority, authz::GateFailure>
    probe_fleet_read(const httplib::Request& req, httplib::Response& res,
                     const std::string& securable_type, const std::string& operation);

    /// The MCP tier/approval belt (#5047) — extracted verbatim from
    /// `require_permission`'s `mcp_tier` branch so a route that has its OWN
    /// primary authorization gate (e.g. the result-set write routes' owner
    /// check) can still apply the SAME tier/approval enforcement
    /// `require_permission` gives every RBAC-gated route, without going
    /// through RBAC. Takes an already-resolved `session` (not a request to
    /// re-authenticate) — the caller has already run its own `auth_fn`/
    /// `require_auth`.
    ///
    /// A no-op (`true`) for an empty `session.mcp_tier` (not an MCP token —
    /// #4309 tracks the separate, already-accepted design question of
    /// whether a plain RBAC session/untiered token should get SOME belt
    /// here; this method does not attempt that). For a non-empty tier: denies
    /// per `mcp::tier_allows`, then — mirroring `require_permission` exactly
    /// — denies per `mcp::requires_approval` on every transport EXCEPT
    /// `/mcp/v1/` (where the C8 ticket-then-recall gate in mcp_server.cpp is
    /// the authoritative approval gate; re-denying here would break a valid
    /// recall, consume-then-deny). "Tier enforcement applies on all
    /// transports (MCP JSON-RPC and REST API) so a token cannot bypass the
    /// tier by switching endpoints" (#520) — this method IS that promise,
    /// callable from a route that isn't RBAC-gated at all.
    /// `actionable_permission` controls whether a denial's A4 body names
    /// `securable_type:operation` in the structured `.permission` field.
    /// docs/auth-architecture.md's service-scope clause 5 (MUST, CATASTROPHIC)
    /// forbids naming a `.permission` a denial would not, by itself, admit the
    /// caller with -- true on an RBAC-gated route (holding the grant WOULD
    /// admit them), false on a gate-less route like the result-set family
    /// (there is no RBAC check to admit against; `securable_type`/`operation`
    /// here are borrowed tier-bucketing labels, not a real securable).
    ///
    /// DELIBERATELY NO DEFAULT VALUE (#5047 governance fix round, mirrors
    /// `rbac_admin_predicate.hpp`'s `RbacAdminSurface` precedent for the
    /// same reason): a silent default is exactly how the ORIGINAL clause-5
    /// violation this parameter exists to prevent shipped in the first
    /// place, and a defaulted bool gives a future 9th gate-less caller a
    /// way to inherit `true` by omission with no compiler signal. Every
    /// caller, including `require_permission`'s own (which passes `true`
    /// explicitly, since its callers ARE RBAC-gated and the grant WOULD
    /// admit them), must state its intent.
    bool require_tier_policy(const httplib::Request& req, httplib::Response& res,
                             const auth::Session& session, const std::string& securable_type,
                             const std::string& operation, bool actionable_permission);

    /// The SOLE production factory for a gate-less-route `TierPolicyFn` (#5047
    /// governance fix round). Returns a callable that invokes
    /// `require_tier_policy(..., /*actionable_permission=*/false)` — every
    /// `server.cpp` wiring site (result-set REST + dashboard fragments, and the
    /// /crypto dashboard layout routes) calls this
    /// SAME function rather than each writing its own near-identical
    /// lambda, so there is exactly one place a future reviewer needs to
    /// check for clause-5 compliance, and a unit test can exercise the
    /// REAL production callable directly (see test_auth_routes.cpp) rather
    /// than a hand-rolled test double that can drift from what `server.cpp`
    /// actually wires.
    TierPolicyFn gateless_tier_policy_fn();

    /// Scoped RBAC-aware permission check for device-specific operations.
    ///
    /// This is the `== ScopedGateOutcome::Admitted` wrapper over
    /// `require_scoped_permission_outcome`, which holds the ONE body of the gate. A caller that
    /// only needs admit-or-refuse keeps this Boolean path.
    bool require_scoped_permission(const httplib::Request& req, httplib::Response& res,
                                   const std::string& securable_type, const std::string& operation,
                                   const std::string& agent_id);

    /// The ONE body of the per-device scoped gate: the same checks, statuses, bodies, audit rows
    /// and metrics as always, returning the refusal class instead of a bool. Never add a second
    /// body or a second admitting value; `require_scoped_permission` is this function compared
    /// with `ScopedGateOutcome::Admitted`. A caller that must tell "denied" from "an
    /// authorization read failed" (the Echo purge surfaces) uses this accessor and admits only on
    /// `== Admitted`.
    ///
    /// A service-scoped token clears, in order: the ITServiceOwner ceiling, the target agent's
    /// service tag, and LAST `authz::service_minter_check`, which requires the minting account to
    /// be active and to hold the pair for this agent now (403 `reason` `minter_grant_missing`,
    /// naming the permission, or `minter_account_inactive`, naming none; a failed read is a 503
    /// and `Unavailable`).
    [[nodiscard]] ScopedGateOutcome
    require_scoped_permission_outcome(const httplib::Request& req, httplib::Response& res,
                                      const std::string& securable_type,
                                      const std::string& operation, const std::string& agent_id);

    /// The ITServiceOwner CEILING over ONE (securable, operation) pair, for a caller that decides
    /// the pair itself rather than through a gate: the per-device live read, whose per-kind pair is
    /// dispatched as the MINTER (the dispatch chokepoint never sees the token's scope). A session
    /// that is not service-scoped is `Admitted` (no ceiling applies; the caller's own grants decide).
    /// Otherwise it runs `authz::service_ceiling_check`: `Admit` is `Admitted`; a definitive `Deny`
    /// is `Denied`; a failed read, or a null RBAC store, is `Unavailable` (fail CLOSED, never an
    /// admit). With `write_response` a refusal writes the response and the audit row: `Denied` a 403
    /// A4 body with `reason` `dispatch_denied` and no `.permission` (routed-concern clause 5),
    /// `Unavailable` the shared retryable 503 of `respond_ceiling_degraded`. Without it nothing is
    /// written (a pair whose refusal only omits optional data). Extend, never fork: this is the one
    /// reader of the ceiling for a pair a route dispatches.
    [[nodiscard]] ScopedGateOutcome
    service_ceiling_pair(const httplib::Request& req, httplib::Response& res,
                         const auth::Session& session, const std::string& securable_type,
                         const std::string& operation, bool write_response);

    /// The transport-layer ADR-0017 admit-then-filter list-read gate — the
    /// SOLE authorization gate for a list/fan-out route reading per-agent
    /// data under management-group confinement. Replicates the SAME
    /// session-class ladder as `require_permission` (auth → elevation →
    /// engine → MCP tier → service-scoped token → legacy/RBAC) but the
    /// ordinary-RBAC-enforced case delegates to `RbacStore::authorize_list_read`
    /// instead of `check_permission`, because `check_permission` never
    /// consults `ManagementGroupStore` — stacking the two gates (one calling
    /// the other) does NOT compose; a caller whose only grant is
    /// management-group-scoped is denied by `require_permission` before
    /// `authorize_list_read` is ever reached. This method must be the
    /// route's ONLY gate — no `perm_fn` in front of or behind it.
    ///
    /// Structurally Read-only: `operation != "Read"` is denied outright, so
    /// the MCP approval-ticket branch (`mcp::requires_approval`) never
    /// applies — approval gating exists only for destructive operations.
    ///
    /// A JIT-elevated session is admitted unfiltered WITHOUT calling
    /// `authorize_list_read` — elevation intentionally needs no underlying
    /// RBAC grant, and consulting the primitive anyway would deny a
    /// legitimately-elevated caller who holds no base grant (the regression
    /// the first #3038 fix attempt shipped).
    ///
    /// Route-class distinction from `authz::AuthRoutes::require_fleet_read`
    /// (#2298 PR 3 §3f, closes #3218): this method is the sole gate on
    /// fleet-wide ROLLUP routes — it refuses a service-scoped session
    /// outright, since a rollup has no per-service slice to narrow to.
    /// `require_fleet_read` (`authz_gates.hpp`) REPLACES `require_permission`
    /// (never pairs with it — see its own doc comment's BLOCKING note) on
    /// routes migrating toward real per-request service-scope confinement
    /// (#3290 Phase 2). They are not interchangeable.
    ///
    /// An engine principal is special-cased (RBAC-only, never legacy-open)
    /// rather than delegated to `authorize_list_read` directly:
    /// `authorize_list_read`'s legacy-open branch returns `AdmitAll` when
    /// RBAC is disabled, which would hand an engine credential fleet-wide
    /// read — forbidden by the engine default-deny model (design §4.2).
    ///
    /// CONSTRAINT for future callers: `authorize_list_read`'s legacy-open
    /// branch does not apply `authz_topology_floor.hpp`'s `kTopologyFloor`
    /// (that floor is applied only inside `require_permission`'s own legacy
    /// branch). This is moot for every caller today (GuaranteedState:Read is
    /// not a floored securable) but a FUTURE floored securable routed
    /// through `require_list_read` must re-apply the floor explicitly —
    /// do not assume this wrapper inherits it for free.
    ListReadGate require_list_read(const httplib::Request& req, httplib::Response& res,
                                   const std::string& securable_type,
                                   const std::string& operation);

    // -- Phase 0 confinement primitives (service-scope-confinement design doc
    //    §7.2/§8) — wired here; first live caller landed #3290 Phase 2
    //    (GET /api/v1/inventory/software + its MCP twin). See
    //    authz_gates.hpp for `ListAuthority`/`GateFailure`, authz_gates.cpp
    //    for bodies. RELATED BUT DISTINCT from `require_list_read` above:
    //    both compose `RbacStore::authorize_list_read`, but for different
    //    purposes (general ADR-0017 confinement vs. service-scope
    //    confinement) and with different return shapes. #3218 (this
    //    shared-name-prefix confusability) is CLOSED as of #2298 PR 3,
    //    ADR-1006 "Decision 2 — closes #3218": the two gates stay
    //    deliberately separate, not merged — see `require_list_read`'s own
    //    doc comment above ("Route-class distinction") and
    //    `docs/adr/1006-service-scope-default-deny.md` for the resolution.
    //    The rename below (authorize_* -> require_*/confine_*, fjarvis/Kimi
    //    K2.7 follow-up review) moved `require_fleet_read` into the same
    //    `require_*` family as `require_list_read` — a naming proximity
    //    that is safe only because the closed #3218 discussion already
    //    settled the two gates are not interchangeable. #3290 Phase 2
    //    closed the remaining per-caller-class gap this comment used to
    //    warn about: `require_fleet_read` now carries its own
    //    elevated/engine/mcp_tier branches (mirroring
    //    `require_list_read`'s, not `require_permission`'s — see its own
    //    doc comment) rather than calling `authorize_list_read` directly
    //    with no caller-class handling. ------------------------------------

    /// The two-axis list-read gate. Named `require_*`, not `authorize_*`
    /// (renamed post-#3216, fjarvis/Kimi K2.7 follow-up review): it is a
    /// self-sufficient authority gate that writes `res` on every failure
    /// path itself, same contract as `require_permission`/
    /// `require_scoped_permission` — a caller does not need, and must not
    /// add, a second decision on top of it. Management-group visibility (the
    /// existing ADR-0017 `RbacStore::authorize_list_read` chokepoint, reused
    /// as the subordinate primitive here, never rewritten) intersected
    /// (`authz::meet`) with service-scope visibility (a service-scoped
    /// session's `service`-tagged agents; TOP/unfiltered for a non-service
    /// session, so the result is byte-identical to `authorize_list_read`
    /// alone in that case). Per-axis fail-closed BEFORE the intersection,
    /// each axis's own infrastructure-unavailable case landing on
    /// `GateFailure::Degraded` (503, retryable): a null/not-open RBAC store
    /// on the management axis, and a null or query-failed tag store on the
    /// service axis. A read that fails INSIDE `authorize_list_read` (the
    /// global-grant, permission-group or subtree read: `read_failed`) is
    /// `GateFailure::Degraded` (503) too. Only a genuine
    /// `ListReadDecision::DenyAll` (real "no grant") lands on
    /// `GateFailure::Forbidden` (403), as does the engine-entry refusal of a
    /// service-scoped engine session (also 403, no `.permission`); an admit that
    /// would have been unrestricted for a service-scoped session is
    /// `GateFailure::InvariantViolated` (500, not retryable).
    ///
    /// SELF-SUFFICIENT for the RBAC/management-group authority decision — do
    /// NOT additionally gate the same `(securable_type, operation)` on
    /// `require_permission` before or after calling this. `require_permission`'s
    /// ordinary RBAC branch decides on `check_permission` ALONE (a global-grant
    /// check) and never consults `mgmt_group_store_` — pairing it with this gate
    /// rejects a management-group-scoped-only caller before this gate's own
    /// `authorize_list_read` call ever runs, making the `AdmitScoped` branch
    /// below permanently unreachable for exactly the confined reader ADR-0017
    /// exists to serve. Confirmed BLOCKING in code review (2026-08-17,
    /// reviewer `fjarvis`, PR #3216) — the prior text here prescribed that
    /// exact broken sequence; see `test_authz_gates.cpp`'s "documented pairing"
    /// test for the falsifier (the broken sequence denies a management-group-
    /// scoped-only caller; this gate alone, correctly, does not).
    ///
    /// Caller-class coverage (#3290 Phase 2 — this paragraph previously
    /// listed several gaps here; all are now closed, largely mirroring
    /// `require_list_read`'s ladder — but NOT identically; two deliberate
    /// divergences, both correct, are called out below rather than left for
    /// a reader to assume full interchangeability (architect, governance run
    /// 2026-08-20)): a JIT-elevated non-service session is admitted
    /// unfiltered (TOP) without consulting `authorize_list_read` at all,
    /// same rationale as `require_list_read` — the regression the first
    /// #3038 fix attempt shipped. DIVERGENCE 1: this gate's elevated branch
    /// keeps the `token_scope_service.empty()` guard, which matches
    /// `require_permission`'s elevated branch, NOT `require_list_read`'s
    /// (which has no such guard) — deliberate defense-in-depth, since
    /// `elevate_session` never runs for a service-scoped session anyway. An
    /// engine principal is resolved RBAC-only (never the legacy-open branch,
    /// which would otherwise hand it a fleet-wide read the moment RBAC is
    /// disabled) and, on a grant, gets a TOP admit — engine authority has no
    /// per-tag scoping concept, so it is never routed through the meet(mgmt,
    /// service) composition below. `mcp_tier` enforcement
    /// (`mcp::tier_allows`) denies-or-falls-through before the
    /// management-group axis, same as `require_permission`/
    /// `require_list_read`; `mcp::requires_approval` is moot here, same as
    /// `require_list_read`, because this gate is structurally Read-only
    /// (approval gating exists only for destructive operations). DIVERGENCE
    /// 2 has THREE distinct sub-cases, not one shared shape (authdb +
    /// security-guardian, governance run 2026-08-20 — two successive drafts
    /// of this paragraph each conflated a pair of these): (a) `rbac_store_ ==
    /// nullptr` — `require_permission`/`require_list_read` both short-circuit
    /// their `rbac_store_ && ...`-guarded RBAC-enforced branch and fall to
    /// their LEGACY-OPEN path (unfiltered admit) on this condition
    /// (`auth_routes.cpp` — `require_permission`'s `#1717` comment; `require_
    /// list_read`'s own `!rbac_store_` short-circuit) — this gate fails
    /// CLOSED (503) instead, a genuine, pre-existing gap from Phase 0 (#3216)
    /// this migration deliberately did not widen to match. (b) `rbac_store_`
    /// NON-NULL but `!is_open()` (degraded) — the siblings do NOT fall open
    /// here: `rbac_enforcement_in_effect()` (`rbac_store.cpp:1608`) returns
    /// `true` for a non-null-but-not-open store, routing both siblings INTO
    /// their RBAC-enforced branch, where `check_permission`/`authorize_list_
    /// read` fail on the dead handle (fail CLOSED, matching this gate's
    /// posture) — the only divergence here is STATUS-CODE GRANULARITY: the
    /// siblings that do not read `read_failed` answer a permanent-looking 403
    /// indistinguishable from "no grant", this gate and `require_list_read`
    /// the correct retryable 503. (c) a
    /// null OR not-open `mgmt_group_store_` — NEITHER sibling distinguishes
    /// null from not-open for this store the way (a)/(b) do for
    /// `rbac_store_`; both already fail CLOSED via `RbacStore::resolve_perm_
    /// groups`/`expand_visible_set`/`check_scoped_permission`'s pointer
    /// null-check (a not-open-but-non-null pointer isn't caught by that
    /// check and instead fails at the query layer — the SAME status-code-
    /// only divergence as (b), not a further split). Sub-case (c) was closed
    /// in THIS governance round (unhappy-path finding UP-1) — see the
    /// null-store branches in `authz_gates.cpp`. The RBAC-enabled requirement
    /// for service-scoped sessions
    /// remains covered (#2298 PR 3, decision 1): a disabled-RBAC
    /// service-scoped session hard-403s here too, same predicate
    /// (`rbac_enforcement_in_effect`) and same outcome as
    /// `require_permission`'s service branch, so the two gates cannot
    /// disagree on this axis. #3218 (the shared-name-prefix confusability
    /// between these two gates) stays CLOSED — see the "Phase 0 confinement
    /// primitives" comment above: the two gates remain deliberately separate
    /// types serving different route classes (rollup vs. per-agent list),
    /// and their caller-class ladders are similar in SHAPE, not identical in
    /// every branch's guard condition.
    ///
    /// #4031 UPDATE: unlike `require_list_read` (whose own doc comment above
    /// still names this as an open gap a future caller must close itself),
    /// this gate DOES now apply `authz_topology_floor.hpp`'s floor: a
    /// non-admin session is denied a floored securable
    /// (`topology_floor_applies`) whenever RBAC enforcement is not in effect,
    /// mirroring `require_permission`'s own legacy-branch floor check
    /// (same audit-reason prefix, same `yuzu_auth_topology_floor_denied_total`
    /// counter — see `authz_gates.cpp`). `RbacStore::authorize_list_read`'s
    /// own legacy-open branch has no floor concept of its own (a data-layer
    /// primitive must not depend on `Session`), so this gate's own
    /// pre-check is the only thing standing between a disabled-RBAC install
    /// and a silent full-fleet AdmitAll on a securable seeded admin-only —
    /// `Enrollment:Read` (GET /api/v1/enrollment/pending-agents) is the
    /// first floored securable ever routed through this gate.
    ///
    /// ITServiceOwner CEILING PARITY: for a service-scoped token this gate applies
    /// the SAME authority ceiling as `require_permission`/`require_scoped_permission`,
    /// through the ONE shared helper `authz::service_ceiling_check` (authz_gates.hpp),
    /// after the RBAC-enabled check and before the topology floor (branch order:
    /// elevated -> engine -> mcp_tier -> service -> RBAC -> legacy). It does NOT apply
    /// `kServiceScopeGlobalSafe`: that allow-list guards routes returning fleet-wide
    /// data UNCONFINED, while this gate's service axis always narrows to the tagged
    /// set. A DEFINITIVE ceiling deny (an explicit deny row, or the pair absent because
    /// the seeded default was revoked or never granted) is 403 `Forbidden`, and a FAILED
    /// ceiling read (`RbacStore::role_permission_allowed_checked`) is 503 `Degraded` with
    /// `retry_after_ms` 5000 and a `yuzu_server_rbac_read_degrade_total` increment: an
    /// outage is not a missing grant, so the caller is told to retry. `require_scoped_permission`
    /// answers the same way for the same failure, through the one shared private
    /// `respond_ceiling_degraded`; `require_permission` does NOT (see its own comment): the
    /// seeded-empty allow-list refuses every pair there whatever the ceiling read returns, so
    /// it answers the definitive default-deny 403 instead of a retry hint that cannot come
    /// true. Every case is fail CLOSED. No body names a `.permission`. Seeded defaults:
    /// ITServiceOwner holds every fleet-read pair this gate is called with EXCEPT
    /// `Enrollment:Read`, so a service token gets 403 on GET /api/v1/enrollment/pending-agents
    /// (documented Breaking change).
    ///
    /// MINTING ACCOUNT: for a service-scoped token, after the ceiling, the account that minted
    /// the token must be active (`authz::minter_account_state`): a deactivated or removed one is
    /// 403 `Forbidden` (`reason` `minter_account_inactive`, no `.permission`) and an unreadable
    /// one is 503 `Degraded`. Its GRANTS need no second read here: the management-group axis
    /// (`authorize_list_read`) is already decided on the minter.
    [[nodiscard]] std::expected<authz::ListAuthority, authz::GateFailure>
    require_fleet_read(const httplib::Request& req, httplib::Response& res,
                       const std::string& securable_type, const std::string& operation,
                       std::optional<auth::Session>* admitted_session = nullptr);

    /// The single-agent confinement gate: does `agent_id` carry the
    /// `service` tag matching this session's `token_scope_service`?
    /// CONFINEMENT-AXIS ONLY — this is NOT a full authority decision and
    /// does not re-check the RBAC grant a caller must independently verify
    /// for the same `(securable_type, operation)`. Named `confine_*`, not
    /// `authorize_*` (renamed post-#3216, fjarvis/Kimi K2.7 follow-up
    /// review) precisely because it is not self-sufficient the way
    /// `require_fleet_read` is — the name itself now carries the "you still
    /// need an RBAC check alongside this" constraint instead of relying on
    /// a reader finding this paragraph. Pair with
    /// `require_scoped_permission`, NOT `require_permission` — this gate is
    /// single-agent-shaped, and `require_scoped_permission` (unlike
    /// `require_permission`) correctly passes `mgmt_group_store_` to
    /// `check_scoped_permission` in the branch such a caller reaches (the
    /// RBAC-enforced default; the `engine` branch also passes it correctly
    /// but is reachable only by an `engine`-`principal_kind` session, a
    /// structurally separate default-deny caller class a management-group-
    /// scoped caller cannot be) — so such a caller is not incorrectly
    /// rejected before ever reaching this gate's own check — the exact
    /// BLOCKING defect found in
    /// `require_fleet_read`'s sibling comment (2026-08-17, reviewer
    /// `fjarvis`, PR #3216) does not apply here, but corrected proactively
    /// since the wrong function name was named for the same reason. For a
    /// NON-service session the axis is TOP (unfiltered) by definition, so
    /// this returns `true` unconditionally — it answers only "is this
    /// target inside the token's service scope," never "is this caller
    /// authorized at all." It does not read the minting account either: a production caller
    /// must pair it with `require_scoped_permission`, which does.
    ///
    /// Empty `agent_id` is a 400, never an admit — the shape
    /// `require_scoped_permission`'s service branch had before #2298 PR 3
    /// §3b closed it there (an empty `agent_id` used to skip the only
    /// comparison that could deny and fall through to `return true`); this
    /// gate was built to not repeat that degenerate shape, not to fix a bug
    /// still live in that function. Fail-closed 503 on a null or degraded
    /// tag store, matching that same function's tag-store-unavailable case.
    [[nodiscard]] bool confine_agent_target(const httplib::Request& req, httplib::Response& res,
                                            const std::string& securable_type,
                                            const std::string& operation,
                                            const std::string& agent_id);

    /// Build a synthetic session from a validated API token. Two-branch on the
    /// token's persisted `principal_kind` (design doc §6):
    ///  - "human": attribute to the creating user and re-resolve their current
    ///    role (a service-scoped token is always `user`). An eligible plain
    ///    token of an `oidc:` owner whose role is `user` is `admin` when the
    ///    owner holds the grant and a fresh group record and the token's own
    ///    durable row is live (#5182); returns `nullopt` when that row is
    ///    definitively dead. Every unanswered read leaves `user`.
    ///  - "engine": the session IS the engine principal (`auth_source =
    ///    "engine_token"`); role/authority resolve from RBAC assignments, never
    ///    `get_user_role`. Consults `engine_principal_store_` — a missing/
    ///    revoked or unreachable-store outcome returns `nullopt` (fail-closed;
    ///    no session), as does a null `engine_principal_store_` (not yet wired).
    /// `count_role_cap=false` (a stream recheck) suppresses the per-session counters.
    std::optional<auth::Session> synthesize_token_session(const ApiToken& api_token,
                                                          bool count_role_cap = true);

    /// The administrator group and issuer configured now; either is empty when not configured.
    struct OidcAdminBinding {
        std::string admin_group;
        std::string issuer;
    };
    [[nodiscard]] OidcAdminBinding current_oidc_admin_binding() const;

    /// `yuzu_auth_token_admin_authority_total{result}` and its closed label set.
    static constexpr const char* kTokenAdminMetric = "yuzu_auth_token_admin_authority_total";
    static constexpr std::array<const char*, 8> kTokenAdminResults{
        "admin",          "no_grant",      "no_group_fact",      "unavailable", "token_unavailable",
        "token_not_live", "token_changed", "lifetime_ineligible"};

    /// Inject the engine-principal auth-lookup store (nullable — a null
    /// pointer makes every engine-kind token fail closed with no session,
    /// which is the correct posture before this is wired). Setter rather than
    /// a ctor param to keep the stacked-PR wiring in server.cpp low-risk.
    void set_engine_principal_store(EnginePrincipalStore* store) {
        engine_principal_store_ = store;
    }

    /// Inject the ScimStore identity-link store (nullable: a null store simply
    /// skips the ADR-2001 §2 link/observation writes at SSO login rather than
    /// failing the login). With a store, a failed write does not fail the login
    /// but a failed read of what decides the link write refuses it. The
    /// service-token gates also read it for an SSO minter's account state; null
    /// there means SCIM is not in use (server.cpp passes null then).
    /// Setter rather than a ctor param for the same low-risk
    /// stacked-wiring reason as set_engine_principal_store.
    void set_scim_store(ScimStore* store) { scim_store_ = store; }

    /// The MCP tools that take an approval ticket for a (securable, operation) pair, for the
    /// remediation text of a supervised-tier refusal. Injected by the server (the catalogue lives
    /// in the routes library, and the core library must not call across to it). Unset, the
    /// refusal still says the operation is ticketed and does not claim to know the tool names.
    using ApprovalGatedToolsFn =
        std::function<std::vector<std::string>(std::string_view securable, std::string_view op)>;
    void set_approval_gated_tools_fn(ApprovalGatedToolsFn fn) {
        approval_gated_tools_fn_ = std::move(fn);
    }

    /// Cookie attribute string: "; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800" + optional ";
    /// Secure".
    std::string session_cookie_attrs() const;

    /// The ONE lockout-accounted password check (#5342; extracted,
    /// behaviour-preserving, from `POST /login`'s lockout-critical section so
    /// the self-service current-password proof can never drift from it).
    /// Order: `opts.pre_verify_gate` FIRST (before any slot); the PBKDF2 slot (the armed
    /// break-glass account its non-blocking per-source lane slot, no reservation; every other
    /// attempt its lane slot); then, when lockout accounting applies, the DATABASE RESERVATION
    /// (`AuthDB::reserve_password_attempt`, #8215): a locked account answers `kLocked` with no
    /// hash and no strike, a reservation error answers `kStoreUnavailable` (fail CLOSED, nothing
    /// verified); then the over-max short-circuit (`password_policy.hpp`) → `verify_password`.
    /// A wrong password has nothing more to write (it is already counted) beyond the
    /// threshold-arming attempt's `auth.lockout.applied` audit/event/metric, emitted only AFTER
    /// its verify failed. A verified password refunds the reservation (subtract the count the
    /// reserve returned, lift the lock iff under the threshold) and audits
    /// `auth.lockout.cleared` when there was a failure to clear; a transient store failure
    /// refunds exactly one. Writes NO response itself (except whatever `pre_verify_gate` writes)
    /// - every outcome's wire shape stays the caller's. No per-process lock is held or waited on.
    [[nodiscard]] PasswordCheckResult
    verify_password_with_lockout(const std::string& username, const std::string& password,
                                 const httplib::Request& req,
                                 const PasswordCheckOptions& opts = {});

    /// `verify_password_with_lockout` bound with the self-service
    /// password-change options (metric route `password_change`, the sso-only
    /// break-glass lockout exemption mirrored from `/login`, and
    /// `sso_only_local_password_gate` as the `pre_verify_gate` — so under
    /// sso-only a disarmed break-glass session can neither guess nor lock the
    /// account through this route: `kGateRejected` before any PBKDF2 or
    /// lockout write). Handed to `RestApiV1::set_password_change_deps`.
    /// Captures `this`; the caller keeps this AuthRoutes alive so it outlives
    /// route dispatch (ServerImpl owns both).
    [[nodiscard]] PasswordVerifyFn password_change_verify_fn();

    /// The ONE "may a local password be evaluated for `username`" decision
    /// under `--auth-mode=sso-only` (#5342 Gate 7, C8 — extracted from POST
    /// /login's hardened-mode gate so the self-service password change cannot
    /// drift from it). Reads the break-glass arm state from AuthDB (cached, single flight) and
    /// fails CLOSED: unlike lockout, this gate IS the credential path. A definitive "not armed"
    /// is `kRefused`; an arm state that could not be established (a failed read, no AuthDB, a
    /// refresh in flight with an old cache, an armed read that is too old) is `kTransient`, which
    /// every caller treats as a refusal except the MFA step's second re-check under its bounded
    /// rule. Writes no response and no audit row; it counts its transient answers in
    /// `yuzu_auth_break_glass_arm_gate_total{result}` and logs a failed read. Each caller keeps
    /// its own response (`/login` its generic 401 + `yuzu_auth_local_disabled_total`; the
    /// password route its 403 `sso_only_local_disabled`).
    /// #8632 Step A: in the cached mode under sso-only, EVERY call (whatever `username`) runs the
    /// shared refresh of the CONFIGURED break-glass user's arm state; another name is answered
    /// `kRefused`/`kNotBreakGlass` after it, never `kTransient`. The no-break-glass-user
    /// configuration reads nothing.
    /// With `kOwnFreshRead` the call reads the arm state itself and never answers from, or
    /// writes "armed" into, the shared cache (see `break_glass_arm_own_read`).
    [[nodiscard]] SsoOnlyGateResult
    sso_only_local_password_gate(const std::string& username,
                                 SsoOnlyArmRead read = SsoOnlyArmRead::kCachedSingleFlight);

    /// The clock the arm gate and the MFA step's re-checks read (`steady_clock`, or the frozen
    /// test clock).
    [[nodiscard]] std::chrono::steady_clock::time_point arm_clock_now() const {
        const auto t = arm_clock_test_ms_.load();
        return t < 0 ? std::chrono::steady_clock::now()
                     : std::chrono::steady_clock::time_point(std::chrono::milliseconds(t));
    }
    /// The WALL clock (`system_clock`, or the frozen test clock). It is read ONLY by the MFA step's
    /// second re-check, once when the first re-check's snapshot is taken and once after the second
    /// gate call returns, to notice that the host was suspended or stepped forward in between:
    /// `steady_clock` does not advance while the host is suspended, so every bound measured on it
    /// is blind to that. One-sided on purpose: a wall clock that moved BACKWARD changes nothing,
    /// and wall time is never used to admit, only to refuse.
    [[nodiscard]] std::chrono::system_clock::time_point arm_wall_clock_now() const {
        const auto t = arm_wall_clock_test_ms_.load();
        return t < 0 ? std::chrono::system_clock::now()
                     : std::chrono::system_clock::time_point(
                           std::chrono::duration_cast<std::chrono::system_clock::duration>(
                               std::chrono::milliseconds(t)));
    }
    /// The longest an "armed" database read is honoured, measured from the START of that read.
    /// The ONE comparison: the gate applies it to a cache hit and to its own fresh read, and the
    /// MFA step's second re-check applies it to the snapshot the first re-check took.
    static constexpr std::chrono::milliseconds kArmSnapshotMaxAge{4500};
    [[nodiscard]] static bool arm_observation_fresh(std::chrono::steady_clock::time_point read_at,
                                                    std::chrono::steady_clock::time_point now) {
        return now - read_at <= kArmSnapshotMaxAge;
    }

    /// Construct an AuditEvent from HTTP request context.
    AuditEvent make_audit_event(const httplib::Request& req, const std::string& action,
                                const std::string& result);

    /// Write an audit event to the audit store. Returns true iff the row
    /// was persisted; returns true (no-op success) when no AuditStore is
    /// configured (operator-chosen audit-off mode). Returns false on a
    /// silent persist failure (audit DB locked / disk full / corruption).
    /// SOC 2 CC6.6 evidence-emitting handlers MUST capture the return so
    /// they can surface partial-success on the response (HIGH-2 on PR #883,
    /// UP-H1 on PR W1.1). The bool is [[nodiscard]] on the AuditStore
    /// primitive but not on this wrapper — most call sites legitimately
    /// fire-and-forget.
    bool audit_log(const httplib::Request& req, const std::string& action,
                   const std::string& result, const std::string& target_type = {},
                   const std::string& target_id = {}, const std::string& detail = {});

    /// Variant that stamps `principal` + `principal_role` explicitly
    /// rather than resolving from `resolve_session(req)`. Used at the
    /// three "mint a fresh session" sites (`POST /login` no-MFA,
    /// `POST /login/mfa` TOTP/recovery success, OIDC `/auth/callback`)
    /// where the request itself carries no session cookie yet but the
    /// authenticating principal IS known to the handler. Without this,
    /// `make_audit_event` writes an empty `principal` and the SOC 2
    /// CC6.6 query "every privileged session-creation row names the
    /// principal" returns false negatives (Gate 4 consistency B3).
    ///
    /// `principal_class_override`: `make_audit_event` re-stamps the class from the
    /// resolved session's `Session::is_engine()`, so an engine principal audits as "engine"
    /// rather than the "agent" its bearer-token presentation implies. A caller that
    /// already knows the class (because it captured it while the session was live) must
    /// pass it, or its rows will disagree with the request-time rows for the same actor.
    /// Empty keeps the credential-presentation default, which is right for the
    /// pre-session login/MFA/OIDC sites.
    bool audit_log_for_principal(const httplib::Request& req, const std::string& action,
                                 const std::string& result, const std::string& principal,
                                 const std::string& principal_role,
                                 const std::string& target_type = {},
                                 const std::string& target_id = {},
                                 const std::string& detail = {},
                                 const std::string& principal_class_override = {});

    /// `audit_log_for_principal` for a SESSION the caller already resolved (#6065 PR-Q,
    /// `RestApiV1::AuditAsSessionFn`): stamps the session's username, the `principal_role`
    /// the caller passes (it captures `effective_role` once per request), and the engine
    /// class when `session.is_engine()`, so a row carries the fields
    /// `make_audit_event` would have stamped for that session without re-resolving the
    /// request (cookie first, then bearer), which can name a different actor.
    bool audit_log_for_session(const httplib::Request& req, const auth::Session& session,
                               const std::string& principal_role, const std::string& action,
                               const std::string& result, const std::string& target_type = {},
                               const std::string& target_id = {}, const std::string& detail = {});

    /// The ONE production `RestApiV1::AuditAsSessionFn` (same `std::function` type): a closure
    /// over `this` that forwards every argument, in order, to `audit_log_for_session`. A
    /// factory, like `gateless_tier_policy_fn()`, so server.cpp wires this and never a
    /// hand-rolled lambda whose eight same-typed parameters could be transposed unseen; a
    /// test drives this very closure through a real `AuditStore`. The `AuthRoutes` must
    /// outlive every call (it is owned by `ServerImpl`, as for the other `[ar = ...]` writers).
    using AuditAsSessionFn = std::function<bool(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id, const std::string& detail)>;
    [[nodiscard]] AuditAsSessionFn audit_as_session_fn();

    /// The `AuditEvent` `audit_log_for_session` would write for `session`, built WITHOUT writing it
    /// (#6079 PR 2c): the template the MFA-disable owner persists INSIDE its transaction, so the
    /// outcome row carries exactly the identity fields a session-bound row carries (principal, the
    /// role the caller captured, the engine class, source IP, user agent, session correlator,
    /// target). One builder, `make_audit_event_for_principal`, shared with `audit_log_for_session`.
    /// A factory like `audit_as_session_fn()` so server.cpp wires this and never a hand-rolled
    /// lambda. The `AuthRoutes` must outlive every call.
    using AuditEventForSessionFn = std::function<AuditEvent(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id)>;
    [[nodiscard]] AuditEventForSessionFn audit_event_for_session_fn();

    /// The `AuditEvent` `audit_log_for_principal` would write, built WITHOUT
    /// writing it (#5342 Gate 8): the identity/request fields (principal,
    /// role, class, source IP, user agent, session correlator, target) for a
    /// caller that persists the row INSIDE its own transaction via
    /// `AuditStore::log_in_txn` — the credential-change owner. ONE builder for
    /// both, so an in-transaction row and an ordinary row for the same actor
    /// can never disagree. Works in audit-off mode too (no store needed).
    [[nodiscard]] AuditEvent make_audit_event_for_principal(
        const httplib::Request& req, const std::string& action, const std::string& result,
        const std::string& principal, const std::string& principal_role,
        const std::string& target_type = {}, const std::string& target_id = {},
        const std::string& detail = {}, const std::string& principal_class_override = {}) const;

    /// guardian-confinement-2298 PR3 §3e — server.cpp's shared deny gate for
    /// routes that reach agent/fleet/execution data via `require_auth`
    /// alone, with no `require_permission`/`require_scoped_permission` call
    /// at all (so the §3a flip never runs for them). Same
    /// resolve-then-check-`token_scope_service`-then-403+audit shape and
    /// throw-safety ordering (403 written before the audit call) as the
    /// per-file `deny_service_scoped_*` family in guardian_routes.cpp /
    /// dex_routes.cpp / deployment_routes.cpp / preflight_routes.cpp / etc.
    /// — server.cpp gets its own copy here (rather than a free function)
    /// because it already holds `auth_routes_` and delegates every other
    /// auth primitive through it. Returns true iff the caller must return
    /// immediately (either a written 401/redirect from `require_auth`, or
    /// the 403 deny itself); false means the session is present and is not
    /// service-scoped, so the caller proceeds. Deliberately does NOT touch
    /// the §3a `yuzu_auth_service_scope_default_denied_total` metric — that
    /// metric counts `require_permission`'s own default-deny branch, and
    /// these routes never call it; counting them there would misrepresent
    /// what "default denied at the flip" means.
    ///
    /// `permission` defaults EMPTY, not a securable pair — every route this
    /// gate covers is a blanket deny with no RBAC grant that would admit a
    /// service-scoped token (that's the whole point of §3e). A4's
    /// `permission` field names "the missing grant" for a caller to
    /// self-remediate; naming one that doesn't exist would be a false claim
    /// (the A4 builder omits the field entirely when this is empty — see
    /// `A4ErrorOpts::permission`'s doc comment). Pass a real securable pair
    /// explicitly only if a future caller of this gate genuinely has one.
    [[nodiscard]] bool deny_service_scoped_session(const httplib::Request& req,
                                                   httplib::Response& res,
                                                   const std::string& action,
                                                   const std::string& message,
                                                   const std::string& target_type = {},
                                                   const std::string& target_id = {},
                                                   const std::string& permission = {});

    /// #3289 — the legacy dashboard tag-mutation family's guard against the
    /// tag-write TOCTOU `require_scoped_permission`'s service branch has on
    /// its own: that branch authorizes a mutation of tag `key` using the
    /// PRE-WRITE value of that same tag (`agent's service tag == token's
    /// scope`), so a service-scoped token can rewrite/delete its own
    /// cohort's `service` tag and move an agent out of (or a different
    /// agent into) its own confinement. Call this BEFORE
    /// `require_scoped_permission("Tag", "Write"|"Delete", agent_id)`, right
    /// after the key is parsed/normalized. Value-blind by design (see
    /// `authz::service_scope_may_mutate_tag_key`) — this deny does not
    /// become a membership oracle: it is identical whether `agent_id` is in
    /// or out of the token's scope, unlike `require_scoped_permission`'s own
    /// mismatch deny (`auth_routes.cpp:1084-1087`), which still discloses
    /// membership for non-service keys — that disclosure is pre-existing and
    /// out of this guard's scope. Returns true iff the caller must return
    /// immediately; false means either the session is not service-scoped or
    /// `key` is not the service tag, so the caller proceeds to its normal
    /// gate. No `.permission` in the A4 body — no grant admits a
    /// service-scoped session past this rule (routed-concern clause 5).
    [[nodiscard]] bool deny_service_scoped_service_tag_mutation(const httplib::Request& req,
                                                                 httplib::Response& res,
                                                                 const std::string& action,
                                                                 const std::string& agent_id,
                                                                 const std::string& key);

    /// Emit an analytics event with HTTP request context. `known` names the principal when the
    /// request can no longer be resolved (sign-out).
    void emit_event(const std::string& event_type, const httplib::Request& req,
                    const nlohmann::json& attrs = {}, const nlohmann::json& payload_data = {},
                    Severity sev = Severity::kInfo, const auth::Session* known = nullptr);

    /// #5342 Gate 8 (F4): the ONE refusal evidence for an MFA enrolment write
    /// that found the account's credential changed (`AuthDBError::
    /// CredentialChanged`) on the login-enforcement path — the bootstrap init in
    /// `POST /login` and the confirm in `POST /login/mfa/enroll`. Writes the
    /// `mfa.enroll.failed` / `error` / `credential_changed` audit row and the
    /// matching `mfa.enroll.failed` event (reason `credential_changed`). The
    /// caller answers the uniform 401 itself and reveals nothing.
    void record_enroll_credential_changed(const httplib::Request& req,
                                          const std::string& username, auth::Role role);

    // -- Route registration ---------------------------------------------------

    /// Register auth-related routes: GET/POST /login, POST /login/mfa,
    /// POST /logout, GET /auth/oidc/start, GET /auth/callback.
    ///
    /// Production callers use this overload; it constructs an
    /// `HttplibRouteSink` over `svr` and delegates to the sink-based
    /// overload below. Same handlers, same lambdas, same behaviour.
    void register_routes(httplib::Server& svr);

    /// Sink-based overload — used by tests to register routes against an
    /// in-process `TestRouteSink` and dispatch synthesized requests
    /// directly, avoiding `httplib::Server`'s TSan-hostile acceptor
    /// thread (#438). Matches the pattern already in use by
    /// `SettingsRoutes::register_routes`.
    void register_routes(class HttpRouteSink& sink);

    // -- Static utilities (also used by server.cpp pre-routing handler) --------

    /// Extract the yuzu_session cookie value from a request.
    static std::string extract_session_cookie(const httplib::Request& req);

    /// URL-decode a percent-encoded string.
    static std::string url_decode(const std::string& s);

    /// Extract a form-urlencoded value by key from a POST body.
    static std::string extract_form_value(const std::string& body, const std::string& key);

private:
    /// Revokes the API tokens and sessions of the SSO principal signing in, through
    /// `revoke_deprovision_credentials`, before its orphaned identity link is repointed at a
    /// re-provisioned SCIM resource. Writes the `auth.sso.relink_revoke` audit row. False (a
    /// leg did not persist, or there is no usable token store) means the caller refuses the
    /// sign-in: no session is minted and the link is not written. Call BEFORE the session is
    /// minted.
    [[nodiscard]] bool revoke_before_relink(const httplib::Request& req,
                                            const std::string& principal);
    /// What a session cookie counts for when its store read could not be completed.
    enum class UnreadableCookie { kRevokes, kIndeterminate };

    /// The ONE copy of the stream credential walk (cookie, Bearer, X-Yuzu-Token, in
    /// `resolve_session`'s precedence). `revalidate_stream` calls it with `kSlide` and no out
    /// parameter, which is its behaviour from before #7815; `stream_authority` calls it with
    /// `kNone`, `UnreadableCookie::kIndeterminate` (so a store outage rides the stream's grace
    /// instead of reading as a revocation) and `resolved`. When `resolved` is non-null and the
    /// verdict is `kValid` or `kValidStale`, `*resolved` is the session the credential
    /// authenticates as. If a valid API token cannot be turned into a session (an engine principal
    /// that went away between the two reads), the verdict is `kIndeterminate`: a fresh request
    /// would be refused, but the refusal is not evidence from a definitive read, so it rides the
    /// stream's bounded grace.
    ///
    /// `confirmation_age`, when non-null, receives the age of the database confirmation behind a
    /// cookie verdict, and a cookie older than `kSessionConfirmationFreshness` is reported as
    /// `kValidStale`. When null (`revalidate_stream`) such a cookie stays `kValid`.
    [[nodiscard]] auth::CredentialCheck stream_credential_core(
        const httplib::Request& req, const std::string& expected_principal,
        auth::CredentialReadMode mode, auth::SessionTouch touch, UnreadableCookie unreadable_cookie,
        std::optional<auth::Session>* resolved, std::chrono::milliseconds* confirmation_age,
        std::optional<std::chrono::milliseconds>* unread_cookie_age = nullptr);

    /// `require_fleet_read` for a stream recheck: the gate runs unchanged against `session`,
    /// which it receives through the probe scope instead of resolving `req` itself, and every
    /// audit row it would write is withheld. The ONLY function that sets the scope's
    /// stream-recheck marker; `stream_authority` is its only caller. NEVER reachable from a
    /// request path, and not a gate: no route may answer a caller from it.
    [[nodiscard]] std::expected<authz::ListAuthority, authz::GateFailure>
    fleet_read_for_stream_recheck(const httplib::Request& req, httplib::Response& res,
                                  const auth::Session& session, const std::string& securable_type,
                                  const std::string& operation);

    /// The credential walk behind `resolve_session`, before the request credential pin is applied.
    /// Only `resolve_session` calls it, so no return path can skip the pin.
    std::optional<auth::Session> resolve_session_unbound(const httplib::Request& req);

    /// SHA-256 hex of the `yuzu_session` cookie when the request carries one; empty
    /// when it does not, so cookie-less rows never share the digest of "". Hashed
    /// whether or not the cookie authenticated the request (`resolve_session` falls
    /// through to Bearer / X-Yuzu-Token). A digest failure logs at debug and yields
    /// empty. The value equals the session store key (`AuthManager::hash_token` is
    /// `sha256_hex` today); if that ever changes, route this helper through `hash_token`.
    static std::string session_correlator(const httplib::Request& req);

    /// The gates `synthesize_token_session` applies AFTER the api_tokens row itself
    /// validates: the `principal_kind` allowlist, and — for an engine token — that the
    /// backing engine principal is still Active. `revalidate_stream` must apply them
    /// too, or a deleted/revoked engine principal keeps its live stream while every
    /// fresh request it makes is refused. Returns kIndeterminate (never kRevoked) when
    /// the engine store cannot answer, so a store blip defers rather than mass-kills.
    ///
    /// PRIVATE ON PURPOSE (#2367). This is the ONLY site that reads the engine
    /// principal through `EnginePrincipalStore::get_for_auth_revalidate`, i.e. the
    /// 15 s cached path. That is sound here and only here, because the stream
    /// revalidation this serves already tolerates staleness of the same order by
    /// design (on StoreUnreachable the pump rides out a ~60 s grace window,
    /// Decision 15(i)/CH-4). A FRESH authorization decision tolerates none, so
    /// widening access to this method would silently hand a caller a cached
    /// answer to a question that must be asked of Postgres every time. If you
    /// need the engine-principal gate somewhere new, call
    /// `EnginePrincipalStore::get_for_auth` directly — do not make this public.
    ///
    /// Under `kAuthoritative` it does exactly that: `get_for_auth`, the uncached chokepoint, so
    /// the 15 s cache is bypassed and the answer is never `kValidStale`.
    [[nodiscard]] auth::CredentialCheck engine_credential_state(const ApiToken& token,
                                                                auth::CredentialReadMode mode) const;

    Config& cfg_;
    auth::AuthManager& auth_mgr_;
    RbacStore* rbac_store_;
    ApiTokenStore* api_token_store_;
    // Nullable — see set_engine_principal_store(). Non-owning; lifetime is
    // guaranteed by ServerImpl (T8 wiring), which outlives AuthRoutes.
    EnginePrincipalStore* engine_principal_store_{nullptr};
    // Nullable: see set_scim_store(). Non-owning. ServerImpl::stop() destroys the store while
    // this object is still alive. That is safe because the reads in auth_routes.cpp run on request
    // paths and the web listener is joined before the store is destroyed. Teardown must not set
    // this to null: null means SCIM is not in use and reads an SSO minter as active. Used at the
    // OIDC and SAML login sites (ADR-2001) to form an identity link and record the login
    // observation (a failed write is fail-OPEN; a failed read of what decides the link write
    // refuses the sign-in) and to deny a deprovisioned identity, and by the service-token
    // gates to judge an SSO minter's account (fail CLOSED).
    ScimStore* scim_store_{nullptr};
    ApprovalGatedToolsFn approval_gated_tools_fn_;
    AuditStore* audit_store_;
    ManagementGroupStore* mgmt_group_store_;
    TagStore* tag_store_;
    AnalyticsEventStore* analytics_store_;
    std::shared_mutex& oidc_mu_;
    std::unique_ptr<oidc::OidcProvider>& oidc_provider_;
    // Non-owning pointer — lifetime is guaranteed by ServerImpl which holds the
    // unique_ptr<SamlProvider> and outlives AuthRoutes. No mutex needed: the
    // provider is constructed once at startup (xmlsec global init is not thread-safe;
    // the startup phase is single-threaded) and never mutated afterward.
    saml::SamlProvider* saml_provider_{nullptr};

    /// Pending MFA challenge issued after a successful password verify on
    /// /login when the user has TOTP enrolled. Keyed by an opaque random
    /// `mfa_pending_token` returned to the browser; resolved by the
    /// matching POST /login/mfa request. Expires after
    /// `cfg.mfa_login_pending_secs`; entries are reaped lazily on every
    /// access. SOC 2 CC6.6 — see docs/auth-mfa-design.md.
    ///
    /// `attempts` caps online TOTP guessing per challenge to
    /// `kMfaMaxAttemptsPerPending` (default 5). Once exceeded the entry
    /// is erased and the operator must restart with a fresh password
    /// submission. Closes Gate 2 H1 + unhappy-path UP-11 (rate-limit
    /// gap → CPU DoS via PBKDF2 amplification).
    /// Discriminates the two pending-token flavours that share the
    /// `mfa_pending_` map (PR3). An enum rather than a bool so a third kind
    /// (e.g. a future password-reset or WebAuthn challenge) is an additive
    /// variant rather than a second bool — and so the cross-endpoint guards
    /// read as `kind != PendingKind::enrollment` (self-documenting).
    enum class PendingKind {
        /// Login challenge for an already-enrolled user, resolved by
        /// POST /login/mfa (verify a TOTP/recovery code vs the live secret).
        login_challenge,
        /// Enrollment challenge issued when `mfa_enforcement` blocks an
        /// un-enrolled login, resolved by POST /login/mfa/enroll (confirm the
        /// provisional secret's first code, then mint the session).
        enrollment,
    };

    struct MfaPending {
        std::string username;
        auth::Role role{auth::Role::user};
        /// #5342 Gate 7 (B4): the stored hash the step-1 password was verified
        /// against (`PasswordCheckResult::verified_hash_hex`). Handed to
        /// `create_local_session` at step 2, whose post-mint recheck denies if
        /// the stored hash has since changed — so a pending login proven with
        /// the OLD password cannot be completed after an admin reset or a
        /// self-change. Credential material: never logged or serialised.
        std::string hash_hex;
        std::chrono::steady_clock::time_point expires_at{};
        int attempts{0};
        /// Default is a login challenge. Each endpoint rejects the other's
        /// kind, so an enrollment token can't be replayed at the
        /// login-challenge endpoint or vice versa.
        PendingKind kind{PendingKind::login_challenge};
        /// The step-1 password was the ARMED break-glass account's. Step 2 re-checks the arm
        /// state before it mints (a disarm or the end of the arm window inside the pending-token
        /// life ends the login: the arm window authorises the sign-in, not just the password
        /// step).
        bool break_glass{false};
    };
    static constexpr int kMfaMaxAttemptsPerPending = 5;
    /// Hard cap on the in-memory pending-token map. `reap_mfa_pending_locked`
    /// is an O(n) scan held under `mfa_pending_mu_`, so an unbounded map
    /// turns a distributed /login flood (many IPs, each bypassing the per-IP
    /// login rate-limiter) into an O(n²) lock-contention / CPU DoS that
    /// serialises all logins (Hermes adversarial H-2). At the cap, new
    /// challenges are load-shed with a 503 rather than growing the map.
    /// 50k entries × ~120 s TTL tolerates a very large legitimate burst.
    static constexpr std::size_t kMaxPendingTokens = 50'000;

public:
    /// Lower the pending-token cap for tests (the production default 50k is
    /// impractical to fill in a unit test). Test-only seam — governance
    /// qe-B: the load-shed branch must be exercised.
    void set_mfa_pending_cap_for_test(std::size_t cap) { mfa_pending_cap_ = cap; }

    /// Test hook: push the pending MFA challenge `pending_token`'s steady
    /// `expires_at` backward by `elapsed`, so the TTL reaper
    /// (`reap_mfa_pending_locked`) sees it as lapsed after `elapsed` more time
    /// without sleeping. The map is keyed by the raw pending token. A no-op for an
    /// unknown token. Production code MUST NOT call this — no caller in
    /// `server/core/src/**` references it.
    void expire_mfa_pending_for_test(const std::string& pending_token,
                                     std::chrono::milliseconds elapsed);
    /// Test seam: how many pending MFA tokens are held right now, with NO reap first (a lookup
    /// reaps expired entries before it uses the map, so only this shows an expired entry that
    /// was put back).
    std::size_t mfa_pending_count_for_test() {
        std::lock_guard lock(mfa_pending_mu_);
        return mfa_pending_.size();
    }

    /// Override the service-scope global-safe allow-list for a test
    /// (`kServiceScopeGlobalSafe` is seeded EMPTY in production, #2298 PR 3 —
    /// see `service_scope_policy.hpp` — so `require_permission`'s
    /// "cleared the allow-list -> admit" wiring has no real-table path to
    /// exercise otherwise). `std::nullopt` reverts to the real, empty,
    /// production table. Test-only seam, same shape as
    /// `set_mfa_pending_cap_for_test` above.
    ///
    /// `PermPair` holds `string_view` fields, stored by value here — a
    /// caller MUST construct entries from string literals or otherwise
    /// program-lifetime storage (every current call site does). A
    /// `std::string` temporary would dangle the moment the constructing
    /// expression ends (PR review, fjarvis — checked no current call site
    /// does this, but the risk is real for a future one).
    void set_service_scope_global_safe_override_for_test(
        std::optional<std::vector<authz::PermPair>> table) {
        service_scope_global_safe_override_for_test_ = std::move(table);
    }

    /// Run `fn` in `/auth/callback` right after the FIRST provider-replaced check passes and
    /// before any group, role or session work, so a test can land a Settings-save swap exactly
    /// in the span the SECOND check (made after the session is minted) exists to cover. Test-only
    /// seam, same shape as `set_mfa_pending_cap_for_test`; never set in production.
    void set_after_first_provider_check_for_test(std::function<void()> fn) {
        after_first_provider_check_for_test_ = std::move(fn);
    }

    /// Run `before` / `after` on either side of the fleet-read gate inside `stream_authority`,
    /// between its two stale-view samples, so a test can change the view in that span.
    /// Test-only seam, same shape as `set_after_first_provider_check_for_test`; never set in
    /// production.
    void set_recheck_gate_hooks_for_test(std::function<void()> before,
                                         std::function<void()> after) {
        before_recheck_gate_for_test_ = std::move(before);
        after_recheck_gate_for_test_ = std::move(after);
    }

    /// Run `fn` each time a stream recheck has read its credential. Test-only seam; never set in
    /// production.
    void set_after_stream_credential_read_for_test(std::function<void()> fn) {
        after_stream_credential_read_for_test_ = std::move(fn);
    }

    /// Run `fn(route, proof)` on each MFA route between the verifier's return and the session
    /// mint or stamp it feeds (`/login/mfa` for a TOTP and for a recovery code,
    /// `/login/mfa/enroll`, `/login/mfa/stepup`; #6079). `proof` is exactly what the verifier
    /// produced and the mint or stamp is about to carry, so a test can assert the stored instant
    /// equals it (never the write's `now()`) and can rotate the factor in this span to prove the
    /// post-mint and post-stamp generation recheck refuses it. No lock is held when it runs.
    /// Test-only seam, same shape as `set_after_first_provider_check_for_test`; never set in
    /// production.
    void set_mfa_verify_barrier_for_test(
        std::function<void(std::string_view route, const yuzu::server::LocalMfaProof& proof)> fn) {
        mfa_verify_barrier_for_test_ = std::move(fn);
    }

    /// The DURABLE MFA proof of the session that authenticated `req`, for a binding decision
    /// (#6079): `auth_mgr_.read_durable_mfa_proof` over the request's `yuzu_session` cookie and
    /// `session.username`, so the credential read is the one that resolved the session. Only a
    /// LOCAL cookie session carries a stored proof; any other principal (api_token, mcp_token,
    /// engine, OIDC, SAML) answers `kAbsent` and never reaches the store. A degraded read or an
    /// unobserved rebind guard is `kUnavailable` (fail closed, never "no proof"). Read-only.
    /// The one extraction site every gate shares: do not read the cookie anywhere else for this.
    [[nodiscard]] auth::DurableMfaProof durable_mfa_proof_for(const httplib::Request& req,
                                                              const auth::Session& session) const;

private:
    /// How `require_permission_impl` answers an RBAC read that could not be completed.
    enum class RbacDegradeMapping : std::uint8_t {
        DenyAs403,       ///< ADR-0041 default: fail closed with the 403 every route documents
        UnavailableAs503 ///< opt-in (`probe_permission_unavailable_aware`, and
                         ///< `probe_permission_for_read_tier`): retryable 503
    };

    /// The body of `require_permission`. `degrade` only changes the answer for a read that could
    /// not be completed: a failed RBAC read (the engine branch and the ordinary RBAC branch), a
    /// "no grant" read that `check_permission_confirmed` cannot confirm (the ordinary RBAC branch
    /// only), and a refusal of an account whose role could not be read (the legacy fallback). The
    /// service-scoped branch and every definitive outcome are identical in both modes.
    bool require_permission_impl(const httplib::Request& req, httplib::Response& res,
                                 const std::string& securable_type, const std::string& operation,
                                 RbacDegradeMapping degrade);

    /// Write the audit row and the retryable 503 for an unavailable RBAC read (opt-in mode only).
    void respond_rbac_unavailable(const httplib::Request& req, httplib::Response& res,
                                  const std::string& securable_type, const std::string& operation,
                                  const char* who);

    std::function<void()> after_first_provider_check_for_test_;
    std::function<void()> before_recheck_gate_for_test_;
    std::function<void()> after_recheck_gate_for_test_;
    std::function<void()> after_stream_credential_read_for_test_;
    /// The scope half of `stream_authorities`: the fleet-read gate on one pair, with the
    /// stale-view samples around it. Writes `out.scope` and `out.narrowed_on_stale_view`.
    void read_stream_scope(const httplib::Request& req, const auth::Session& session,
                           const stream_revalidate::ScopeTarget& target, StreamAuthority& out);
    std::function<void(std::string_view, const yuzu::server::LocalMfaProof&)>
        mfa_verify_barrier_for_test_;

    /// Whether `(securable_type, operation)` clears the service-scope
    /// default-deny gate: the test override if one is set, else the real
    /// `authz::kServiceScopeGlobalSafe` table via
    /// `authz::service_scope_global_safe`. Shared by `require_permission`'s
    /// service branch and its engine-branch belt-and-braces so both consult
    /// the identical decision.
    [[nodiscard]] bool service_scope_admits(std::string_view securable_type,
                                            std::string_view operation) const;

    /// The response for a Degraded ITServiceOwner ceiling read (a failed read of the
    /// role's permission rows, not a missing grant): bumps
    /// `yuzu_server_rbac_read_degrade_total{reason=ceiling.degrade_reason}`, then
    /// `respond_authority_degraded` with the ceiling message and no audit target.
    /// `audit_detail` must NOT claim the role lacks the permission.
    /// Called by `require_fleet_read` and `require_scoped_permission`, and by
    /// `require_permission` only as the dormant guard where its allow-list would admit
    /// (extend, never fork); each caller still refuses the request itself.
    void respond_ceiling_degraded(const httplib::Request& req, httplib::Response& res,
                                  const std::string& audit_action,
                                  const std::string& audit_detail,
                                  const authz::CeilingResult& ceiling);

    /// THE one emission for a failed service-token authority read (ceiling or minting
    /// account): one `denied` audit row and a 503 with `retry_after_ms` 5000, `message` as the
    /// body text and no `.permission`. Writes no metric. Extend, never fork.
    void respond_authority_degraded(const httplib::Request& req, httplib::Response& res,
                                    const std::string& audit_action, const std::string& target_type,
                                    const std::string& target_id, const std::string& audit_detail,
                                    const std::string& message);

    /// THE one response for a refusing `authz::MinterResult`, shared by the per-device gate,
    /// the fleet-read gate and `require_permission`'s allow-list branch: counts
    /// `yuzu_auth_service_token_minter_refused_total{reason}`, writes one audit row (a fixed
    /// text per verdict, no username and no scope value; the refused token's id and the
    /// permission are appended) and answers 403, or 503 through
    /// `respond_authority_degraded` for `Degraded`. The caller passes a refusing verdict and
    /// still refuses the request itself. `token_id` is the refused token's display id
    /// (`Session::api_token_id`); it and the permission pair go on the audit row, so a refusal
    /// names the token and what was refused whatever the verdict.
    void refuse_service_minter(const httplib::Request& req, httplib::Response& res,
                               const std::string& audit_action, const std::string& target_type,
                               const std::string& target_id, const std::string& perm,
                               const authz::MinterResult& minter, authz::MinterRefusalForm form,
                               const std::string& token_id);

    /// The ONE response when a list gate would hand a service-scoped session UNRESTRICTED
    /// authority (a corrupted service-scoped engine row; minting refuses it). Shared by
    /// `require_fleet_read` and `require_list_read`: counts
    /// `yuzu_server_authz_service_scope_unrestricted_refused_total{gate,site}`, logs, writes one
    /// audit row (the gate's own action, FIXED text) and answers `kEngineEntry` 403 /
    /// `kPostcondition` 500, never naming a `.permission` (clause 5). Extend, never fork.
    void refuse_service_scoped_unrestricted(const httplib::Request& req, httplib::Response& res,
                                            const auth::Session& session, const std::string& perm,
                                            authz::UnrestrictedRefusalGate gate,
                                            authz::UnrestrictedRefusalSite site);

    /// `require_fleet_read`'s one admit point: the only place a `ListAuthority` is minted.
    [[nodiscard]] std::expected<authz::ListAuthority, authz::GateFailure>
    admit_fleet_read(const httplib::Request& req, httplib::Response& res,
                     const auth::Session& session, const std::string& perm,
                     authz::VisibleSet scope);

    /// `require_list_read`'s body. `require_list_read` is the ONLY caller (it applies the
    /// service-scope postcondition to whatever this admits); never call this directly.
    ListReadGate require_list_read_unchecked(const httplib::Request& req, httplib::Response& res,
                                             const std::string& securable_type,
                                             const std::string& operation);

    std::optional<std::vector<authz::PermPair>> service_scope_global_safe_override_for_test_;

    std::size_t mfa_pending_cap_{kMaxPendingTokens};
    mutable std::mutex mfa_pending_mu_;
    std::unordered_map<std::string, MfaPending> mfa_pending_;

    /// Drop every pending row whose deadline has passed. Called under
    /// `mfa_pending_mu_` from each insert/lookup; constant-time on an
    /// empty map and bounded by the configured rate limit.
    void reap_mfa_pending_locked();

    // ── Password attempt reservation (#8215) ──────────────────────────────
    //
    // There is NO per-process lock in the login path. The check-then-act lockout race (a
    // synchronized burst for ONE username all passing a stale pre-check) is closed in the
    // database: `AuthDB::reserve_password_attempt` counts the attempt under the account's row
    // lock BEFORE the hash runs, per source address and per account (#10879), across replicas.
    // The only waits left are the non-blocking PBKDF2 lane slots and one bounded
    // row-lock wait (`AuthDB`'s lock_timeout, mapped to a 503). The per-source lane budgets are
    // still per process.
    /// The break-glass arm state, cached (single flight, fail closed, a local monotonic arm
    /// deadline from the database clock) so the sso-only gate that runs before every slot never
    /// parks workers on a slow database read.
    static constexpr std::chrono::milliseconds kBreakGlassArmCacheTtl{1000};
    std::mutex bg_arm_mu_;
    bool bg_arm_valid_{false};
    bool bg_arm_armed_{false};
    std::chrono::steady_clock::time_point bg_arm_at_{};
    std::chrono::steady_clock::time_point bg_arm_deadline_{}; ///< local monotonic end of the arm window
    std::chrono::steady_clock::time_point bg_arm_started_{};  ///< when the cached read STARTED
    std::chrono::system_clock::time_point bg_arm_started_wall_{}; ///< the same instant on the wall clock
    std::string bg_arm_id_;                                    ///< `armed_until` of the cached read
    /// Kept across failed reads and across not-armed reads: the id of the last definitive armed
    /// read, and the newest "not armed" time (an own read's end, a shared refresh's start; it
    /// never moves back).
    std::string bg_last_armed_id_;
    std::optional<std::chrono::steady_clock::time_point> bg_last_not_armed_at_;
    std::atomic<bool> bg_arm_refreshing_{false};
    std::function<BreakGlassArmRead(const std::string&)> bg_arm_read_hook_for_test_; ///< guarded by bg_arm_mu_
    /// Rate limit of the "arm-state read failed" warning (every sso-only /login can now drive it):
    /// one line when reads start failing, then at most one per kArmReadWarnInterval while they keep
    /// failing; a successful read re-arms it. The warning text is a constant (no caller data).
    static constexpr std::chrono::seconds kArmReadWarnInterval{10};
    std::atomic<bool> bg_arm_read_failing_{false};
    std::atomic<std::int64_t> bg_arm_last_warn_ms_{0};
    std::atomic<int> bg_arm_warns_emitted_{0};
    /// Record one arm-state read outcome and log the (constant) warning when it is due.
    void note_arm_read_outcome(bool ok);
    /// The MFA step's second re-check: one bounded read of the arm state by THIS request.
    [[nodiscard]] SsoOnlyGateResult break_glass_arm_own_read(const std::string& username);
    /// The shared (cached, single-flight) arm-state refresh for the CONFIGURED break-glass user.
    /// Run by every sso-only gate call whatever name was submitted (#8632 Step A); the gate
    /// discards its answer for any other name.
    [[nodiscard]] SsoOnlyGateResult break_glass_arm_shared_gate();
    void count_arm_gate(const char* result);
    std::function<void()> bg_arm_after_cache_miss_hook_for_test_;  ///< guarded by bg_arm_mu_
    /// Test seam: runs right after a successful reservation, inside `verify_password_with_lockout`
    /// (a throw here exercises the reservation guard). Never set in production.
    std::function<void()> after_reserve_hook_for_test_;
    /// Test seam: runs before each refund attempt (0 = first, 1 = the success branch's one retry).
    /// Returning an error replaces that attempt's database call with that failure; throwing
    /// simulates a refund that throws. Never set in production.
    std::function<std::optional<AuthDBError>(int)> refund_hook_for_test_;
    std::atomic<std::int64_t> arm_clock_test_ms_{-1};
    std::atomic<std::int64_t> arm_wall_clock_test_ms_{-1}; ///< -1: the real wall clock
    void count_budget_refusal(const std::string& route, const char* cls, const char* reason);
    client_key::TrustedProxyConfig client_key_cfg_;
    Pbkdf2Budget pbkdf2_budget_{static_cast<int>(
        std::max(2u, std::thread::hardware_concurrency() / 4))};
    /// Uniform 429 + Retry-After for a full PBKDF2 budget (A4 envelope; same shape for any name).
    void refuse_pbkdf2_busy(httplib::Response& res);
    /// Acquire a PBKDF2 slot of `cls` for `req`'s source; counts a refusal by route/class/reason.
    /// Callers take it BEFORE any account-state decision (lock, reservation) so a full budget
    /// answers 429 identically for locked and unlocked accounts (no lock-state oracle).
    /// `device_username` non-null lets a refused ordinary slot fall back to the known-device
    /// lane for that account (#8307).
    Pbkdf2Budget::Slot acquire_pbkdf2(Pbkdf2Class cls, const httplib::Request& req,
                                      const std::string& route, const std::string& principal = {},
                                      const std::string* device_username = nullptr);

    // ── Known-device cookie (#8307) ───────────────────────────────────────────
    std::optional<device_cookie::Key> device_key_; ///< written once, before serving
    /// Whether `username` is the active account `claim` was issued to, password unchanged.
    /// nullopt: the account could not be read.
    std::optional<bool> device_account_matches(const device_cookie::Claim& claim,
                                               const std::string& username) const;
    /// True (and `res` is the limiter's 429) when this request was admitted by the known-device
    /// bucket alone and is not about the cookie's account.
    bool refuse_device_only(const httplib::Request& req, httplib::Response& res,
                            const std::optional<std::string>& username) const;
    static bool take_device_only_admission(); ///< reads and clears this worker's flag
    /// The verified claim of `req`'s cookie; nullopt under sso-only or with no key.
    [[nodiscard]] std::optional<device_cookie::Claim>
    device_claim(const httplib::Request& req) const;
    /// A device-lane slot when the cookie is for `username`'s account, active, and on its
    /// current password; otherwise a refused slot.
    Pbkdf2Budget::Slot try_device_lane(const httplib::Request& req, const std::string& username);
    /// Set the cookie after a COMPLETED local-password sign-in. Any failure just skips it.
    void issue_device_cookie(httplib::Response& res, const std::string& username,
                             const std::string& verified_hash_hex);

    // ── Per-account durable MFA failure budget (WP03 F8/F15) ──────────────────
    // The ONE chokepoint for second-factor guess limiting, shared by
    // POST /login/mfa and POST /login/mfa/stepup. An attempt is RESERVED in the
    // auth store (one DB-clock statement: lock check + increment) BEFORE the code
    // is verified, and refunded (decrement by one) only on a verified code or a
    // store outage. A guess that cannot be counted is therefore never verified:
    // kStoreUnavailable must be answered 503 with no verification attempted
    // (fail closed). The DB statement is the authority (multi-replica safe); no
    // in-process lock is needed. Counts per ACCOUNT, independent of pending
    // token, session and source address; time-boxed, never permanent.
    // POST /login/mfa/enroll is deliberately NOT under this budget: its code is
    // checked against a provisional secret the caller was just shown (the caller
    // must already know the password to be shown it), so guessing gains nothing.
    enum class MfaBudget { kOpen, kLocked, kStoreUnavailable };
    struct MfaReserved {
        MfaBudget budget{MfaBudget::kStoreUnavailable};
        bool just_locked{false}; // this reservation crossed the threshold
    };
    static constexpr int kMfaBudgetDefaultThreshold = 5;
    static constexpr int kMfaBudgetDefaultWindowSecs = 300;
    int mfa_budget_threshold() const;
    int mfa_budget_window() const;
    MfaReserved mfa_budget_reserve(const std::string& username);
    /// A wrong code consumed its reservation; audit once when it tripped the lock.
    void mfa_budget_note_failure(const httplib::Request& req, const std::string& username,
                                 const std::string& role_str, const MfaReserved& r);
    /// Verified code / store outage: give the reservation back.
    void mfa_budget_refund(const std::string& username);

    /// #10879: recognise this request's source for `username` once a password sign-in has
    /// minted a session, so the account threshold does not refuse it. Set-and-proceed.
    void mark_login_source_known(const std::string& username, const std::string& verified_hash_hex,
                                 const httplib::Request& req);
};

} // namespace yuzu::server
