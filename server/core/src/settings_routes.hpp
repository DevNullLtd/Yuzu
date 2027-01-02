#pragma once

/// @file settings_routes.hpp
/// Extracted from server.cpp — Settings page HTMX routes, fragment renderers,
/// and YAML helpers.  Phase 1 of the god-object decomposition.

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>
#include <yuzu/server/auto_approve.hpp>

#include "api_token_store.hpp"
#include "audit_store.hpp"
#include "deprovision_erasure.hpp"
#include "dex_read_model.hpp"         // DexAppsModel / DexPolicyInForce (Scoring tab preview seam)
#include "dex_score_policy_form.hpp"   // DexFormValues / DexScoringView (Scoring tab, pure)
#include "dex_score_policy_writer.hpp" // DexScorePolicyWriteDeps (Scoring tab)
#include "engine_principal_store.hpp"
#include "management_group_store.hpp"
#include "mfa_step_up.hpp"
#include "oidc_provider.hpp"
#include "plugin_signing_helpers.hpp"
#include "runtime_config_store.hpp"
#include "settings_model.hpp" // RetentionEnforced
#include "tag_store.hpp"
#include "update_registry.hpp"

#include <httplib.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::auth {
class AuthManager;
}

namespace yuzu::server {

/// The in-handler MFA gate for the two factor-credential rows (POST
/// /api/settings/mfa/recovery-codes and /disable, #6079). Like `StepUpFn`, but it also hands back
/// the `StepUpAdmission` the gate judged: the account's factor generation at admission, which the
/// handler passes to the AuthDB mutation so a factor replaced after the gate is refused under the
/// users row lock. `nullopt` means refused: the response is already written. An unwired gate is a
/// 503 in the handler.
using FactorCredentialGateFn = std::function<std::optional<StepUpAdmission>(
    const httplib::Request&, httplib::Response&, const auth::Session&, const std::string& label)>;

/// The enrol-confirm step-up stamp catch logs its warning for the first hit of a process-wide
/// counter and then once per this many hits, so a failing auth store cannot become a log storm.
inline constexpr std::uint64_t kStampThrewLogEvery = 100;

struct Config;
class RbacStore;
class AccessReviewStore;
class AccessReviewGrantOwner; // #6969, borrowed (access-review grant population)
class CollectionSettingsOrphanOwner; // #7274, borrowed (reaps a deleted group's collection settings)
class DirectorySync;
class ScimStore;

/// The plugin-signing panel for a given trust-bundle read, require flag and flag-read health
/// (see SettingsRoutes::render_plugin_signing_fragment, which gathers them).
std::string render_plugin_signing_panel(
    const std::optional<std::expected<plugin_signing::TrustBundleStats, std::string>>& bundle,
    bool required, bool required_status_unknown);

/// Settings page routes — all /settings, /fragments/settings/*, /api/settings/* routes.
class SettingsRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using AdminFn = std::function<bool(const httplib::Request&, httplib::Response&)>;
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    using AuditFn = std::function<void(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;

    /// #4028 — bool-returning audit hook for the fail-closed REST read-twins
    /// (`GET /api/v1/settings/tls|https|plugin-signing|analytics` +
    /// `GET /api/v1/agent/plugin-policy`). Distinct from `AuditFn` above
    /// (fire-and-forget void, used by every existing dashboard-fragment
    /// mutation in this class) because docs/api-twin-recipe.md §4 requires a
    /// REST JSON read to FAIL CLOSED (503) on an audit-persist failure,
    /// which needs the real persisted-or-not bool that `rest_audit.hpp`'s
    /// `try_persist_audit`/`emit_behavioral_audit` return — `AuditFn`'s void
    /// return erases that. Optional (defaults empty): when unset, calling
    /// `try_persist_audit`/`emit_behavioral_audit` with it behaves exactly
    /// like an audit-off deployment (returns `true`, never blocks a read) —
    /// see `rest_audit.hpp`'s "null/empty audit_fn is not a persistence
    /// failure" contract. Not all 8 sub-areas are wired to it: only the four
    /// judged high/mixed-high sensitivity in #4028's Evidence section
    /// (tls, https, plugin-signing, analytics) call it; of the other four
    /// (gateway, server-config, mcp, data-retention — "nothing secret" per
    /// the same Evidence section) the READ routes issue no audit call at all (`POST
    /// /api/settings/mcp` writes its audit-first `attempted` row through it), matching the
    /// unaudited posture the existing `/fragments/settings/*` HTML renderers
    /// for those four already have today.
    using AuditReadFn =
        std::function<bool(const httplib::Request&, const std::string& action,
                           const std::string& result, const std::string& target_type,
                           const std::string& target_id, const std::string& detail)>;

    /// Callback to get agents JSON from AgentRegistry (avoids incomplete-type dep).
    using AgentsJsonFn = std::function<std::string()>;

    /// Callback to get gateway session count (avoids incomplete-type dep).
    using GatewaySessionCountFn = std::function<std::size_t()>;

    /// F1: callback the DEX-alerts POST handlers invoke after persisting a
    /// change, so the live router/detector pick it up without a restart.
    /// Wired by server.cpp after registration, BEFORE the listener starts
    /// (so no request can race the set). May stay empty (tests) — the
    /// handlers then persist without the live apply.
    void set_dex_alert_apply_fn(std::function<void()> fn) { dex_alert_apply_fn_ = std::move(fn); }

    /// The DEX Scoring tab's write seam: the SAME deps object RestApiV1 holds for
    /// PUT/DELETE /api/v1/dex/score-policy (store reader, compare-and-set/remove, provider),
    /// with `audit` left empty here - each POST binds its own session-stamped audit closure.
    /// Wired by server.cpp inside the `dex_score_policy_provider_` block, after
    /// register_routes and before the listener starts; the member is read per request. Left
    /// unset (no runtime-config store, tests) the tab answers "Config store unavailable".
    void set_dex_score_policy_writer(DexScorePolicyWriteDeps deps) {
        dex_score_policy_writer_ = std::move(deps);
    }

    /// Scores the Apps model (7 days, all platforms) under the policy in force (nullopt: the
    /// provider's cache, which can trail another replica's write by a refresh interval, used for
    /// the suggestions only) or under an explicit one (a value; the preview scores both its
    /// sides this way): the production scorer, never a recomputation here.
    /// Feeds the image-name suggestions and the pre-save tier-change preview. Set only where
    /// the signals store exists; with it unset the tab still edits, without suggestions and
    /// with the preview answering "unavailable".
    using DexAppsFn = std::function<DexAppsModel(const std::optional<DexPolicyInForce>&)>;
    void set_dex_apps_fn(DexAppsFn fn) { dex_apps_fn_ = std::move(fn); }

    /// Quiet admin gate for the three auto-loading enrolment GET fragments (tokens, pending,
    /// auto-approve). The Groups page loads all three on every view and the pending panel
    /// reloads on every SSE arrival, so the loud `admin_fn` (require_admin) wrote an
    /// auth.admin_required denial row per panel per view for a non-administrator. server.cpp
    /// binds `AuthRoutes::probe_admin` here, as it does for the Users page: the same decision,
    /// the denial row withheld for an interactive cookie session only. Every mutating route
    /// keeps the loud `admin_fn`. Left unset (tests, other callers) those three GETs fall back
    /// to `admin_fn`, so an unwired probe can only be louder, never weaker.
    void set_read_admin_fn(AdminFn fn) { read_admin_fn_ = std::move(fn); }

    /// Quiet permission gate for the auto-loading Engine Principals panel
    /// (`GET /fragments/settings/engine-principals`, #5882). The panel applies the same
    /// permission test (`EnginePrincipal:Read`) as its REST twin (`GET /api/v1/engine-principals`);
    /// its seven differences, none of which admits a caller the route refuses, are listed once,
    /// in docs/user-manual/upgrading.md, and numbered the same way in the handler comment in
    /// settings_routes.cpp. It loads on every /settings view, so a caller who lacks the grant
    /// must not write an `auth.permission_required` row per view. server.cpp binds
    /// `AuthRoutes::probe_permission` here: the same decision as `perm_fn` with the 401/403 kept
    /// on the response and the denial row withheld for an interactive cookie session only (a
    /// token or engine caller keeps it). The panel also asks it for `AuditLog:Read` (the revoke
    /// Detail), lazily, only when a revoked row exists. Left unset (tests, other callers) the
    /// panel falls back to `perm_fn`, so an unwired probe can only be louder, never weaker. No
    /// other route reads it.
    void set_read_perm_fn(PermFn fn) { read_perm_fn_ = std::move(fn); }

    /// Audit writer for a session the handler already resolved (#6079): the Settings MFA
    /// disable route writes its intent, denied and error rows through it (its success row is
    /// written by `MfaDisableOwner` inside the clear's transaction, through the
    /// `AuditEventForSessionFn` seam below), and the enrol-confirm refusal rows
    /// (`session_not_durable`, `session_store_unavailable`) use it too, because the cookie may
    /// be missing or stale and the request-resolving `AuditFn` would stamp an empty
    /// principal. Same `std::function` type as `AuthRoutes::AuditAsSessionFn`; server.cpp binds
    /// `AuthRoutes::audit_as_session_fn()`. Left unset (tests, other callers) the handler
    /// falls back to `AuditFn`.
    using AuditAsSessionFn = std::function<bool(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id, const std::string& detail)>;
    void set_audit_as_session_fn(AuditAsSessionFn fn) { audit_as_session_fn_ = std::move(fn); }

    /// The identity half of an audit row for a session the handler already resolved, built
    /// WITHOUT writing it (#6079 PR 2c): `mfa.disable` hands it to `MfaDisableOwner` as the
    /// outcome-row template, which the owner persists inside its own transaction. Same
    /// `std::function` type as `AuthRoutes::AuditEventForSessionFn`; server.cpp binds
    /// `AuthRoutes::audit_event_for_session_fn()`. Left unset the disable route answers 503 and
    /// changes nothing (the outcome row could not be built, so the clear cannot run).
    using AuditEventForSessionFn = std::function<AuditEvent(
        const httplib::Request&, const auth::Session&, const std::string& principal_role,
        const std::string& action, const std::string& result, const std::string& target_type,
        const std::string& target_id)>;
    void set_audit_event_for_session_fn(AuditEventForSessionFn fn) {
        audit_event_for_session_fn_ = std::move(fn);
    }

    /// The gate for POST /api/settings/mfa/recovery-codes and POST /api/settings/mfa/disable
    /// (#6079): they call it INSTEAD of `step_up_fn`, because they need the admitted factor
    /// generation, not just a verdict. server.cpp wires it from `run_in_handler_step_up` with the
    /// out-parameter. Left unset the two routes answer 503 (fail closed, never ungated). Set before
    /// serving.
    void set_factor_credential_gate_fn(FactorCredentialGateFn fn) {
        factor_credential_gate_fn_ = std::move(fn);
    }

    /// Test seam; null in production, and server.cpp never sets it. Fired by the two
    /// factor-credential routes after the gate returned an admission and before the AuthDB call
    /// (`route` is "recovery_codes" or "disable"), so a test can rotate the factor in exactly the
    /// window the admitted generation exists to close. Set before requests are served.
    void set_factor_credential_barrier_for_test(std::function<void(std::string_view route)> hook) {
        factor_credential_barrier_ = std::move(hook);
    }

    /// Test seam like `set_cert_dir_for_test`; null in production, and server.cpp never sets it.
    /// When set, POST /api/settings/mfa/verify calls it inside the step-up stamp block,
    /// immediately before `stamp_session_mfa_proof`, so a test can make the stamp throw
    /// (`AuthManager` is non-virtual). No effect when empty. Set before requests are served.
    void set_stamp_fault_hook_for_test(std::function<void()> hook) {
        stamp_fault_hook_ = std::move(hook);
    }

    /// Test seam: directory the cert-upload / cert-paste routes write into.
    /// Empty (production) = auth::default_cert_dir().
    void set_cert_dir_for_test(std::filesystem::path dir) { cert_dir_override_ = std::move(dir); }

    /// Reads the retention windows the stores actually enforce (the stores copy
    /// their window at construction, so Config can differ). Wired by server.cpp
    /// before the listener starts; the closure must report `nullopt` for a store
    /// that is absent or not open. Left empty (tests), every window renders as
    /// "Unknown" rather than a number nothing verified.
    using RetentionEnforcedFn = std::function<settings_model::RetentionEnforced()>;
    void set_retention_enforced_fn(RetentionEnforcedFn fn) { retention_enforced_fn_ = std::move(fn); }

    /// Inject the engine-principal store (nullable — a null pointer means
    /// the feature is not yet wired; server.cpp wiring is a separate task
    /// from this one, same deferral pattern as `AuthRoutes::
    /// set_engine_principal_store`). While unset, the DELETE-user
    /// owner-delete guard (design doc §3.1) and the Engine Principals
    /// admin-console fragment are both skipped/inert. Setter rather than a
    /// ctor param to keep the stacked-PR wiring in server.cpp low-risk.
    void set_engine_principal_store(EnginePrincipalStore* store) {
        engine_principal_store_ = store;
    }

    /// #6969 - the cross-store grant owner the Access Reviews grants fragment reads the grant
    /// population through (fleet-wide AND management-group role grants, one statement).
    /// Borrowed; must outlive this object. Unset (nullptr) = the fragment renders its
    /// "data unavailable" row, never a fleet-grants-only table.
    void set_access_review_grant_owner(const AccessReviewGrantOwner* owner) {
        access_review_grant_owner_ = owner;
    }

    /// #7274 - the cross-store owner that reaps a deleted management group's collection settings
    /// and history. The group-delete route calls its post-delete pass AFTER the audit rows, only
    /// for a delete confirmed committed. Borrowed; must outlive this object. Unset (nullptr) = no
    /// reap on this surface; the next restart reaps.
    void set_collection_settings_orphan_owner(CollectionSettingsOrphanOwner* owner) {
        collection_settings_orphan_owner_ = owner;
    }

    /// Inject the RBAC store (nullable — same deferred-wiring pattern as
    /// `set_engine_principal_store` above; server.cpp wiring is a separate
    /// follow-up task). Required by `access_review_model::build_access_review`
    /// for the Access Reviews Settings fragment (SOC 2 CC6.2); while unset,
    /// that fragment renders its "data unavailable" notice instead of
    /// crashing (build_access_review returns `std::unexpected` on a null/
    /// closed RbacStore — see access_review_model.hpp).
    void set_rbac_store(RbacStore* store) { rbac_store_ = store; }

    /// Inject the Access Review campaign store (nullable, same deferred-
    /// wiring pattern). Backs the campaign-view sub-fragment
    /// (`render_access_review_campaign_fragment`) — while unset, that
    /// fragment renders a "store unavailable" notice. The fragment's write
    /// actions (open/attest/close) do NOT go through this pointer — they
    /// call the REST endpoints in rest_api_v1.cpp directly (the ADR-1005
    /// API-parity surface), so this pointer is read-only-path use only.
    void set_access_review_store(AccessReviewStore* store) { access_review_store_ = store; }

    /// Inject DirectorySync for the access-review read-model's optional
    /// user-email enrichment (nullable — see access_review_model.hpp's
    /// "optional enrichment" contract; a null pointer degrades only the
    /// `owner_or_email` field, never fails the export). Same deferred-wiring
    /// pattern as the setters above.
    void set_access_review_directory_sync(DirectorySync* dirsync) { directory_sync_ = dirsync; }

    /// Inject ScimStore (nullable, same deferred-wiring pattern as the
    /// setters above). ADR-2001 §§1,3: `DELETE /api/settings/users/
    /// {username}` resolves the deleted username's SCIM slug -> linked-OIDC
    /// principal set through this pointer before revoking credentials.
    /// While unset (or not open), the resolver degrades to the slug-only
    /// set rather than failing closed — see `deprovision_revoke.hpp`'s
    /// `resolve_deprovision_principals_for_username` doc comment.
    void set_scim_store(ScimStore* store) { scim_store_ = store; }

    /// The post-deprovision personal-data erasure hook (`deprovision_erasure.hpp`): run with the
    /// resolved principal set after `DELETE /api/settings/users/{username}` has deactivated the
    /// account - never on a refused or failed delete, and it can never change the response.
    /// Set-once before serving (read per request, unsynchronised); unset = no erasure.
    void set_on_deprovisioned(DeprovisionedFn fn) { on_deprovisioned_ = std::move(fn); }

    /// Register all settings-related routes on the given server.
    /// Production callers use this overload; internally it constructs an
    /// HttplibRouteSink and delegates to the sink-based overload below.
    ///
    /// `metrics_registry` (optional, may be null) — when non-null the HTMX
    /// token-create handler increments
    /// `yuzu_secure_random_failure_total{site="api_token_htmx"}` on CSPRNG
    /// entropy-exhaustion failures so on-call has a paging signal short of
    /// grepping audit logs (sre-1 on PR W1.1).
    void register_routes(httplib::Server& svr, AuthFn auth_fn, AdminFn admin_fn, PermFn perm_fn,
                         AuditFn audit_fn, Config& cfg, auth::AuthManager& auth_mgr,
                         auth::AutoApproveEngine& auto_approve, ApiTokenStore* api_token_store,
                         ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
                         UpdateRegistry* update_registry, RuntimeConfigStore* runtime_config_store,
                         AuditStore* audit_store, bool gateway_enabled,
                         GatewaySessionCountFn gateway_session_count_fn,
                         AgentsJsonFn agents_json_fn, std::shared_mutex& oidc_mu,
                         std::unique_ptr<oidc::OidcProvider>& oidc_provider,
                         yuzu::MetricsRegistry* metrics_registry = nullptr,
                         StepUpFn step_up_fn = {}, AuditReadFn audit_read_fn = {});

    /// Sink-based overload — used by tests to register routes against an
    /// in-process TestRouteSink and dispatch synthesized requests directly,
    /// avoiding httplib::Server's TSan-hostile acceptor thread (#438).
    ///
    /// `step_up_fn` (PR2, optional) — when present, the 2 user-management
    /// Settings mutations (DELETE user, POST user role) gate behind it after admin_fn
    /// passes (the 2 MFA mutations, POST mfa/recovery-codes and POST mfa/disable, use
    /// `set_factor_credential_gate_fn` instead), and the 2 API-token mutations (POST, DELETE
    /// /api/settings/api-tokens) gate behind it after perm_fn and auth_fn
    /// pass. The MFA step-up chokepoint (`step_up_gate.hpp`) already evaluates
    /// all six rows before the handler runs and ignores this functor; an empty
    /// functor only drops the handlers' own second check (defence in depth, which
    /// PR 2 removes), it does not disable the gate.
    void register_routes(class HttpRouteSink& sink, AuthFn auth_fn, AdminFn admin_fn,
                         PermFn perm_fn, AuditFn audit_fn, Config& cfg, auth::AuthManager& auth_mgr,
                         auth::AutoApproveEngine& auto_approve, ApiTokenStore* api_token_store,
                         ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
                         UpdateRegistry* update_registry, RuntimeConfigStore* runtime_config_store,
                         AuditStore* audit_store, bool gateway_enabled,
                         GatewaySessionCountFn gateway_session_count_fn,
                         AgentsJsonFn agents_json_fn, std::shared_mutex& oidc_mu,
                         std::unique_ptr<oidc::OidcProvider>& oidc_provider,
                         yuzu::MetricsRegistry* metrics_registry = nullptr,
                         StepUpFn step_up_fn = {}, AuditReadFn audit_read_fn = {});

private:
    // -- Fragment renderers (called by route handlers) -------------------------

    std::string render_server_config_fragment();
    std::string render_tls_fragment();
    /// Render the Users settings fragment.
    ///
    /// @param current_username  Username of the currently authenticated
    ///                          operator. The row matching this name is
    ///                          rendered without a "Remove" button to
    ///                          prevent self-deletion lockout (#397/#403).
    ///                          No default is provided — every caller must
    ///                          pass an explicit value (typically
    ///                          `session->username`) so a future call site
    ///                          omitting the argument is a compile error,
    ///                          not a silent UI regression that re-renders
    ///                          the pre-fix Remove button on the self row.
    std::string render_users_fragment(const std::string& current_username);
    std::string render_tokens_fragment(const std::string& new_raw_token = {});
    /// Render the API tokens settings fragment.
    ///
    /// @param new_raw_token   Raw token value just minted (displayed once), or empty.
    /// @param filter_principal When non-empty, list only tokens owned by this
    ///                         principal. Empty = show every token (admin view).
    ///                         Callers must pass session->username for non-admin
    ///                         sessions to prevent cross-user token enumeration
    ///                         (governance Gate 4 finding C1).
    std::string render_api_tokens_fragment(const std::string& new_raw_token = {},
                                           const std::string& filter_principal = {});
    /// Render the per-user MFA / TOTP self-service panel. Shows current
    /// status (enrolled / not enrolled / disabled), recovery-codes-remaining,
    /// and the operative buttons (enroll / disable / regenerate codes).
    /// Optional `otpauth_uri` / `secret_b32` / `recovery_codes` are populated
    /// by the POST handlers for the one-time reveal after enroll / verify /
    /// regenerate. SOC 2 CC6.6 — see docs/auth-mfa-design.md.
    std::string render_mfa_fragment(const auth::Session& session,
                                    const std::string& new_otpauth_uri = {},
                                    const std::string& new_secret_b32 = {},
                                    const std::vector<std::string>& new_recovery_codes = {},
                                    const std::string& enrollment_pending_for_verify = {},
                                    const std::string& error_msg = {});

    /// The 409 answer to `AuthDBError::FactorChanged` on the two factor-credential routes (#6079):
    /// counts `yuzu_auth_mfa_factor_changed_total{route}`, writes the status, a toast and the MFA
    /// panel with the reload message. No sign-out and no redirect: after a re-prove the session may
    /// be legitimate. The caller writes the audit row.
    void respond_mfa_factor_changed(httplib::Response& res, const auth::Session& session,
                                    std::string_view route);

    std::string render_pending_fragment();
    std::string render_auto_approve_fragment();
    std::string render_tag_compliance_fragment();
    std::string render_management_groups_fragment();
    std::string render_updates_fragment();
    std::string render_gateway_fragment();
    std::string render_https_fragment();
    std::string render_analytics_fragment();
    std::string render_data_retention_fragment();
    /// F1 DEX alerting — per-signal routing checkboxes (rendered from the
    /// dex_signal_groups() catalogue) + the blast-radius alert-shape trio.
    /// State lives in runtime_config; applied live via dex_alert_apply_fn_.
    std::string render_dex_alerts_fragment();
    /// The DEX Scoring tab body (no wrapper id; GET adds #dex-scoring-section). `posted`
    /// non-null re-renders the submitted values (a refusal or a preview) instead of `in_force`.
    /// `editable` = the caller holds Infrastructure:Write (the REST write gate); false renders every
    /// control disabled. `suggestions` non-null supplies the image suggestions (the preview path
    /// already holds the "now" model); null reads them, unless the page is locked (read-only or a
    /// stale refusal), which has no use for them.
    std::string render_dex_scoring_section(const DexPolicyInForce& in_force, bool editable,
                                           const std::string& if_match, const DexFormValues* posted,
                                           std::optional<DexFormError> error,
                                           std::optional<DexTierPreview> preview,
                                           const std::string& refused,
                                           const std::vector<std::string>* suggestions = nullptr);
    /// POST /api/settings/dex-scoring/{save,preview,reset} share this body.
    void dex_scoring_post(const httplib::Request& req, httplib::Response& res,
                          DexScorePolicyWriteRequest::Op op, bool dry_run);
    std::string render_mcp_fragment();
    std::string render_nvd_fragment();
    /// The OIDC SSO form. `message` renders INSIDE #oidc-feedback (an out-of-band
    /// swap into it is destroyed by the main swap, so a save error was never seen).
    std::string render_directory_fragment(const std::string& message = {},
                                          bool message_is_error = true);
    /// Plugin code-signing settings — operator-managed trust bundle and
    /// require-signature toggle. The PEM bundle lives in
    /// auth::default_cert_dir() / "plugin-trust-bundle.pem"; the require
    /// flag persists in `runtime_config` under key
    /// "plugin_signing_required". Bundle metadata (cert count, SHA-256)
    /// is recomputed at render time directly from the PEM file rather
    /// than denormalised, to avoid drift between disk + DB.
    std::string render_plugin_signing_fragment();
    /// Render the Engine Principals admin-console fragment — a table of
    /// every engine principal (`EnginePrincipalStore::list_all_checked`, including
    /// revoked rows) with owner, classification, lifecycle state, and
    /// active-credential count (`ApiTokenStore::list_active_for_principal_checked`).
    /// A roster that cannot be read renders an "unavailable" notice instead of a
    /// table; a credential count that cannot be read renders "unavailable" and the
    /// row offers neither Mint nor Rotate.
    /// Revoked rows surface the `superseded_by` linkage AND the recorded revoke detail
    /// explicitly (design doc §3.1), never a merged history that hides that a revocation
    /// occurred. The detail is the audit trail's text, so it is looked up and shown only when
    /// `may_read_audit` (the quiet AuditLog:Read probe) answers yes; otherwise the cell says it is
    /// withheld, hedged as the Access tokens panel hedges it (the probe also answers no when the
    /// permission read could not be confirmed). `may_read_audit` is called LAZILY, at most once
    /// and only when a revoked row exists, so a roster with none issues no probe (a token caller
    /// would otherwise write a denial row for a view with nothing to withhold); an empty one
    /// means no. The cell is labelled "Detail (earliest retained record)": the oldest committed
    /// success in the bounded read (`committed_revoke_detail`, shared with the Access tokens
    /// panel), never a failed attempt or a later retry while an older success survives, but not
    /// necessarily the revocation's own record (retention can prune it, a failed audit write can
    /// leave a later retry of the same revoke as the first success, an MCP revoke without a reason
    /// has an empty detail and reads "(not recorded)").
    /// It carries that panel's truncation caveat when more than its window of revoke events
    /// exists. After the first failed audit read the remaining revoked rows are not queried and
    /// read "(unavailable)".
    /// `roster_count`, when given, is set to the number of principals rendered ONLY when the
    /// roster was actually read: the caller writes the `engine_principal.list` success row
    /// from it, and an absent store or an unreadable roster leaves it empty (no row).
    /// The route gates the caller (EnginePrincipal:Read); a null `engine_principal_store_` renders an
    /// inert "not configured" panel.
    std::string render_engine_principals_fragment(
        const std::function<bool()>& may_read_audit,
        std::optional<std::size_t>* roster_count = nullptr);

    /// Render the Access Reviews Settings fragment (SOC 2 CC6.2) — a
    /// CONVENIENCE dashboard surface only; the REST endpoints under
    /// `/api/v1/access-reviews*` (rest_api_v1.cpp) and their MCP twins are
    /// the ADR-1005 API-parity surface. Shows the current cross-principal
    /// grant export (`access_review_model::build_access_review`) + a CSV
    /// download link; an operator holding `AccessReview:Attest` additionally
    /// sees the "open review campaign" control (probed via a throwaway
    /// `httplib::Response`, mirroring `dex_routes.cpp`'s `can_execute`
    /// pattern — never gates the whole route on Attest, since a read-only
    /// auditor must still see the table). `req` is needed for that probe.
    ///
    /// `audit`, when non-null, receives what the read owes the audit trail, set ONLY for a read
    /// that succeeded (a refused or failed read writes no row, as on the Access page and the REST
    /// export); the route writes the rows.
    struct AccessReviewReadAudit {
        /// The `detail` of the `access_review.exported` row for the grants table; empty = none owed.
        std::string exported_detail;
        /// The campaign whose evidentiary state the response carries (a validated id); empty =
        /// none was served, so no `access_review.get` row is owed.
        std::string served_campaign_id;
    };
    std::string render_access_review_fragment(const httplib::Request& req,
                                              AccessReviewReadAudit* audit);

    /// Render one review campaign's evidentiary state (metadata + frozen
    /// attestation rows) as a sub-fragment — used both for the initial
    /// `?id=` deep link and for the JS-driven refresh after an attest/flag/
    /// close action. Gated by the caller on `AccessReview:Read` (matches the
    /// REST `GET /api/v1/access-reviews/{id}` gate); per-row Attest/Flag
    /// buttons and the Close-campaign button are additionally probed against
    /// `AccessReview:Attest` inside this function, same pattern as the top-level
    /// fragment above. Empty `campaign_id` renders an empty container.
    /// `audit`, when non-null, receives `served_campaign_id` once the campaign was read.
    std::string render_access_review_campaign_fragment(const httplib::Request& req,
                                                        const std::string& campaign_id,
                                                        AccessReviewReadAudit* audit = nullptr);

    // -- Dependency pointers (stored by register_routes) -----------------------

    AuthFn auth_fn_;
    AdminFn admin_fn_;
    AdminFn read_admin_fn_; // see set_read_admin_fn(); empty -> admin_fn_
    bool read_admin(const httplib::Request& req, httplib::Response& res) const {
        return read_admin_fn_ ? read_admin_fn_(req, res) : admin_fn_(req, res);
    }
    PermFn perm_fn_;
    PermFn read_perm_fn_; // see set_read_perm_fn(); empty -> perm_fn_
    bool read_perm(const httplib::Request& req, httplib::Response& res, const std::string& type,
                   const std::string& op) const {
        return read_perm_fn_ ? read_perm_fn_(req, res, type, op) : perm_fn_(req, res, type, op);
    }
    AuditFn audit_fn_;
    AuditAsSessionFn audit_as_session_fn_;
    AuditEventForSessionFn audit_event_for_session_fn_;
    AuditReadFn audit_read_fn_; // #4028 — fail-closed REST audit hook, see AuditReadFn doc comment
    std::function<void()> dex_alert_apply_fn_; // F1 live-apply hook (may be empty)
    std::optional<DexScorePolicyWriteDeps> dex_score_policy_writer_; // Scoring tab; see setter
    DexAppsFn dex_apps_fn_;                                           // Scoring tab; may be empty
    std::filesystem::path cert_dir_override_;  // test seam; empty = auth::default_cert_dir()
    std::function<void()> stamp_fault_hook_;   // test seam; empty in production
    RetentionEnforcedFn retention_enforced_fn_; // may be empty -> every window "Unknown"
    nlohmann::json retention_view() const;      // build_data_retention_settings + enforced
    /// The engine-session belt of the Settings fragments (#6744, extending the Engine Principals
    /// panel's G1 belt): an engine-classed session (`Session::is_engine()`) is refused with a 403
    /// A4 body and an audited `denied` row (`engine_session_denied`) under `verb`, as the REST
    /// twins' `deny_engine_session`. `also_mcp_tier` adds the Engine Principals panel's MCP-tier
    /// refusal (`mcp_session_denied`, #520). Call AFTER the permission gate and the session
    /// check, BEFORE any store read. ONE copy in this file: extend it, never inline another.
    /// Returns true (the response is written) when the caller must stop.
    [[nodiscard]] bool refuse_engine_session(const httplib::Request& req, httplib::Response& res,
                                             const auth::Session& session, const char* verb,
                                             const char* securable,
                                             const std::string& target_id = "",
                                             bool also_mcp_tier = false) const;
    /// Same-site gate for a page-called write (`browser_write_is_cross_site`): token callers are
    /// exempt, a cookie session must name this site in Origin/Referer. Defence in depth: the
    /// server-wide pre-routing gate answers a cookie-session write first. Call AFTER the
    /// permission gate and BEFORE the body is parsed. On refusal writes the 403 and a
    /// `csrf.denied` row and returns true.
    [[nodiscard]] bool refuse_cross_site(const httplib::Request& req, httplib::Response& res,
                                         const auth::Session& session,
                                         const std::string& endpoint) const;
    Config* cfg_{};
    auth::AuthManager* auth_mgr_{};
    auth::AutoApproveEngine* auto_approve_{};
    ApiTokenStore* api_token_store_{};
    // Nullable — see set_engine_principal_store(). Non-owning; lifetime is
    // server.cpp's, which outlives this object.
    EnginePrincipalStore* engine_principal_store_{nullptr};
    const AccessReviewGrantOwner* access_review_grant_owner_{nullptr}; // #6969, borrowed
    CollectionSettingsOrphanOwner* collection_settings_orphan_owner_{nullptr}; // #7274, borrowed
    // Nullable — see set_rbac_store() / set_access_review_store() /
    // set_access_review_directory_sync(). Non-owning; lifetime is
    // server.cpp's, which outlives this object.
    RbacStore* rbac_store_{nullptr};
    AccessReviewStore* access_review_store_{nullptr};
    DirectorySync* directory_sync_{nullptr};
    // Nullable — see set_scim_store(). Non-owning; lifetime is server.cpp's,
    // which outlives this object.
    ScimStore* scim_store_{nullptr};
    DeprovisionedFn on_deprovisioned_; // see set_on_deprovisioned(); empty = no erasure
    ManagementGroupStore* mgmt_group_store_{};
    TagStore* tag_store_{};
    UpdateRegistry* update_registry_{};
    RuntimeConfigStore* runtime_config_store_{};
    AuditStore* audit_store_{};
    bool gateway_enabled_{};
    GatewaySessionCountFn gateway_session_count_fn_;
    AgentsJsonFn agents_json_fn_;
    std::shared_mutex* oidc_mu_{};
    /// Serializes POST /api/settings/oidc end to end (stored-secret read, provider build, swap,
    /// persist) so two saves cannot interleave. Never taken by a sign-in; lock order: this, then
    /// `*oidc_mu_` (shared or exclusive), never the reverse.
    std::mutex oidc_save_mu_;
    std::unique_ptr<oidc::OidcProvider>* oidc_provider_{};
    yuzu::MetricsRegistry* metrics_registry_{};
    StepUpFn step_up_fn_;
    FactorCredentialGateFn factor_credential_gate_fn_; // see set_factor_credential_gate_fn()
    std::function<void(std::string_view)>
        factor_credential_barrier_; // test seam; empty in production
};

} // namespace yuzu::server
