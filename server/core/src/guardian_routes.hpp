#pragma once

/// @file guardian_routes.hpp
/// Guardian dashboard — page route + HTMX fragments for managing "Guaranteed
/// State" enforcement (Guards, Baselines, live status, event timeline).
///
/// Mirrors the ComplianceRoutes shape (server/core/src/compliance_routes.*).
/// Product UI: HTMX, server-rendered, dark-theme only.
///
/// Coordination note (docs/guardian-mvp-contract.md §8): the structured
/// create/update, deploy fan-out, /status aggregations, /events timeline and
/// schema-registry discovery surfaces are being built in parallel on
/// feat/guardian-mvp and do not all exist yet. Until they land, the fragment
/// renderers here emit **contract-shaped MOCK data**; where a real backend
/// already exists (rule CRUD + event query on GuaranteedStateStore) the
/// renderers prefer live data and fall back to mock. Every mock site is
/// marked `TODO(guardian-backend)` with the REST shape it will consume.
///
/// Vocabulary (contract G5): UI text uses the target words (Guard / Baseline /
/// Spark / Assertion); the RBAC securable stays "GuaranteedState" and the REST
/// surface stays /api/v1/guaranteed-state/* until the dedicated rename PR.

#include "guardian_audit_only.hpp" // guardian::AuditFact
#include "auth_routes.hpp" // ListReadGate (S3, #4041)
#include "mfa_step_up.hpp" // StepUpFn

#include <yuzu/server/auth.hpp>
#include <yuzu/metrics.hpp>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::server {

class GuaranteedStateStore;
class BaselineStore;
class HttpRouteSink;
struct Baseline;

/// Guardian routes — /guardian (page) + /fragments/guardian/* (HTMX fragments).
class GuardianRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// ADR-0017 admit-then-filter list-read gate (production wires `require_list_read`, the SAME
    /// closure the REST and MCP twins of the guard-status read use). S3 (#4041): the guard page's
    /// SOLE read-admission gate, never stacked with `perm_fn_`. An unwired gate is a
    /// misconfiguration and the route FAILS CLOSED (503), never an ungated render. Supplied
    /// through `set_list_read_fn` so `register_routes`' signature, and every test calling it, is
    /// untouched.
    using ListReadFn = std::function<ListReadGate(const httplib::Request&, httplib::Response&,
                                                  const std::string& securable_type,
                                                  const std::string& operation)>;
    /// Returns whether the audit row was persisted (production wires `audit_log`'s
    /// bool). A mutation that must fail closed on audit failure (ADR-0033 §9) reads it
    /// through `detail::emit_behavioral_audit` and refuses to apply the change.
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    using EmitEventFn = std::function<void(const std::string& event_type,
                                           const httplib::Request& req,
                                           const nlohmann::json& attrs,
                                           const nlohmann::json& payload_data)>;

    /// Callback to get agents JSON string (avoids an incomplete-type dep on
    /// AgentRegistry — same trick ComplianceRoutes uses).
    using AgentsJsonFn = std::function<std::string()>;

    /// Guardian push fan-out: resolve `scope` → in-scope agents, deliver the
    /// store's enabled rules as a `__guard__`/push_rules CommandRequest. Returns
    /// the agent count, or <0 on failure (unparseable scope / not wired). Same
    /// callback the REST `/push` endpoint uses; the dashboard toggle calls it to
    /// auto-deploy a guard change. May be empty (toggle then degrades to
    /// "saved, not deployed").
    using PushFn = std::function<int(const std::string& scope, bool full_sync)>;

    /// Boot-time CSRF allowlist (cfg.csrf_trusted_origins) for the same-site gate
    /// on every cookie-authorized Guardian mutation (Guard create/enable/update/delete
    /// and every Baseline mutation); empty = same-host only (fail closed).
    void set_csrf_trusted_origins(std::vector<std::string> origins) {
        csrf_trusted_origins_ = std::move(origins);
    }

    /// Wire the list-read gate for the guard page (S3, #4041). Call BEFORE `register_routes`.
    void set_list_read_fn(ListReadFn fn) { list_read_fn_ = std::move(fn); }

    /// Register all Guardian routes on the given server.
    /// `store` may be null (degrades to fully-mock rendering). `baseline_store`
    /// may also be null (Baseline fragments degrade to the mock/empty state).
    /// `metrics` may be null (degrades to no instrumentation, matching every
    /// other `set_metrics`-style store/route dependency in this codebase) —
    /// wired for the #4252 platform-support-matrix-stale counter (see
    /// guardian_routes.cpp's detectability block).
    void register_routes(httplib::Server& svr,
                         AuthFn auth_fn,
                         PermFn perm_fn,
                         AuditFn audit_fn,
                         EmitEventFn emit_event_fn,
                         GuaranteedStateStore* store,
                         BaselineStore* baseline_store,
                         AgentsJsonFn agents_json_fn,
                         PushFn push_fn,
                         yuzu::MetricsRegistry* metrics = nullptr,
                         StepUpFn step_up_fn = {});

    /// HttpRouteSink overload — same registration, against the polymorphic
    /// route-sink seam so the handlers can be dispatched in-process by an
    /// in-process TestRouteSink (no httplib threaded acceptor; the #438 TSan
    /// trap). The httplib::Server& overload above wraps + delegates here.
    void register_routes(HttpRouteSink& sink,
                         AuthFn auth_fn,
                         PermFn perm_fn,
                         AuditFn audit_fn,
                         EmitEventFn emit_event_fn,
                         GuaranteedStateStore* store,
                         BaselineStore* baseline_store,
                         AgentsJsonFn agents_json_fn,
                         PushFn push_fn,
                         yuzu::MetricsRegistry* metrics = nullptr,
                         StepUpFn step_up_fn = {});

private:
    /// Reject a service-scoped API token on a fleet-wide/identity-bearing
    /// Guardian fragment. `require_permission`'s service-token branch checks
    /// only the ITServiceOwner ROLE (never the token's own service-tag scope —
    /// unlike `require_scoped_permission`), so `perm_fn_` alone lets a token
    /// scoped to one service read every reporting agent's identity, hostname,
    /// and state fleet-wide. These fragments have no single agent_id to scope
    /// a per-target check against (mirrors the fleet /guaranteed-state/events
    /// deny), so the deny is a blanket one. A parallel deny is pending on the
    /// fleet /guaranteed-state/status REST route on a separate, unmerged
    /// branch — this fragment's deny does not depend on it. Sets a 403 A4
    /// body and returns true when the response has already been written —
    /// either a 401/redirect from an unauthenticated `auth_fn_` call, or the
    /// 403 service-scope deny itself; callers `return` immediately in both
    /// cases. Resolves its own session via `auth_fn_` — safe to call before
    /// or after `perm_fn_`. `[[nodiscard]]`: a call site that drops the
    /// return value would silently keep rendering after a written 401/403.
    [[nodiscard]] bool deny_service_scoped_(const httplib::Request& req,
                                            httplib::Response& res) const;

    /// Reject a service-scoped API token on a MUTATING Guardian fragment
    /// (guard create/enable, baseline create/deploy/update/delete). Same root
    /// cause as `deny_service_scoped_` above (`perm_fn_`'s service-token
    /// branch checks only the ITServiceOwner ROLE, never the token's own
    /// service-tag scope), but worse: `deploy_baseline`'s fleet-wide
    /// `full_sync` push means a service-scoped token could change what every
    /// OTHER service's agents enforce, not just read it. Reuses the SAME
    /// audit verb each mutation's own success path already emits
    /// (`result="denied"`), matching this file's established
    /// one-verb-many-results convention — deliberately NOT the read
    /// fragments' shared generic verb, since these six actions already have
    /// real per-action verbs (`guaranteed_state.rule.create`, `.rule.update`,
    /// `.baseline.create`, `.baseline.deploy`, `.baseline.update`,
    /// `.baseline.delete`) to extend rather than fork a seventh. `operation`
    /// is the RBAC operation this specific route actually gates on
    /// ("Write"/"Push"/"Delete") so the A4 `.permission` hint matches the
    /// real gate rather than a copy-pasted placeholder — governance found
    /// that mismatch on several sibling helpers elsewhere in this branch.
    /// Same call/return contract as `deny_service_scoped_` otherwise.
    /// `session_out` (optional) receives the session this guard resolved, so a route that needs
    /// the caller before its gate (the audit-only admission) does not resolve it a second time.
    [[nodiscard]] bool deny_service_scoped_mutation_(const httplib::Request& req,
                                                      httplib::Response& res,
                                                      const std::string& operation,
                                                      const std::string& audit_action,
                                                      const std::string& target_id,
                                                      std::optional<auth::Session>* session_out =
                                                          nullptr) const;

    // -- Fragment renderers (called by route handlers) -------------------------
    std::string render_status_fragment(const std::string& view) const;
    std::string render_guards_fragment() const;
    std::string render_events_fragment(const std::string& type_filter,
                                       const std::string& severity_filter) const;
    std::string render_baselines_fragment() const;

    /// Page-shaped (non-modal) detail render for the full-page routes
    /// /guardian/baseline/<id> and /guardian/guard/<id>. Same data sources as the
    /// modal renderers above, laid out as a stats-forward read page (compliance
    /// hero + tiles + filterable member/device table). Served into the shared
    /// page shell (guardian_page_ui.cpp) via an hx-get on load.
    std::string render_baseline_page_fragment(const std::string& baseline_id) const;
    /// `can_write` / `can_delete` come from ONE render-time permission probe in the
    /// page-fragment route (never from the polled fragments); they only decide
    /// whether the Edit / Delete buttons are drawn. The mutators re-check.
    ///
    /// `scope` is the caller's ADR-0017 scope: `nullopt` = unfiltered (the full page, byte-for-byte
    /// what it was before S3); engaged, EMPTY INCLUDED = the reduced page for a confined caller
    /// (the id as title, no definition, no activity tile, no controls, census, not-implemented
    /// fold and tallies over exactly the in-scope agents). `visible_agents`, when given, receives
    /// the number of device rows the page shows (the audit row's `agents=N`).
    std::string render_guard_page_fragment(
        const std::string& guard_id, bool can_write = false, bool can_delete = false,
        const std::optional<std::vector<std::string>>& scope = std::nullopt,
        std::size_t* visible_agents = nullptr) const;

    std::string render_guard_form_fragment() const;
    std::string render_baseline_form_fragment() const;
    /// The "Edit Baseline" modal form for `baseline_id`, pre-filled with the
    /// Baseline's name + current member-guard names. Empty form if not found.
    std::string render_baseline_edit_form_fragment(const std::string& baseline_id) const;

    /// Apply a STATE-ONLY enable/disable change to one authored Guard and respond
    /// with the re-rendered guards list. No push — the change propagates on the
    /// next Baseline deploy/reconcile. Mode (Watch/Enforce) is immutable, so there
    /// is no mode toggle. Backs `POST /guard/<id>/enabled`.
    /// Guard edit / delete twins of REST PUT / DELETE
    /// /api/v1/guaranteed-state/rules/{id} (same derive_rule_spec, same
    /// immutable Mode, same audit verbs). Called AFTER the route's service-scope
    /// deny, same-site gate and RBAC check; they run the step-up themselves and
    /// answer JSON (the caller is YuzuDialog.request, not htmx), so a failure
    /// carries its real status and the 401 step-up envelope reaches the dialog.
    /// Back `POST /fragments/guardian/guard/<id>/update` and `/delete`.
    void update_guard_action(const httplib::Request& req, httplib::Response& res,
                             const std::string& rule_id);
    void delete_guard_action(const httplib::Request& req, httplib::Response& res,
                             const std::string& rule_id);

    /// Cross-origin gate for the two step-up'd Guard mutators: 403 + a
    /// `csrf_denied` denied audit row when the request is not same-site.
    [[nodiscard]] bool deny_cross_origin_(const httplib::Request& req, httplib::Response& res,
                                          const std::string& audit_action,
                                          const std::string& target_id) const;

    void apply_guard_change(const httplib::Request& req, httplib::Response& res,
                            const std::string& rule_id, bool enabled);

    /// Create a structured Guard from the dashboard create-form POST. Builds the
    /// structured spec from form fields, reuses guardian::derive_rule_spec (the
    /// same validation + canonicalisation the REST create uses — single source),
    /// persists via the store, and responds with a success panel + an
    /// out-of-band guards-list refresh. Validation/store errors return 200 + an
    /// inline banner over the re-rendered form (htmx does not swap 4xx bodies).
    /// Backs `POST /fragments/guardian/guards`.
    void create_guard_from_form(const httplib::Request& req, httplib::Response& res);

    /// Create a Baseline (draft) from the create-form POST: name + selected member
    /// guards. Persists via BaselineStore, responds with a success card + an
    /// out-of-band baselines-list refresh. Validation/store errors return 200 + an
    /// inline banner (htmx does not swap 4xx bodies), matching create_guard_from_form.
    /// Backs `POST /fragments/guardian/baselines`.
    void create_baseline_from_form(const httplib::Request& req, httplib::Response& res);

    /// Deploy (or re-deploy) a Baseline: mark it deployed, bump the policy
    /// generation (so the heartbeat reconcile detects staleness), and fleet-wide
    /// full_sync push the union of all deployed Baselines' enabled member Guards
    /// via push_fn_. Management-group targeting is deferred, so deploy is fleet-
    /// wide for now. Responds with the re-rendered detail panel. Backs
    /// `POST /fragments/guardian/baseline/<id>/deploy`.
    void deploy_baseline(const httplib::Request& req, httplib::Response& res,
                         const std::string& baseline_id);

    /// Save edits to an existing Baseline from the edit-form POST: rename + replace
    /// the member-guard set (preserving lifecycle + deploy stamps). Member changes
    /// to a deployed Baseline take effect on the next Re-deploy. Responds with the
    /// re-rendered detail panel + an out-of-band list refresh. Backs
    /// `POST /fragments/guardian/baseline/<id>`.
    void update_baseline_from_form(const httplib::Request& req, httplib::Response& res,
                                   const std::string& baseline_id);

    /// Delete a Baseline. If it was deployed, bump the policy generation and re-push
    /// the (reduced) deployed-Baseline union fleet-wide so its Guards are removed
    /// from agents no other deployed Baseline still delivers them to. Responds with
    /// an empty detail panel + an out-of-band list refresh. Backs
    /// `POST /fragments/guardian/baseline/<id>/delete`.
    void delete_baseline_action(const httplib::Request& req, httplib::Response& res,
                                const std::string& baseline_id);

    // -- Audit-only admission facts (guardian_audit_only.hpp) -------------------
    // Computed BEFORE the gate for a supervised token only; they read the stores and never write.
    // A failed read is kUnreadable (a retryable 503 at the gate), never an admission.
    /// True when the caller holds GuaranteedState:Read. The facts below read stored rules and
    /// Baselines, and their refusal differs from a permission refusal, so they are computed only
    /// for a caller who could read that state anyway.
    [[nodiscard]] bool may_read_guardian_(const httplib::Request& req) const;
    [[nodiscard]] guardian::AuditFact posted_guards_fact(const httplib::Request& req) const;
    /// An edit: the posted guards, and the members the Baseline holds now (an empty Baseline
    /// counts), since the edit replaces that set.
    [[nodiscard]] guardian::AuditFact baseline_edit_fact(const std::string& baseline_id,
                                                         const httplib::Request& req) const;
    /// The set a deploy of this Baseline would persist and then push: its live members together
    /// with every already-deployed member.
    [[nodiscard]] guardian::AuditFact deploy_set_fact(const std::string& baseline_id) const;

    // -- Dependency pointers (stored by register_routes) -----------------------
    AuthFn auth_fn_;
    PermFn perm_fn_;
    ListReadFn list_read_fn_; // S3: the guard page's read gate (set_list_read_fn)
    AuditFn audit_fn_;
    EmitEventFn emit_event_fn_;
    GuaranteedStateStore* store_{};
    BaselineStore* baseline_store_{};
    AgentsJsonFn agents_json_fn_;
    PushFn push_fn_{};
    yuzu::MetricsRegistry* metrics_{};
    StepUpFn step_up_fn_{};
    std::vector<std::string> csrf_trusted_origins_;
};

} // namespace yuzu::server
