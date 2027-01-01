#pragma once

#include "dispatch_confined_arms.hpp" // #3424/#3511: ConfinedDispatchOutcome -- DispatchFn/CommandDispatchFn return type

#include "stream_budget.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include "api_token_store.hpp"
#include "agent_registry.hpp" // #6065 PR-Q: DispatchDenial -- AuthorizeDispatchFn's error type (as mcp_server.hpp)
#include "approval_manager.hpp"
#include "approval_read_admission.hpp" // ApprovalReadProbeFn (#4654 R8)
#include "approval_read_tier.hpp" // ApprovalTierFn (#4654)
#include "audit_store.hpp"
#include "auth_routes.hpp" // ListReadGate — ADR-0017 list-read gate result type
#include "authz_model.hpp"
#include "dispatch_caller.hpp"
#include "device_token_store.hpp"
#include "dex_perf_model.hpp"
#include "network_api.hpp" // ADR-0031 WS-A4: the public in-process /network API seam
#include "verify_api.hpp" // ADR-0031 WS-A4: the public in-process VERIFY API seam
#include "dex_api.hpp"    // ADR-0031 WS-A4: the public in-process DEX signals API seam
#include "dex_score_policy_writer.hpp" // DexScorePolicyWriteDeps: PUT/DELETE /dex/score-policy
#include "dex_perf_api.hpp" // ADR-0031 WS-A4: the public in-process DEX app-perf-over-time API seam
#include "device_api.hpp" // ADR-0031 WS-A4 wave 2: the public in-process DEVICE API seam
#include "guardian_push_intent.hpp" // #5718: PushIntentFn -- GuardianPushFn's fourth parameter
#include "guardian_api.hpp" // ADR-0031 WS-A4 (ninth family): the public in-process Guardian-read API seam
#include "network_perf_model.hpp"
#include "event_emit.hpp"     // EmitEventFn: the httplib adapter half (execution_mutation.hpp takes only the request-free hook)
#include "execution_mutation.hpp" // cancel/rerun twins: the shared admit-audit-effect sequence + its test seam
#include "execution_tracker.hpp"
#include "guaranteed_state_store.hpp"
#include "instruction_store.hpp"
#include "inventory_store.hpp"
#include "license_store.hpp"
#include "management_group_store.hpp"
#include "product_pack_store.hpp"
#include "quarantine_store.hpp"
#include "rbac_store.hpp"
#include "forensics_visibility.hpp" // ForensicsVisibilityFn (#4990)
#include "response_store.hpp"
#include "result_set_store.hpp"
#include "schedule_engine.hpp"
#include "scoped_gate_outcome.hpp" // ScopedGateFn's return type: the per-device gate's refusal class
#include "live_service_ceiling.hpp" // ServiceCeilingFn: the service-token ceiling over a live kind's pairs
#include "scope_eval_error.hpp" // #4981 PR-2: ScopeEvalError — ScopeEvaluateFn's typed failure surface
#include "scope_engine.hpp"     // #4981 PR-2: yuzu::scope::Expression — ScopeEvaluateFn's parsed-expr param
#include "software_deployment_store.hpp"
#include "mfa_step_up.hpp"
#include "tag_store.hpp"

// W5.1 — `/api/v1/events` JSON SSE consumes the per-execution event bus.
// Forward-declared to avoid pulling the bus header into every TU that
// already includes rest_api_v1.hpp (test fixtures, server.cpp).
//
// **Lifetime contract:** the bus pointer threaded into `register_routes`
// is BORROWED. The caller MUST keep the bus alive until every SSE
// response has fully unwound. This is non-obvious because httplib runs
// the resource-release closure on a worker thread AFTER the handler
// returns — `bus->unsubscribe(...)` in that closure dereferences the
// borrowed pointer. In production this holds because `ServerImpl::stop()`
// joins the httplib worker pool (`web_server_->stop()` +
// `web_thread_.join()` at `server.cpp:1664-1668`) BEFORE resetting the
// bus (`execution_event_bus_.reset()` at `server.cpp:1712`). Note that
// member-declaration order does NOT enforce this — `web_server_` is
// declared before `execution_event_bus_` (`server.cpp:6206` vs `:6247`),
// so destructor-only ordering would tear down the bus FIRST. The
// explicit shutdown sequence is the load-bearing invariant. Any test
// fixture that drops the bus before draining httplib breaks the
// contract, as would removing the explicit `stop()` call. governance
// round R1 security-LOW-3 / cpp-expert-M-1; R2 cpp-expert noted the
// declaration-order inaccuracy and the doc was corrected to cite the
// explicit shutdown sequence.
namespace yuzu::server {
namespace stream_revalidate {
struct StreamAuthorityApi; // #7815: stream_authority_api.hpp
} // namespace stream_revalidate
class ExecutionEventBus;
// Name-anchored per-device Guardian status route borrows the BaselineStore.
// Forward-declared (used only as a pointer in register_routes); the .cpp includes
// baseline_store.hpp for the definition.
class BaselineStore;
// ADR-0016: the typed daily-sync software store backs GET /api/v1/inventory/software.
// Forward-declared (pointer-only in register_routes); the .cpp includes the header.
class SoftwareInventoryStore;
// EnginePrincipalStore backs BOTH surfaces (4.2→4.3 rebase coexistence): the
// PR 4.2 fleet-wide role-assignment routes (/api/v1/engine-principals/{id}/roles,
// which validate the target id before RbacStore::assign_role) capture the
// register_routes PARAM; the PR 4.3 lifecycle routes (/api/v1/engine-principals)
// use the MEMBER threaded via set_engine_principal_store. Forward-declared;
// the .cpp includes engine_principal_store.hpp.
class EnginePrincipalStore;
class AccessReviewGrantOwner; // #6969, borrowed (access-review grant population)
class CollectionSettingsOrphanOwner; // #7274, borrowed (reaps a deleted group's collection settings)
// Periodic Access Reviews (SOC 2 CC6.2). AccessReviewStore is the campaign
// persistence (open/attest/close); DirectorySync is optional read-model
// enrichment (user email best-effort). Both forward-declared (pointer-only in
// register_routes); the .cpp includes access_review_store.hpp /
// directory_sync.hpp. AuthDB is already forward-declared by the
// <yuzu/server/auth_types.hpp> include above.
class AccessReviewStore;
class DirectorySync;
}

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <expected>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yuzu::server::auth {
class AuthManager;
}

namespace yuzu::server {

namespace detail {
// --- /api/v1/dex/devices/{id}/live tuning (TEST SEAM, not a request knob) ---
// The synchronous live-read handler bounds its blast radius with a bounded poll. The poll
// budget defaults to its production value; unit tests lower it to exercise the 504 (timeout)
// branch without a ~20s wall. The concurrency cap is not a seam: it is the `kLiveRead` surface of
// the shared held-open `StreamBudget` (per principal `kPerPrincipalLiveRead`, across principals
// `kLiveReadSurfaceCap`), so a test exercises it by passing a budget of its own.
std::atomic<int>& live_poll_max_polls();   // default 40
std::atomic<int>& live_poll_interval_ms(); // default 500
// How long after an ok first command a two-command kind (process_tree) keeps reading its second
// command (live_read_poll.hpp `LivePairLimits::secondary_grace`), in ms. Default 3000.
std::atomic<int>& live_pair_grace_ms();
// DELETE /api/v1/quarantine/{agent_id}: how many times (one per live_poll_interval_ms) the handler
// reads the device's reply to its firewall.release before answering 202. Same seam, same reason.
std::atomic<int>& release_confirm_max_polls(); // default 10
// TEST SEAM, in the pattern of the two above and never set outside tests: called by the DELETE
// handler's reply wait before every poll after the first, just ahead of the interval sleep. A test
// stores the device's reply from it, so a reply that arrives BETWEEN polls (the late confirmation,
// #7584a) is produced without a thread or a sleep. Empty in production. Unlike the atomics above it
// is not synchronised: set it only while no request is in flight (the tests run the handler on
// their own thread through TestRouteSink).
std::function<void()>& release_confirm_pause_hook();
} // namespace detail

/// Versioned REST API v1 — registers all /api/v1/ routes on the httplib::Server.
class RestApiV1 {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// Per-device-scoped permission check (mirrors DeviceRoutes::ScopedPermFn): a
    /// global grant passes fleet-wide, otherwise the principal must hold the
    /// permission via a management group the agent is in. Per-device REST reads gate
    /// on this so a management-group-scoped operator is not fail-closed out of
    /// devices they can legitimately see. The empty/default `{}` exists ONLY for
    /// source-stability of the other (unrelated) call sites — a route that requires
    /// this gate treats an unwired fn as misconfiguration and FAILS CLOSED (503); it
    /// does NOT silently fall back to the flat PermFn (that would re-introduce the
    /// group-scoped lockout this typedef exists to fix). See the device-compliance
    /// route in rest_api_v1.cpp for the fail-closed contract.
    using ScopedPermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation,
                           const std::string& agent_id)>;
    /// #6065 PR-Q: the shared dispatch chokepoint's PRE-DISPATCH dry run
    /// (`classify_and_authorize_dispatch`): given the caller and a
    /// (plugin, action) pair it answers the capability row or a typed
    /// `DispatchDenial`. The identical type to `McpServer::AuthorizeDispatchFn`
    /// (server.cpp static_asserts it), and server.cpp hands BOTH a copy of the
    /// SAME closure -- a route-local binder here would be a drift between the
    /// two surfaces. FAIL-CLOSED
    /// contract: a route that requires it answers 500 when it is unwired,
    /// never "no gate". The empty/default `{}` exists ONLY for source-stability
    /// of the other (unrelated) call sites. Consumers: POST and DELETE
    /// /api/v1/quarantine.
    using AuthorizeDispatchFn = std::function<std::expected<yuzu::server::CommandCapability,
                                                             yuzu::server::detail::DispatchDenial>(
        const yuzu::server::DispatchCaller& caller, std::string_view plugin,
        std::string_view action)>;
    /// agent_id -> hostname over the device table's roster (the 30-day roster, offline devices
    /// included — the same read the dashboard's Software devices table uses), one call per page.
    /// Consumers: the `hostname` field of GET /api/v1/inventory/software[/components] rows.
    /// Set via `set_hostnames_fn` (below), BEFORE `register_routes()`; `{}` leaves those
    /// hostnames `null` (unknown).
    using HostnamesFn = std::function<std::unordered_map<std::string, std::string>()>;
    /// The per-device scoped gate (`AuthRoutes::require_scoped_permission_outcome`) WITH its
    /// refusal class: the gate writes its own response and audit row, and returns why it refused
    /// so a route can tell a denial from an unavailable or degraded authorization read. Sole
    /// consumer: POST /api/v1/echo/retention-paused/purge. Set via `set_scoped_gate_fn` (below),
    /// BEFORE `register_routes()`; unset makes that route answer its fail-closed 500
    /// `scope gate not configured`.
    using ScopedGateFn = std::function<yuzu::server::ScopedGateOutcome(
        const httplib::Request&, httplib::Response&, const std::string& securable_type,
        const std::string& operation, const std::string& agent_id)>;
    /// ADR-0017 admit-then-filter list-read gate for a list/fan-out route
    /// over per-agent data (`AuthRoutes::require_list_read`). Unlike PermFn/
    /// ScopedPermFn (bool: caller re-derives the session separately if
    /// needed), this returns a `ListReadGate` carrying `admitted`, the
    /// resolved `scope` (nullopt = unfiltered; engaged, incl. empty, INV-2 =
    /// filter to exactly these agents), and the resolved `session`. This
    /// MUST be the route's SOLE authorization gate — never stacked with
    /// PermFn (require_permission's check_permission never consults
    /// ManagementGroupStore, so the two gates do not compose; see
    /// require_list_read's doc comment). The empty/default `{}` exists ONLY
    /// for source-stability of unrelated call sites — a route that requires
    /// this gate treats an unwired fn as misconfiguration and FAILS CLOSED
    /// (503), mirroring ScopedPermFn's contract above.
    using ListReadFn =
        std::function<ListReadGate(const httplib::Request&, httplib::Response&,
                                   const std::string& securable_type,
                                   const std::string& operation)>;
    /// #3290 Phase 2 — the injected-callback twin of `AuthRoutes::require_fleet_read`
    /// (see `authz::FleetReadGate`'s doc comment, authz_gates.hpp, for why this is a
    /// plain fakeable aggregate rather than `ListAuthority` itself). MUST be the
    /// route's SOLE authorization gate — never stacked with `PermFn` for the same
    /// `(securable_type, operation)` (the identical BLOCKING defect `ListReadFn`
    /// above exists to avoid; `require_fleet_read`'s own doc comment has the
    /// falsifier). The empty/default `{}` exists ONLY for source-stability of
    /// unrelated call sites — a route that requires this gate treats an unwired fn
    /// as misconfiguration and FAILS CLOSED (503), mirroring `ListReadFn`'s contract.
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;
    /// #4033 (#2146 Batch A) — the raw AgentRegistry snapshot, SAME shape/
    /// SAME underlying call as MCP's `AgentsJsonFn`/`agents_fn()`
    /// (`registry_.to_json_obj()`, 5 fields per agent: agent_id/hostname/os/
    /// arch/agent_version). `GET /api/v1/devices`/`GET /api/v1/devices/{id}`
    /// filter this UNFILTERED snapshot themselves via `fleet_read_fn`'s
    /// returned scope (`authz::in_scope`) — deliberately NOT the dashboard's
    /// own `get_visible_agents_json`-style pre-filtered `DevicesFn`
    /// (`DeviceRoutes`), whose management-group-only join lacks
    /// `require_fleet_read`'s service-scope/elevated/engine/mcp_tier caller-
    /// class branches (see the route's own comment in rest_api_v1.cpp).
    /// Empty/default `{}` = the two routes answer 503 (misconfiguration).
    using AgentsJsonFn = std::function<nlohmann::json()>;
    /// #4983 — presence-merged agent-id existence check for `POST
    /// /api/v1/result-sets`'s caller-supplied `device_ids[]`. Deliberately
    /// NOT `AgentsJsonFn` above: `AgentsJsonFn` is backed by
    /// `AgentRegistry::to_json_obj()`, which is LOCAL-REPLICA-ONLY, whereas
    /// this is backed by `AgentRegistry::all_ids()`, which additionally
    /// merges in any cross-replica agent known only via presence
    /// (`configure_presence`/`live_presence()`, HA WS-5, ADR-2002 §7a) — the
    /// SAME domain `evaluate_scope`'s `ScopePopulation::Fleet` path and every
    /// real dispatch already use. #4981 (PR-3) fixed exactly this local-vs-
    /// presence domain mismatch on the sibling `scope/preview` route; using
    /// `AgentsJsonFn`'s local-only snapshot here would reintroduce the same
    /// bug class one route over — a real device known only via presence
    /// would be wrongly rejected as nonexistent. Called ONCE per request
    /// (never per supplied id) and the result cached in an
    /// `unordered_set` for O(1) per-id membership checks — the
    /// `device_ids[]` array can be up to `ResultSetStore::kMaxMembersPerSet`
    /// entries, so a per-id backing call would be its own DoS. Empty/default
    /// `{}` = the route answers 503 when `device_ids` is non-empty
    /// (misconfiguration), same fail-closed contract as `FleetReadFn`/
    /// `ScopeEvaluateFn`. Set via `set_all_agent_ids_fn` (below), BEFORE
    /// `register_routes()`.
    using AllAgentIdsFn = std::function<std::vector<std::string>()>;
    /// #4981 PR-2 — `POST /api/v1/scope/preview`'s SOLE scope-evaluation
    /// callback: a thin closure over `AgentRegistry::evaluate_scope` with the
    /// caller's tag/custom-properties/result-set stores already bound (see
    /// `scope_preview.hpp`'s own `ScopeEvaluateFn` doc comment — the SAME
    /// binding shape `command_routes.cpp`'s Scope arm and
    /// `wire_and_dispatch_confined` (dispatch_scope_ladder.hpp) already use).
    /// Injected rather than threading `AgentRegistry*`/`ResultSetStore*`/
    /// `CustomPropertiesStore*` raw pointers into this route class, matching
    /// the codebase convention of injecting `Fn`-typed closures over stores
    /// rather than the stores themselves (keeps `AgentRegistry`/
    /// `CustomPropertiesStore` out of this class entirely). Set via
    /// `set_scope_evaluate_fn` (below), BEFORE `register_routes()`. Unset
    /// (`{}`, the default) makes the route FAIL CLOSED (503), same contract
    /// as `FleetReadFn`/`ListReadFn` above.
    using ScopeEvaluateFn = std::function<std::expected<std::vector<std::string>, ScopeEvalError>(
        const yuzu::scope::Expression&, const std::string& principal)>;
    /// #4033 — D3 Response:Read-visible agent SET resolver for the create-
    /// group agent-count preview (`GET /api/v1/management-groups/agent-count-
    /// preview` + its MCP twin), mirroring `DashboardRoutes::VisibleSetFn`
    /// EXACTLY (same doc contract: `nullopt` = caller sees all agents —
    /// RBAC legacy-open or a global `Response:Read` grant; a present-but-
    /// EMPTY set = fail-closed on a degraded store, never silently widened
    /// to `nullopt`). Anchored on `Response:Read`, not `Infrastructure:Read`
    /// — reusing `fleet_read_fn`'s `Infrastructure`-anchored scope here would
    /// hand a global-Response:Read holder a stricter view than the fragment
    /// this route twins (`/fragments/create-group-form`) already gives them.
    /// Callers additionally short-circuit to `nullopt` for an ELEVATED
    /// session (JIT full-fleet view — `auth::is_elevated`), matching
    /// `DashboardRoutes::resolve_visible_scope(const auth::Session&)`
    /// exactly; this fn itself is the username-only half. Empty/default `{}`
    /// = legacy-open (`nullopt`), matching an unwired `DashboardRoutes`
    /// fixture's behaviour.
    using ResponseVisibleSetFn =
        std::function<std::optional<std::set<std::string>>(const std::string& username)>;
    /// Per-agent Response-scope predicate for the fan-out response/execution
    /// readers (e.g. GET /api/v1/executions/{id}/visualization, which charts an
    /// instruction's responses across every agent that replied). Returns true
    /// iff `username` may see `agent_id`'s rows via a management group. A FILTER,
    /// not a gate: it writes no response and is invoked per result row to drop
    /// out-of-scope agents before the chart transform, exactly mirroring the MCP
    /// query_responses scope fn (server.cpp wires the SAME check_scoped_permission
    /// chokepoint, bound to ("Response","Read")). Empty/default `{}` = no filter
    /// (legacy-open, matching the MCP default + require_scoped_permission) —
    /// production wires it from server.cpp. NOTE (#1634): this filter is the
    /// FOUNDATION for management-group scoping but is INERT under the current global
    /// `Response:Read` gate — a global holder passes the gate and check_scoped_permission's
    /// global step then admits every agent (no-op), while a management-group-confined
    /// operator is 403'd at the gate before this runs. Its only active effect today is
    /// failing CLOSED on a corrupt/load-failed rbac.db. It becomes effective once the
    /// admit-then-filter gate for fan-out reads lands (the remaining #1634 work).
    using ResponseScopeFn =
        std::function<bool(const std::string& username, const std::string& agent_id)>;
    /// #1788: derives the caller's dispatch-confinement VisibleSet (nullopt =
    /// unfiltered, present-empty = deny-all — ADR-0033 §1), the SAME primitive
    /// `ServerImpl::derive_exec_visible` feeds into `/api/command` and every MCP
    /// dispatch surface. EVERY dispatching route in this file derives from it;
    /// what an unwired callback means differs by route CLASS, and the difference
    /// is deliberate:
    ///
    ///   - Routes whose primary authorization is the per-target `scoped_perm_fn`
    ///     gate (POST /api/v1/bundles, the Echo retention purge, the live device
    ///     query) thread this in as a SECOND, independent confinement check —
    ///     defense-in-depth. Unwired substitutes a present-EMPTY set (deny-all),
    ///     NEVER nullopt: ADR-0033 §1 forbids reading a missing derivation as
    ///     "no filter". `scoped_perm_fn` already 500s when IT is unwired, so the
    ///     primary gate reports the misconfiguration.
    ///   - The async result-set producers (`from-echo-query`,
    ///     `from-instruction-result`, `{id}/re-eval`) admit on a bare GLOBAL
    ///     `perm_fn("Execution","Execute")` and dispatch by scope/broadcast, so
    ///     this derivation is their ONLY per-device authorization — the PRIMARY
    ///     gate. Unwired there is a server misconfiguration and answers an
    ///     audited 500, matching how those routes' siblings treat a missing
    ///     `scoped_perm_fn`, rather than silently reporting "no agents reached".
    ///
    /// A test harness wanting genuinely unfiltered dispatch wires a callback
    /// that RETURNS nullopt; leaving the callback empty is not a synonym for it.
    using ExecVisibleFn = std::function<yuzu::server::authz::VisibleSet(const auth::Session&)>;
    /// Audit-event callback. Returns true iff the event was persisted
    /// (or the deployment runs audit-off — both look the same to a
    /// caller, see `AuthRoutes::audit_log` doc). Returns false on a
    /// silent persistence failure (audit DB locked / disk full /
    /// corruption). SOC 2 CC6.6 evidence-emitting handlers MUST capture
    /// this return and surface partial-success on the response so
    /// operators don't read a "201 Created" / "200 OK" as compliance
    /// evidence the audit row landed (HIGH-2 on PR #883, UP-H1 on
    /// PR W1.1). Pre-PR #883 this typedef was `void(...)`; existing
    /// call sites that fire-and-forget continue to work — the bool is
    /// just discarded.
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    using TagPushFn = std::function<void(const std::string& agent_id, const std::string& key)>;
    /// Guardian rule push fan-out (contract step 3 / G12): resolve the scope →
    /// in-scope agents, build the GuaranteedStatePush from the store, and deliver via
    /// the agent dispatch path. Returns the number of agents pushed to, or -1 on an
    /// invalid scope expression. Injected from server.cpp where the registry/scope live.
    /// `emit_verdicts` (#5718) is the per-push census-resync flag: it asks each agent for a
    /// fresh verdict from every healthy, unchanged rule. It rides GuaranteedStatePush field 4
    /// and is never persisted.
    ///
    /// `on_intent` (#5718, G8-CO-B): called ONCE by the fan-out with the resolved target list,
    /// after every read the push depends on and before the first send; the route writes its
    /// `attempted` audit row from it (guardian_push_intent.hpp). It returning false (the row
    /// could not be stored; the route has already answered 503) makes the fan-out send nothing
    /// and return `guardian::kPushAuditRefused` (-3). An empty `on_intent` is skipped.
    using GuardianPushFn = std::function<int(const std::string& scope, bool full_sync,
                                             bool emit_verdicts,
                                             const guardian::PushIntentFn& on_intent)>;
    // ADR-0031 WS-A4 (fifth family): the former `DexFleetFn` register_routes
    // param is RETIRED. The DEX read handlers now route through the `DexApi`
    // seam, which obtains the fleet denominator via its OWN FleetFn (wired into
    // make_local_dex_api in server.cpp) — so no fleet provider is threaded into
    // register_routes anymore. (DexRoutes' dashboard fragments still use their
    // own fleet provider directly; that rewire is deferred, ISSUE #4576.)
    // #4035 hardening (governance) introduced a bespoke `DexVisibleFn`
    // resolver for GET /api/v1/dex/app, GET /api/v1/dex/overview, and GET
    // /api/v1/dex/signals/{obs_type} — retired (WS-A4 PR-1 fix round, sec-1):
    // the bare `perm_fn(GuaranteedState:Read)` gate in front of it used
    // `RbacStore::check_permission`, which resolves GLOBAL roles only and
    // never consults `ManagementGroupStore` — a management-group-confined-
    // only operator was 403'd by `perm_fn` before this resolver ever ran, so
    // the confinement it computed was dormant on every admitted call (sec-1),
    // and an elevated admin got the BASE identity's narrowed/empty set
    // instead of an unfiltered read (sec-2). A later fix round tried gating
    // all three onto `FleetReadFn` (`AuthRoutes::require_fleet_read`,
    // ADR-0017) instead, but every value these three routes return —
    // `devices[]`/`top_devices[]` INCLUDED, since those lists are built by a
    // query that runs a fleet-wide LIMIT before any per-caller filter — is a
    // FLEET-WIDE AGGREGATE (ADR-0017 INV-3 violation if narrowed per caller
    // without confining the aggregate math itself), so per the WS-A4 PR-1
    // decision all three REVERTED to base gating: a bare `perm_fn`
    // (`GuaranteedState:Read`, a global grant; with RBAC off, any authenticated non-service/non-engine session only —
    // NEVER management-group-confined) plus each route's own
    // `deny_fleet_wide_service_scoped` call. `DexApi::app`/`overview`/
    // `signal_detail` no longer take a `visible` parameter at all — there is
    // no per-caller confinement resolver on these three routes, dormant or
    // otherwise, to keep in sync with anything.

    /// Outcome of a session-revocation REST call. `cookie_sessions_revoked`
    /// is the number of in-memory cookie sessions wiped (the operationally
    /// meaningful "active session" count). `api_tokens_revoked` is the
    /// number of API tokens marked revoked for the principal — non-zero
    /// only when the caller asked for full-principal revocation
    /// (`/me`'s "Sign out everywhere"; admin force-logout deliberately
    /// leaves automation tokens intact). `db_persisted` reports whether
    /// the AuthDB DELETE for cookie sessions succeeded; `api_tokens_db_persisted`
    /// reports the SAME for the API-token revoke leg — kept as its OWN field
    /// rather than folded into `db_persisted`, because the two writes hit
    /// independent stores (AuthDB vs `api_token_store`) and either can fail
    /// alone. When EITHER is false the caller MUST surface it in the audit row
    /// (a "success" row hiding a failed API-token revoke tells an operator who
    /// revoked a stolen laptop that every credential died when it did not —
    /// fictional CC6.3/CC6.6 evidence, and the exact failure ADR-0030 §Posture
    /// forbids). `api_tokens_db_persisted` is vacuously true when API-token
    /// revocation was not requested (the admin force-logout path).
    struct SessionRevokeResult {
        std::size_t cookie_sessions_revoked{0};
        std::size_t api_tokens_revoked{0};
        bool db_persisted{true};
        bool api_tokens_db_persisted{true};
    };

    /// Carrier for the audit-emission outcome on a session-revocation
    /// response. Populated by the handler from the AuditFn return value
    /// (and an exception try/catch). Distinct from `SessionRevokeResult`
    /// because the audit emission happens AFTER the revoke primitive
    /// completes — operator's "stop NOW" still takes effect even when
    /// the SOC 2 evidence row is lost (HIGH-2 on PR #883).
    struct AuditEmission {
        bool emitted{true};
        // True iff AuditFn threw — distinguishes silent persist failure
        // from an exception path. Both produce `emitted=false` and the
        // `Sec-Audit-Failed: true` response header; the `threw` flag is
        // only surfaced in the spdlog trail.
        bool threw{false};
    };

    /// Revoke every credential bearing a username — cookie sessions
    /// (`AuthManager::invalidate_user_sessions`) and, when
    /// `revoke_api_tokens=true`, the user's API tokens (closes UP-13:
    /// "Sign out everywhere" must mean everywhere, not just browser
    /// cookies). Empty/missing callback = endpoint returns 503.
    using SessionRevokeFn =
        std::function<SessionRevokeResult(const std::string& username, bool revoke_api_tokens)>;

    /// Clear a user's account-lockout counter (admin unlock — SOC 2 CC6.3).
    /// Wraps `AuthDB::clear_account_lockouts` (password lockout AND MFA failure budget) so RestApiV1 stays decoupled from
    /// AuthDB (same injection pattern as SessionRevokeFn). Returns true when
    /// the underlying auth.db write succeeded. Empty/missing callback =
    /// `POST /api/v1/users/<name>/unlock` returns 503.
    using LockoutClearFn = std::function<bool(const std::string& username)>;

    /// PR 4.3 — wraps `AuthDB::user_exists` so RestApiV1 stays decoupled from
    /// AuthDB (same injection pattern as `SessionRevokeFn`/`LockoutClearFn`
    /// immediately above). Used by the engine-principal create/transfer-owner
    /// routes to validate an owner-FK (`owner_username`/`new_owner`) against
    /// the real user store BEFORE the mutating store call — an engine
    /// principal's owner must be a named, existing human
    /// (`docs/auth-engine-principals-design.md` §3.1). Empty/unset callback
    /// = those routes cannot verify the FK and fail closed (503), same
    /// posture as every other unwired-Fn call site in this file.
    using UserExistsFn = std::function<bool(const std::string& username)>;

    /// Command dispatch callback — sends a CommandRequest to agents via gRPC
    /// and returns (command_id, agents_reached). Identical signature to
    /// `WorkflowRoutes::CommandDispatchFn`; the server threads the SAME hoisted
    /// caller-carrying closure (`command_dispatch_caller_fn`) into both, so
    /// every REST dispatch surface narrows to the caller's reach through the one
    /// `dispatch_confined_arms` seam. The trailing `execution_id` is registered
    /// command_id→execution_id BEFORE any RPC so FAST loopback agents can't
    /// reply before the mapping lands (UP2-4). Empty callback leaves the async
    /// producer routes returning 503.
    ///
    /// #1788 / the review finding this signature exists to make impossible: the
    /// trailing `exec_visible` is NOT optional. `RestApiV1` was previously
    /// handed the 6-arg SYSTEM closure, which hardcodes `exec_visible=nullopt`
    /// (unfiltered — correct for background engines, never for an operator
    /// surface), and the async result-set producers dispatched through it — so
    /// a service-scoped token admitted by the global `Execution:Execute` gate
    /// reached the WHOLE fleet. The fix is not a check bolted onto those
    /// routes: it is that no unconfined closure is reachable from this class
    /// any more, so a future dispatch caller cannot pick the wrong one.
    ///
    /// Callers MUST NOT pre-intersect their own target list — resolution stays
    /// here, the intersection belongs to `dispatch_confined_arms` (see that
    /// header's docstring on why a second copy is the drift class). Broadcast
    /// and scope arms could not be confined route-locally in any case: the
    /// candidate set lives in the server's AgentRegistry, not in this file.
    /// PR1.9c: the trailing parameter carries the CALLER (identity + visible
    /// set), not the visible set alone. It has to:
    /// `ServerImpl::build_classified_command` refuses an empty
    /// `DispatchCaller::principal` as `AnonymousOperator` BEFORE the
    /// legacy-open/RBAC-off bypass, so a VisibleSet-only signature left every
    /// REST dispatch here undeliverable — reported as `503 "device offline"` on
    /// a healthy connected agent. The other three dispatch surfaces (MCP,
    /// dashboard, workflow) were widened by PR1.9b′; this one was deferred at
    /// the time, and that deferral WAS the defect rather than a boundary.
    using CommandDispatchFn = std::function<yuzu::server::ConfinedDispatchOutcome(
        const std::string& plugin, const std::string& action,
        const std::vector<std::string>& agent_ids, const std::string& scope_expr,
        const std::unordered_map<std::string, std::string>& parameters,
        const std::string& execution_id, const yuzu::server::DispatchCaller& caller)>;

    /// Production overload — constructs an HttplibRouteSink and delegates
    /// to the sink-based overload below.
    ///
    /// `metrics_registry` (optional, may be null) — when non-null the token-
    /// create handlers increment `yuzu_secure_random_failure_total{site=...}`
    /// on CSPRNG entropy-exhaustion failures so SRE on-call has a paging
    /// signal short of grepping audit logs (sre-1 on PR W1.1).
    void register_routes(
        httplib::Server& svr, AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
        RbacStore* rbac_store, ManagementGroupStore* mgmt_store, ApiTokenStore* token_store,
        QuarantineStore* quarantine_store, ResponseStore* response_store,
        InstructionStore* instruction_store, ExecutionTracker* execution_tracker,
        ScheduleEngine* schedule_engine, ApprovalManager* approval_manager, TagStore* tag_store,
        AuditStore* audit_store, TagPushFn tag_push_fn = {},
        InventoryStore* inventory_store = nullptr, ProductPackStore* product_pack_store = nullptr,
        SoftwareDeploymentStore* sw_deploy_store = nullptr,
        DeviceTokenStore* device_token_store = nullptr, LicenseStore* license_store = nullptr,
        GuaranteedStateStore* guaranteed_state_store = nullptr,
        yuzu::MetricsRegistry* metrics_registry = nullptr, SessionRevokeFn session_revoke_fn = {},
        ExecutionEventBus* execution_event_bus = nullptr,
        ResultSetStore* result_set_store = nullptr, CommandDispatchFn command_dispatch_fn = {},
        StepUpFn step_up_fn = {}, GuardianPushFn guardian_push_fn = {},
        DexPerfFn dex_perf_fn = {},
        // ADR-0031 WS-A4: the public in-process /network API seam (replaces
        // the former NetPerfFn ad-hoc provider) — the SAME instance the
        // /network dashboard fragments and the MCP network tools call, so
        // REST, dashboard and MCP can never disagree.
        std::shared_ptr<const NetworkApi> network_api = nullptr,
        LockoutClearFn lockout_clear_fn = {},
        // Name-anchored per-device Guardian status route (appended as a trailing
        // optional dep to keep every existing register_routes call site source-stable).
        BaselineStore* baseline_store = nullptr, ScopedPermFn scoped_perm_fn = {},
        // ADR-0016: typed installed-software store for GET /api/v1/inventory/software
        // (trailing optional dep; MUST be wired from server.cpp). Its per-agent scope
        // predicate is `fleet_read_fn` below (#3290 Phase 2) — the route's own
        // require_fleet_read gate replaced the retired InventoryScopeFn.
        SoftwareInventoryStore* software_inventory_store = nullptr,
        // #1634: per-agent Response-scope predicate for the fan-out response
        // readers (visualization). Trailing optional dep; MUST be wired from
        // server.cpp — `{}` scope = unfiltered fan-out read.
        ResponseScopeFn response_scope_fn = {},
        // PR 4.2 (design §4.1) — backs the fleet-wide engine role-assignment
        // authoring surface (/api/v1/engine-principals/{id}/roles). Trailing
        // optional dep; nullptr leaves the assign/unassign routes answering
        // 503 (list still works if rbac_store is wired — it doesn't need
        // this store).
        EnginePrincipalStore* engine_principal_store = nullptr,
        // Periodic Access Reviews (SOC 2 CC6.2) — the campaign store plus the
        // read-model deps `build_access_review` needs. Trailing optional deps;
        // `access_review_store == nullptr` leaves the whole /api/v1/access-reviews
        // family answering 503. `auth_db`/`directory_sync` are REQUIRED/OPTIONAL
        // respectively per access_review_model.hpp's own contract (auth_db unset
        // fails the export; directory_sync unset just degrades user email
        // enrichment) — `rbac_store`/`engine_principal_store`/`token_store` above
        // double as the other three read-model deps, so no new params for those.
        AccessReviewStore* access_review_store = nullptr, AuthDB* auth_db = nullptr,
        DirectorySync* directory_sync = nullptr,
        // ADR-0034: THE shared admission budget for held-open responses. GET /api/v1/events
        // pins an httplib worker for the life of the subscription, so it leases from the same
        // counter as every other streaming surface. nullptr = no admission control (tests).
        yuzu::server::detail::StreamBudget* stream_budget = nullptr,
        // #1788 defense-in-depth: see ExecVisibleFn's doc comment above. Trailing
        // optional dep; `{}` preserves the pre-existing unfiltered-VisibleSet
        // behaviour on POST /api/v1/bundles.
        ExecVisibleFn exec_visible_fn = {},
        // ADR-0017: the fleet guaranteed-state status route's SOLE authorization
        // gate (see ListReadFn's doc comment above). Trailing optional dep; `{}`
        // makes the route FAIL CLOSED (503) rather than silently fall back to
        // perm_fn — an unwired gate is misconfiguration, not "no filter".
        ListReadFn list_read_fn = {},
        // #3290 Phase 2: GET /api/v1/inventory/software's SOLE authorization gate
        // (see FleetReadFn's doc comment above). Trailing optional dep; `{}` makes
        // the route FAIL CLOSED (503), same contract as list_read_fn.
        FleetReadFn fleet_read_fn = {},
        // #4033 (#2146 Batch A): GET /api/v1/devices[/{id}]'s raw registry
        // snapshot (see AgentsJsonFn's doc comment above). Trailing optional
        // dep; `{}` makes both routes FAIL CLOSED (503).
        AgentsJsonFn agents_fn = {},
        // #4033: GET /api/v1/management-groups/agent-count-preview's D3
        // Response:Read scope resolver (see ResponseVisibleSetFn's doc
        // comment above). Trailing optional dep; `{}` = legacy-open.
        ResponseVisibleSetFn response_visible_set_fn = {},
        // ADR-0031 WS-A4 #4250: the public in-process VERIFY API seam (replaces
        // the former AppPerfCohortFn-in-AppPerfProviders ad-hoc cohort provider
        // for GET /api/v1/dex/perf/compare) — the SAME instance the /auto VERIFY
        // dashboard fragments and the MCP compare_app_perf_versions tool call,
        // so REST/dashboard/MCP can never disagree. nullptr = the route answers
        // 503 (provider unwired), same degrade as the retired cohort provider.
        std::shared_ptr<const VerifyApi> verify_api = nullptr,
        // ADR-0031 WS-A4 wave 2: the public in-process DEVICE API seam — backs
        // GET /api/v1/devices[/{id}] (replaces the raw `agents_fn` read on
        // this pair only). #4981 PR-2: `agents_fn` no longer has a live
        // consumer in this file — `POST /api/v1/scope/preview` now sources
        // matches from `scope_evaluate_fn_` (a real `AgentRegistry::evaluate_scope`
        // closure) rather than a locally pre-filtered agent snapshot; the
        // parameter stays for source-stability of existing callers/tests. The
        // SAME instance `DeviceRoutes`/MCP `list_agents`+`get_agent_details`
        // use, so REST/dashboard/MCP can never disagree on device identity data.
        // nullptr = both routes answer 503 (provider unwired).
        std::shared_ptr<const DeviceApi> device_api = nullptr,
        // ADR-0031 WS-A4 (fifth family): the public in-process DEX signals API
        // seam — backs the GuaranteedStateStore-backed GET /api/v1/dex/*
        // signal/experience reads (the SAME instance the MCP DEX signal tools
        // use). The DEX signal handlers REQUIRE it: nullptr → those routes
        // answer 503, equivalent to the old `!guaranteed_state_store` readiness
        // guard (server.cpp wires this iff the store is present).
        std::shared_ptr<const DexApi> dex_api = nullptr,
        // ADR-0031 WS-A4 (sixth family): the public in-process DEX app-perf-
        // over-time API seam — backs the 9 GET /api/v1/dex/perf/* resources
        // (minus /compare, VerifyApi's) + GET /api/v1/dex/devices/{id}/app-perf
        // (the SAME instance the MCP DEX perf tools and the dashboard
        // fragments use, #4626). REQUIRED: nullptr → those routes answer 503,
        // equivalent to the old `!dex_perf_fn`/`!app_perf_providers.<member>`
        // readiness guards. Unlike dex_api above, server.cpp constructs this
        // UNCONDITIONALLY (never null) — each backing store pointer is
        // checked individually inside the impl, matching the old per-lambda
        // null-checks, so the route guard is defense-in-depth, never expected
        // to fire. `AppPerfProviders` (the pre-seam bundle) is retired.
        std::shared_ptr<const DexPerfApi> dex_perf_api = nullptr,
        // ADR-0031 WS-A4 (ninth family): the public in-process Guardian-read
        // API seam — backs 8 of the 9 GET /api/v1/guaranteed-state/*
        // resources (the SAME instance the MCP Guardian tools use;
        // `schemas` stays outside the seam, store-free — see
        // guardian_api.hpp). server.cpp constructs this UNCONDITIONALLY
        // (never null) — each of the two backing store pointers is checked
        // INDIVIDUALLY inside the impl (guardian_api.cpp), mirroring
        // dex_perf_api's own multi-dependency posture: a null
        // `guaranteed_state_store_` degrades every method, a null
        // `baseline_store_` degrades ONLY device_compliance. The
        // `!guardian_api` guard the 8 routes still carry is therefore
        // defense-in-depth only, matching the pre-seam
        // `!guaranteed_state_store` guard's practical behaviour.
        // `guaranteed_state_store` above stays wired too, for the
        // rule/baseline MUTATORS this seam does not cover.
        std::shared_ptr<const GuardianApi> guardian_api = nullptr,
        // #5047: closes the cross-transport MCP-tier bypass on the 4
        // result-set write routes (create/pin/unpin/delete), which have no
        // `perm_fn`/RBAC gate at all (ownership-only by design — see
        // TierPolicyFn's doc comment in auth_routes.hpp). Trailing optional
        // dep; `{}` fails closed (503) for a TIERED caller and passes
        // through for an untiered one — see TierPolicyFn's own contract.
        TierPolicyFn tier_policy_fn = {},
        // #6065 PR-Q: see AuthorizeDispatchFn's doc comment above. Trailing optional
        // dep; `{}` makes POST and DELETE /api/v1/quarantine FAIL CLOSED (500) -- an unwired
        // chokepoint is misconfiguration, not "no gate".
        AuthorizeDispatchFn authorize_dispatch_fn = {},
        // #7815: the stream authority seam of GET /api/v1/events (recheck, close audit, clock,
        // cadence). Trailing optional dep; MUST be wired from server.cpp. Null makes the route
        // answer 503 at attach: an unwired seam is a misconfiguration, never "no recheck".
        std::shared_ptr<const stream_revalidate::StreamAuthorityApi> stream_authority_api =
            nullptr);

    /// Sink-based overload — used by tests to register routes against an
    /// in-process TestRouteSink so dispatch happens without httplib::Server's
    /// TSan-hostile acceptor thread (#438).
    ///
    /// `step_up_fn` (PR2, optional) - the in-handler MFA step-up check on the
    /// high-risk REST / Settings handlers (token create/revoke, session revoke,
    /// Guardian rule create/update/delete/push, software package create,
    /// software deploy start, user delete/role-change, and the engine-principal
    /// and RBAC assignment routes). The routes that need step-up are classified
    /// in step_up_policy.hpp; for those, the central check in the post-read
    /// stage `server.cpp` installs (step_up_gate.hpp) evaluates the same decision
    /// BEFORE the handler runs, ahead of the handler's own permission and
    /// its own cross-site copy (a cookie write has already met the server-wide
    /// same-site gate in pre-routing), and this functor repeats it from that
    /// same verdict within the request. The canonical enumerated list lives in
    /// docs/user-manual/rest-api.md "Step-up envelope on high-risk endpoints".
    /// An empty functor disables only this in-handler repeat; it does not
    /// affect the central check.
    void register_routes(
        class HttpRouteSink& sink, AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
        RbacStore* rbac_store, ManagementGroupStore* mgmt_store, ApiTokenStore* token_store,
        QuarantineStore* quarantine_store, ResponseStore* response_store,
        InstructionStore* instruction_store, ExecutionTracker* execution_tracker,
        ScheduleEngine* schedule_engine, ApprovalManager* approval_manager, TagStore* tag_store,
        AuditStore* audit_store, TagPushFn tag_push_fn = {},
        InventoryStore* inventory_store = nullptr, ProductPackStore* product_pack_store = nullptr,
        SoftwareDeploymentStore* sw_deploy_store = nullptr,
        DeviceTokenStore* device_token_store = nullptr, LicenseStore* license_store = nullptr,
        GuaranteedStateStore* guaranteed_state_store = nullptr,
        yuzu::MetricsRegistry* metrics_registry = nullptr, SessionRevokeFn session_revoke_fn = {},
        ExecutionEventBus* execution_event_bus = nullptr,
        ResultSetStore* result_set_store = nullptr, CommandDispatchFn command_dispatch_fn = {},
        StepUpFn step_up_fn = {}, GuardianPushFn guardian_push_fn = {},
        DexPerfFn dex_perf_fn = {},
        // ADR-0031 WS-A4: the public in-process /network API seam (replaces
        // the former NetPerfFn ad-hoc provider) — the SAME instance the
        // /network dashboard fragments and the MCP network tools call, so
        // REST, dashboard and MCP can never disagree.
        std::shared_ptr<const NetworkApi> network_api = nullptr,
        LockoutClearFn lockout_clear_fn = {},
        // Name-anchored per-device Guardian status route (appended as a trailing
        // optional dep to keep every existing register_routes call site source-stable).
        BaselineStore* baseline_store = nullptr, ScopedPermFn scoped_perm_fn = {},
        // ADR-0016: typed installed-software store for GET /api/v1/inventory/software
        // (trailing optional dep; MUST be wired from server.cpp). Its per-agent scope
        // predicate is `fleet_read_fn` below (#3290 Phase 2) — the route's own
        // require_fleet_read gate replaced the retired InventoryScopeFn.
        SoftwareInventoryStore* software_inventory_store = nullptr,
        // #1634: per-agent Response-scope predicate for the fan-out response
        // readers (visualization). Trailing optional dep; MUST be wired from
        // server.cpp — `{}` scope = unfiltered fan-out read.
        ResponseScopeFn response_scope_fn = {},
        // PR 4.2 (design §4.1) — backs the fleet-wide engine role-assignment
        // routes (/api/v1/engine-principals/{id}/roles), which capture this
        // param. COEXISTENCE (4.2→4.3 rebase): the 4.3 lifecycle routes use the
        // `engine_principal_store_` MEMBER (set via set_engine_principal_store);
        // server.cpp wires BOTH. Follow-up: unify onto the member.
        EnginePrincipalStore* engine_principal_store = nullptr,
        // Periodic Access Reviews (SOC 2 CC6.2) — see the production overload's
        // doc comment above; identical trailing-optional-dep contract.
        AccessReviewStore* access_review_store = nullptr, AuthDB* auth_db = nullptr,
        DirectorySync* directory_sync = nullptr,
        // ADR-0034: the shared held-open-response budget (see the overload above).
        yuzu::server::detail::StreamBudget* stream_budget = nullptr,
        // #1788 defense-in-depth: see ExecVisibleFn's doc comment above (production
        // overload). `{}` preserves the pre-existing unfiltered-VisibleSet behaviour
        // for test harnesses that haven't wired it.
        ExecVisibleFn exec_visible_fn = {},
        // ADR-0017: see the production overload's doc comment above; identical
        // trailing-optional-dep, fail-closed-when-unwired contract.
        ListReadFn list_read_fn = {},
        // #3290 Phase 2: see the production overload's doc comment above; identical
        // trailing-optional-dep, fail-closed-when-unwired contract.
        FleetReadFn fleet_read_fn = {},
        // #4033: see the production overload's doc comment above; identical
        // trailing-optional-dep, fail-closed-when-unwired contract.
        AgentsJsonFn agents_fn = {},
        // #4033: see the production overload's doc comment above; identical
        // trailing-optional-dep, legacy-open-when-unwired contract.
        ResponseVisibleSetFn response_visible_set_fn = {},
        // ADR-0031 WS-A4 #4250: see the production overload's doc comment
        // above; identical trailing-optional-dep, 503-when-unwired contract.
        std::shared_ptr<const VerifyApi> verify_api = nullptr,
        // ADR-0031 WS-A4 wave 2: see the production overload's doc comment
        // above; identical trailing-optional-dep, 503-when-unwired contract.
        std::shared_ptr<const DeviceApi> device_api = nullptr,
        // ADR-0031 WS-A4 (fifth family): see the production overload's doc
        // comment above; identical trailing-optional-dep, required-or-503.
        std::shared_ptr<const DexApi> dex_api = nullptr,
        // ADR-0031 WS-A4 (sixth family): see the production overload's doc
        // comment above; identical trailing-optional-dep, required-or-503.
        std::shared_ptr<const DexPerfApi> dex_perf_api = nullptr,
        // ADR-0031 WS-A4 (ninth family): see the production overload's doc
        // comment above; identical trailing-optional-dep, required-or-503.
        std::shared_ptr<const GuardianApi> guardian_api = nullptr,
        // #5047: see the production overload's doc comment above; identical
        // trailing-optional-dep, fail-closed-for-a-tiered-caller-when-unwired
        // contract (TierPolicyFn's own doc comment, auth_routes.hpp).
        TierPolicyFn tier_policy_fn = {},
        // #6065 PR-Q: see AuthorizeDispatchFn's doc comment above. Trailing optional
        // dep; `{}` makes POST and DELETE /api/v1/quarantine FAIL CLOSED (500) -- an unwired
        // chokepoint is misconfiguration, not "no gate".
        AuthorizeDispatchFn authorize_dispatch_fn = {},
        // #7815: the stream authority seam of GET /api/v1/events (recheck, close audit, clock,
        // cadence). Trailing optional dep; MUST be wired from server.cpp. Null makes the route
        // answer 503 at attach: an unwired seam is a misconfiguration, never "no recheck".
        std::shared_ptr<const stream_revalidate::StreamAuthorityApi> stream_authority_api =
            nullptr);

    /// PR 4.3 — engine-principal lifecycle store backing
    /// `/api/v1/engine-principals`, threaded post-construction. (During the
    /// 4.2→4.3 coexistence this same store is ALSO passed as the register_routes
    /// param above for the 4.2 grant routes; server.cpp calls both.) MUST be
    /// called BEFORE `register_routes()` — the routes capture the pointer's
    /// value at registration time, not `this`. Unset (nullptr) = the
    /// engine-principal routes answer 503.
    void set_engine_principal_store(EnginePrincipalStore* store) { engine_principal_store_ = store; }

    /// #6969 - the cross-store grant owner the access-review export and campaign open read the
    /// grant population through (fleet-wide AND management-group role grants, one statement).
    /// Borrowed; MUST outlive this object and be set BEFORE `register_routes()`, same timing
    /// contract as `set_engine_principal_store`. Unset (nullptr) = the export and the open
    /// answer 503, never a fleet-grants-only list.
    void set_access_review_grant_owner(const AccessReviewGrantOwner* owner) {
        access_review_grant_owner_ = owner;
    }

    /// #7274 - the cross-store owner that reaps a deleted management group's collection settings
    /// and history. The group-delete route calls its post-delete pass AFTER the audit rows, only
    /// for a delete confirmed committed. Borrowed; MUST outlive this object and be set BEFORE
    /// `register_routes()`. Unset (nullptr) = no reap on this surface; the next restart reaps.
    void set_collection_settings_orphan_owner(CollectionSettingsOrphanOwner* owner) {
        collection_settings_orphan_owner_ = owner;
    }

    /// PR 4.3 — see `UserExistsFn`'s doc comment above. MUST be called
    /// BEFORE `register_routes()`, same timing contract as
    /// `set_engine_principal_store`.
    void set_user_exists_fn(UserExistsFn fn) { user_exists_fn_ = std::move(fn); }

    /// #4990 - the Forensics plugin set the stored-response read tier excludes
    /// (`ServerImpl::forensics_plugin_set_`, borrowed: it outlives this object). MUST be called
    /// BEFORE `register_routes()`, same timing contract as `set_engine_principal_store`.
    /// Unset (nullptr, a test harness) fails closed: the response routes refuse every row
    /// (`tier_filter_for`), so a harness that reads responses must wire it.
    void set_forensics_plugin_set(const ForensicsPluginSet* plugins) { forensics_plugins_ = plugins; }

    /// #4990 - the resolver behind the response routes' Forensics tier (see
    /// `forensics_visibility.hpp`). Same timing contract as `set_forensics_plugin_set`: BEFORE
    /// `register_routes()`. Unset resolves to present-empty at the use site.
    void set_forensics_visibility_fn(ForensicsVisibilityFn fn) {
        forensics_visibility_fn_ = std::move(fn);
    }

    /// #4654 - the request-level `Approval:Approve` answer behind the approval READ TIER of
    /// GET /api/v1/approvals and GET /api/v1/approvals/{id} (`approval_read_tier.hpp`). MUST be
    /// called BEFORE `register_routes()` (captured by value). Unset is NOT permissive and NOT
    /// restrictive: both routes answer 503, never a silently full or reduced row.
    void set_approval_tier_fn(ApprovalTierFn fn) { approval_tier_fn_ = std::move(fn); }

    /// #4654 R8/R8a - the non-auditing `Approval:Read` answer behind OWNER ADMISSION on the two
    /// approval reads, the pending count and the single-ticket route
    /// (`approval_read_admission.hpp`). MUST be called BEFORE `register_routes()` (captured by
    /// value). Unset turns owner admission OFF for these routes: they behave as they did before it
    /// existed, and it never admits anyone.
    void set_approval_read_probe_fn(ApprovalReadProbeFn fn) {
        approval_read_probe_fn_ = std::move(fn);
    }

    /// #4981 PR-2 — see `ScopeEvaluateFn`'s doc comment above. MUST be called
    /// BEFORE `register_routes()`, same timing contract as
    /// `set_engine_principal_store`. Unset (`{}`, the default) makes
    /// `POST /api/v1/scope/preview` answer 503 (misconfiguration).
    void set_scope_evaluate_fn(ScopeEvaluateFn fn) { scope_evaluate_fn_ = std::move(fn); }

    /// #4983 — see `AllAgentIdsFn`'s doc comment above. MUST be called
    /// BEFORE `register_routes()`, same timing contract as
    /// `set_engine_principal_store`. Unset (`{}`, the default) makes
    /// `POST /api/v1/result-sets` answer 503 whenever a non-empty
    /// `device_ids` is supplied (misconfiguration) — a request with no
    /// `device_ids` is unaffected either way.
    void set_all_agent_ids_fn(AllAgentIdsFn fn) { all_agent_ids_fn_ = std::move(fn); }

    /// The device-table roster behind the `hostname` field of GET /api/v1/inventory/software and
    /// .../components (see `HostnamesFn`). A setter, not a `register_routes()` parameter: the
    /// tier-policy lexical gate pins `authorize_dispatch` as that call's trailing argument. MUST be
    /// called BEFORE `register_routes()`, same timing contract as `set_engine_principal_store`.
    /// Unset (`{}`, the default) leaves those hostnames `null`.
    void set_hostnames_fn(HostnamesFn fn) { hostnames_fn_ = std::move(fn); }

    /// The typed per-device scoped gate (see `ScopedGateFn`). MUST be called BEFORE
    /// `register_routes()`: the purge route copies the function by value when routes register, so
    /// a call after that point leaves the route on its 500 for good. Unset (`{}`, the default)
    /// leaves POST /api/v1/echo/retention-paused/purge on its fail-closed 500.
    void set_scoped_gate_fn(ScopedGateFn fn) { scoped_gate_fn_ = std::move(fn); }

    /// The service-token ceiling over the (securable, operation) pairs a live kind dispatches
    /// (`live::ServiceCeilingFn`, bound to `AuthRoutes::service_ceiling_pair`). POST
    /// /api/v1/dex/devices/{id}/live decides it for a service-scoped session before the
    /// `requested` audit row and again at the #7110 re-decision. MUST be called BEFORE
    /// `register_routes()`: the live route copies the function by value when routes register.
    /// Unset (`{}`, the default) refuses every service-scoped session on that route (fail closed);
    /// a session that is not service-scoped is unaffected.
    void set_service_ceiling_fn(live::ServiceCeilingFn fn) { service_ceiling_fn_ = std::move(fn); }

    /// TEST SEAM for POST /api/v1/executions/{id}/cancel and .../rerun. Production leaves this
    /// unset and the routes bind `make_tracker_mutation_ports(execution_tracker)`; a test that
    /// has no Postgres sets fake ports instead. MUST be called BEFORE `register_routes()`. An
    /// unwired set of ports (the default) is ignored, never used as "no store".
    void set_execution_mutation_ports_for_test(ExecutionMutationPorts ports) {
        execution_mutation_ports_ = std::move(ports);
    }

    /// The platform event emitter (`ServerImpl::emit_event`) for the routes whose LEGACY siblings
    /// publish an event: POST /api/v1/executions/{id}/cancel -> `execution.completed`,
    /// POST /api/v1/executions/{id}/rerun -> `execution.created` (see
    /// `apply_execution_mutation`). Best effort; unset = no event. MUST be called BEFORE
    /// `register_routes()`.
    void set_emit_event_fn(EmitEventFn fn) { emit_event_fn_ = std::move(fn); }

    /// #5342 Gate 7 (C5) — an audit writer that stamps the principal
    /// EXPLICITLY instead of re-resolving it from the request's session.
    /// Wired from `AuthRoutes::audit_log_for_principal`. The password routes
    /// capture the principal once, up front, and pass it to every REFUSAL row
    /// they write (the success rows are written inside the credential-change
    /// transaction from `AuditEventFn`'s event). Returns true iff the row
    /// persisted (true in audit-off mode).
    using AuditPrincipalFn = std::function<bool(
        const httplib::Request& req, const std::string& action, const std::string& result,
        const std::string& principal, const std::string& principal_role,
        const std::string& target_type, const std::string& target_id, const std::string& detail)>;

    /// #5342 Gate 8 — builds (does NOT write) the identity/request half of an
    /// audit row for an explicit principal: `AuthRoutes::
    /// make_audit_event_for_principal`. The password routes hand it to
    /// `CredentialChangeOwner` as the template of the success row(s), which are
    /// persisted INSIDE the credential-change transaction (`AuditStore::
    /// log_in_txn`) so the change and its evidence commit or abort together.
    using AuditEventFn = std::function<AuditEvent(
        const httplib::Request& req, const std::string& principal,
        const std::string& principal_role, const std::string& target_type,
        const std::string& target_id)>;

    /// #5342 — the local-account password routes' dependencies:
    /// `POST /api/v1/users/me/password` (self-service, proves the current
    /// password) and `POST /api/v1/users/{name}/password` (admin reset).
    ///   * `auth_mgr` — `commit_password_change`, the ONE credential write
    ///     (it delegates to `CredentialChangeOwner`: credential + sessions +
    ///     provisional MFA + lockout + audit in one transaction).
    ///   * `verify_current_fn` — `AuthRoutes::password_change_verify_fn()`: the
    ///     ONE lockout-accounted password check `/login` also uses (incl. the
    ///     sso-only gate), so this file never carries a second copy of the
    ///     reservation section.
    ///   * `audit_principal_fn` — `AuthRoutes::audit_log_for_principal` (see
    ///     `AuditPrincipalFn`): every REFUSAL row these routes write goes
    ///     through it.
    ///   * `audit_event_fn` — `AuthRoutes::make_audit_event_for_principal` (see
    ///     `AuditEventFn`): the template of the in-transaction success row(s).
    ///   * `break_glass_user` — `Config::break_glass_user`; the admin reset
    ///     refuses it as a target (403 `break_glass_target`) — the sealed
    ///     escape hatch is re-keyed only out of band, never by a session an
    ///     IdP compromise could have produced.
    /// The admin route additionally uses `register_routes`' own `rbac_store`
    /// and `auth_db` (the `is_rbac_administrator` gate); the lockout clear is
    /// part of the credential-change transaction itself (not
    /// `lockout_clear_fn`). Any required member unset ⇒ the route answers 503
    /// (misconfiguration), never a partial write. MUST be called BEFORE
    /// `register_routes()`, same timing contract as
    /// `set_engine_principal_store`.
    struct PasswordChangeDeps {
        auth::AuthManager* auth_mgr{nullptr};
        PasswordVerifyFn verify_current_fn;
        AuditPrincipalFn audit_principal_fn;
        std::string break_glass_user;
        AuditEventFn audit_event_fn;
    };
    void set_password_change_deps(PasswordChangeDeps deps) { password_deps_ = std::move(deps); }

    /// #5342 — the operator-declared trusted-origin allowlist (#2537,
    /// `Config::csrf_trusted_origins`, normalised at boot) for the CSRF
    /// same-site gate the password routes apply to their cookie sessions —
    /// the same setter idiom as `CaRoutes`/`DashboardRoutes`. Unset = same-host
    /// only (fail-closed behind a Host-rewriting proxy, never open). MUST be
    /// called BEFORE `register_routes()` (captured by value).
    void set_csrf_trusted_origins(std::vector<std::string> origins) {
        csrf_trusted_origins_ = std::move(origins);
    }

    /// #6065 PR-Q: an audit writer that stamps a row from a SESSION the caller already
    /// holds instead of re-resolving one from the request. `audit_fn` re-resolves
    /// (`AuthRoutes::make_audit_event` tries the cookie, then the bearer token), so a
    /// credential that lapsed or was revoked between the route's own resolution and the
    /// audit write, or a second credential on the same request, made a row name a
    /// different actor than the record it describes (`rest-audit-principal-reresolution`).
    /// Wired from `AuthRoutes::audit_as_session_fn()` (which stamps the principal, the
    /// `principal_role` passed in, the engine class and the session correlator).
    /// `principal_role` is the session's effective role, captured once per binding: the
    /// route binds at its first look-up and again at its second, so a row written between
    /// the two (a 503, a 400) carries the first look-up's role and every row after carries
    /// the second's, the session the dispatch check authorizes. Returns true iff the row
    /// persisted (true in audit-off mode). Used by `POST` and `DELETE /api/v1/quarantine`:
    /// an unwired writer makes both answer 500, and neither uses the re-resolving `audit_fn`
    /// for the request; the single `failure` row that records the unwired writer is the only
    /// row written through it. MUST be called BEFORE `register_routes()` (captured by
    /// value).
    using AuditAsSessionFn = std::function<bool(
        const httplib::Request& req, const auth::Session& session,
        const std::string& principal_role, const std::string& action, const std::string& result,
        const std::string& target_type, const std::string& target_id, const std::string& detail)>;
    void set_audit_as_session_fn(AuditAsSessionFn fn) { audit_as_session_fn_ = std::move(fn); }

    /// True while the server is draining or stopping (`ServerImpl::draining_` or
    /// `stop_requested_`, the same predicate MCP's `set_draining_fn` reads). The per-device live
    /// read, the quarantine release-confirm wait and the two DEX reads (perf-live, procperf-live)
    /// refuse a NEW wait while it holds: a live read
    /// holds an HTTP worker for up to the poll budget, and the shutdown drain waits only for the
    /// reads it counted. Unset (tests, a deployment with no drain) = never draining. MUST be
    /// called BEFORE `register_routes()` (captured by value).
    void set_draining_fn(std::function<bool()> fn) { draining_fn_ = std::move(fn); }

    /// The score policy writer behind GET/PUT/DELETE /api/v1/dex/score-policy: the observed
    /// store read, the store conditional writes and the provider (`audit` is bound per request
    /// by the handler). Unset = the three routes answer 503 "runtime config store
    /// unavailable". MUST be called BEFORE `register_routes()` (captured by value), like
    /// `set_audit_as_session_fn`, whose session-bound audit writer the write routes require.
    void set_dex_score_policy_writer(DexScorePolicyWriteDeps deps) {
        dex_score_policy_writer_ = std::move(deps);
    }

private:
    std::optional<DexScorePolicyWriteDeps> dex_score_policy_writer_;
    AuditAsSessionFn audit_as_session_fn_;
    std::function<bool()> draining_fn_; // see set_draining_fn
    EnginePrincipalStore* engine_principal_store_{nullptr};
    const AccessReviewGrantOwner* access_review_grant_owner_{nullptr}; // #6969, borrowed
    CollectionSettingsOrphanOwner* collection_settings_orphan_owner_{nullptr}; // #7274, borrowed
    UserExistsFn user_exists_fn_;
    const ForensicsPluginSet* forensics_plugins_{nullptr}; // #4990 - see set_forensics_plugin_set
    ForensicsVisibilityFn forensics_visibility_fn_;         // #4990 - see set_forensics_visibility_fn
    ApprovalTierFn approval_tier_fn_;                       // #4654 - see set_approval_tier_fn
    ApprovalReadProbeFn approval_read_probe_fn_;            // #4654 R8 - see set_approval_read_probe_fn
    PasswordChangeDeps password_deps_;
    std::vector<std::string> csrf_trusted_origins_;
    ScopeEvaluateFn scope_evaluate_fn_;
    AllAgentIdsFn all_agent_ids_fn_;
    HostnamesFn hostnames_fn_; // see set_hostnames_fn
    ScopedGateFn scoped_gate_fn_; // see set_scoped_gate_fn
    live::ServiceCeilingFn service_ceiling_fn_; // see set_service_ceiling_fn
    ExecutionMutationPorts execution_mutation_ports_; // see set_execution_mutation_ports_for_test
    EmitEventFn emit_event_fn_;                       // see set_emit_event_fn
};

} // namespace yuzu::server
