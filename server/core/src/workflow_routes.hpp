#pragma once

#include "dispatch_confined_arms.hpp" // #3424/#3511: ConfinedDispatchOutcome -- DispatchFn/CommandDispatchFn return type

#include "stream_budget.hpp"
#include "stream_attach.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include "approval_manager.hpp"
#include "authz_gates.hpp" // yuzu::server::authz::FleetReadGate (#1712 / #3290 Phase 2)
#include "authz_model.hpp" // yuzu::server::authz::VisibleSet (K-R7-02 / #1788)
#include "custom_properties_store.hpp"
#include "dispatch_caller.hpp" // PLAN-006: DispatchCaller — the principal threaded to dispatch_fn
#include "event_emit.hpp"       // yuzu::server::EmitEventFn: the 4-argument emitter the v1 execute twin binds
#include "execution_tracker.hpp"
#include "forensics_visibility.hpp" // ForensicsVisibilityFn (#4990)
#include "instruction_referrers.hpp" // DefinitionReferrersFn (Deps::referrers_fn)
#include "instruction_param_schema.hpp" // ParamValidatorCache (Deps::param_validators)
#include "instruction_store.hpp"
#include "policy_store.hpp"
#include "product_pack_store.hpp"
#include "response_store.hpp"
#include "schedule_api.hpp" // ADR-0031 WS-A4 (seventh family): ScheduleApi — replaces a direct ScheduleEngine reach
#include "tag_store.hpp"
#include "workflow_api.hpp" // ADR-0031 WS-A4 (eighth family): WorkflowApi — replaces a direct WorkflowEngine reach for the v1 workflow reads
#include "workflow_engine.hpp"
#include "instruction_authority.hpp"
#include "workflow_execute.hpp"  // WorkflowAuthorizeFn (Deps::authorize_dispatch)
#include "four_eyes_automation.hpp" // four-eyes P2: FourEyesRefusalFn (Deps::four_eyes_refusal)
#include "workflow_run_port.hpp" // WorkflowRunFn (Deps::workflow_run)

#include <httplib.h>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace yuzu::server {
namespace stream_revalidate {
struct StreamAuthorityApi; // #7815: stream_authority_api.hpp
} // namespace stream_revalidate

class CommandCapabilityRegistry;

/// Describe `yuzu_server_instruction_param_rejected_total{route,reason}` and pre-seed every
/// (route, reason) series to 0 so the family exists before the first refusal. Called once at
/// server start; idempotent. `route` is `instruction_execute` for
/// `POST /api/instructions/{id}/execute`; `reason` is `shape`, `violation` or `schema_invalid`.
void seed_instruction_param_rejected_metrics(yuzu::MetricsRegistry& metrics);

/// Workflow, product-pack, execution fragment, and scope-estimate routes.
/// Extracted from ServerImpl::start_web_server() for god-object decomposition.
class WorkflowRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    /// Re-validates the credential on `req` against the principal the call was made as
    /// (`AuthRoutes::revalidate_stream`, the function MCP's held-open streams use, asked here with
    /// `CredentialReadMode::kAuthoritative`). Asked by a synchronous workflow run before each step
    /// (`WorkflowExecuteRequest::reauthorize`).
    using RevalidateFn =
        std::function<auth::CredentialCheck(const httplib::Request&, const std::string& principal)>;

    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    using ProbePermFn = std::function<bool(const httplib::Request&, const std::string& securable_type,
                                           const std::string& operation)>;
    using AuditFn = std::function<void(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// The persist-reporting twin of AuditFn (true == durably written, or audit off), for the one
    /// row a route needs to know the fate of (#4990 `response.forensics.read`).
    using PersistAuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                              const std::string& result,
                                              const std::string& target_type,
                                              const std::string& target_id,
                                              const std::string& detail)>;
    using EmitEventFn = std::function<void(const std::string& event_type,
                                           const httplib::Request& req)>;

    /// Callback for scope expression evaluation.
    /// Returns (matched_count, total_agents).
    using ScopeEstimateFn = std::function<std::pair<std::size_t, std::size_t>(
        const std::string& expression, const std::string& principal)>;

    /// Command dispatch callback — sends a command to agents via gRPC.
    /// Returns (command_id, number_of_agents_reached).
    ///
    /// PR 2: optional `execution_id` parameter threads the
    /// command_id→execution_id mapping into the dispatch path so the
    /// mapping is registered with `AgentServiceImpl` BEFORE any RPC is
    /// sent (closes the UP2-4 FAST-agent race where a sub-millisecond
    /// loopback agent could reply before the post-dispatch
    /// register-mapping call). Empty `execution_id` skips registration
    /// (callers that don't track executions, e.g. raw command path).
    ///
    /// K-R7-02 / PLAN-006: the trailing `caller` carries the caller's identity
    /// alongside its Execution:Execute visible set so workflow/instruction
    /// dispatch narrows to it AND records who asked, via the shared
    /// `dispatch_confined` seam, exactly as /api/command and MCP do.
    /// `exec_visible` nullopt == unfiltered (background/system callers only).
    using CommandDispatchFn = std::function<yuzu::server::ConfinedDispatchOutcome(
        const std::string& plugin, const std::string& action,
        const std::vector<std::string>& agent_ids, const std::string& scope_expr,
        const std::unordered_map<std::string, std::string>& parameters,
        const std::string& execution_id, const yuzu::server::DispatchCaller& caller)>;

    /// ADR-1007 — a DELIBERATE SIBLING of `CommandDispatchFn`, not a widening
    /// of it. `CommandDispatchFn`'s shape is shared verbatim by dashboard,
    /// REST v1, and MCP wiring in server.cpp (all assigned from the SAME
    /// `command_dispatch_caller_fn` lambda) — changing its signature breaks
    /// every one of those assignments for a gate that applies to exactly two
    /// call sites in THIS file. A second, narrowly-scoped type is how the
    /// #881/#1788 "second copy of a chokepoint" hazard is avoided here: this
    /// is not a second copy of the confined-dispatch RULE (both closures
    /// still route through the one `dispatch_confined` seam in server.cpp),
    /// only a second, additive PARAMETER LIST for the two call sites that
    /// have a resolved `InstructionDefinition` (and therefore a
    /// `concurrency_mode`) in hand.
    using ConcurrencyDispatchFn = std::function<yuzu::server::ConfinedDispatchOutcome(
        const std::string& plugin, const std::string& action,
        const std::vector<std::string>& agent_ids, const std::string& scope_expr,
        const std::unordered_map<std::string, std::string>& parameters,
        const std::string& execution_id, const yuzu::server::DispatchCaller& caller,
        const std::string& definition_id, const std::string& concurrency_mode)>;

    /// K-R7-02 / PLAN-006: resolves the caller's DispatchCaller (identity +
    /// Execution:Execute visible set) from the request. Wired in server.cpp to
    /// a closure that resolves the session and calls `derive_dispatch_caller`;
    /// an UNWIRED callback fails CLOSED on visibility (the handler passes an
    /// empty principal alongside a present-EMPTY set — deny all, never nullopt).
    using CallerFn =
        std::function<yuzu::server::DispatchCaller(const httplib::Request&)>;

    /// #1712 / #3290 Phase 2 — the injected-callback twin of
    /// `AuthRoutes::require_fleet_read`, backing the executions-drawer
    /// detail route's and the executions LIST fragment's real
    /// per-agent/service confinement (same shape as
    /// `McpServer::FleetReadFn`/`RestApiV1::FleetReadFn`/
    /// `DashboardRoutes::FleetReadFn` — server.cpp wires the SAME
    /// conversion lambda into all of them so they cannot drift). MUST be
    /// that route's SOLE authorization gate — never stacked with `perm_fn`
    /// for the same `(securable_type, operation)` (the BLOCKING defect
    /// `require_fleet_read`'s own doc comment warns against). Default-
    /// constructed (empty `Deps` field) ⇒ the route fails CLOSED (503
    /// "unwired"), mirroring the sibling surfaces' identical contract.
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;

    /// PR 2.5 — deps-struct refactor (#670).
    ///
    /// `register_routes` had grown to 16 arguments across two overloads.
    /// PR 3 adds the SSE event-bus pointer — the trigger to land the
    /// struct refactor BEFORE more callbacks accrete. Callers construct
    /// one `Deps` and both overloads take it by value.
    ///
    /// Field ordering follows the original register_routes parameter
    /// order so the diff at call sites is mechanical. Pointer fields
    /// default to nullptr where the previous overload accepted defaults.
    struct Deps {
        /// THE shared admission budget for held-open responses (ADR-0034). The executions
        /// drawer holds a worker thread for as long as an operator leaves the tab open, so it
        /// leases from the same counter as every other streaming surface. nullptr = no
        /// admission control (test harnesses only).
        yuzu::server::detail::StreamBudget* stream_budget{nullptr};
        /// True while the server is draining; the synchronous workflow-run routes refuse new runs
        /// then (the budget itself does not consult its closing flag). Unset = never draining.
        std::function<bool()> draining;
        /// Test seam: the wall-clock bound of one run on the LEGACY `POST /api/workflows/{id}/execute`
        /// route. Unset = `kWorkflowSyncBudget` (60 s), the production value; nothing wires it.
        std::optional<std::chrono::milliseconds> workflow_run_budget;
        AuthFn auth_fn;
        PermFn perm_fn;
        /// Side-effect-free permission probe for RENDERING decisions only (never a gate):
        /// `perm_fn` against a throwaway Response (the gate still writes one
        /// `auth.permission_required` audit row per probe for a caller without the grant).
        /// Routes keep gating with perm_fn / fleet_read_fn; the probe only decides whether to
        /// render a control. Unwired = cannot decide: the control is not rendered.
        ProbePermFn probe_perm_fn;
        /// #1712 / #3290 Phase 2 — see FleetReadFn's doc comment above.
        /// Consumed by the executions-drawer detail route
        /// (/fragments/executions/{id}/detail), the executions LIST
        /// fragment (/fragments/executions, #3526), /sse/executions/{id} and
        /// GET /api/workflow-executions/{id}; the remaining routes in this
        /// file keep using `perm_fn` above unchanged.
        FleetReadFn fleet_read_fn;
        /// #4990: the executions drawer's render-time probe for `Response:Read`, in the shape of
        /// `fleet_read_fn` but QUIET: server.cpp wires the draw-time `probe_fleet_read` (no
        /// `auth.permission_required` / `auth.fleet_read_required` denial row for an interactive
        /// cookie session, which a drawer that refreshes every few seconds would otherwise fill the
        /// audit log with). It never gates anything (the drawer is gated by `fleet_read_fn` on
        /// Execution:Read); it decides whether the responses section is drawn: admitted => drawn,
        /// over the probe's scope met with the Execution:Read scope; a 503 on its scratch response =>
        /// the permission check could not be completed (a "try again" notice, never the
        /// "requires Response:Read" text); anything else => the caller lacks Response:Read. Unwired
        /// = nothing proven = the section is not drawn. Do not wire `perm_fn` here: that gate is loud.
        FleetReadFn response_probe_fn;
        AuditFn audit_fn;
        /// `AuthRoutes::audit_as_session_fn()`: the `GET /sse/executions/{id}` subscribe rows
        /// name the admitted session. Unwired (tests): `audit_fn`.
        yuzu::server::stream_attach::AuditAsSessionFn audit_as_session_fn;
        /// #4990: persist-reporting sink for the drawer's `response.forensics.read` row (set-and-
        /// proceed: a failed persist sets `Sec-Audit-Failed` and the drawer still renders). Unwired
        /// is audit-off, the established `AuditFn` contract (`rest_audit.hpp`): no row is written.
        PersistAuditFn persist_audit_fn;
        /// `--csrf-trusted-origin` allowlist (#2537) for the same-site gate on the dashboard's
        /// `POST /api/instructions/{id}/execute`. Empty = same-host only.
        std::vector<std::string> csrf_trusted_origins;
        EmitEventFn emit_fn;
        /// The same emitter in the 4-argument shape `bind_event_emit` takes, for the v1 execute
        /// twin's `workflow.executed` (the legacy route above publishes it through `emit_fn`).
        /// Unset = the twin publishes no event.
        yuzu::server::EmitEventFn emit_event_fn;
        ScopeEstimateFn scope_fn;
        /// Kept for the legacy unversioned GET/mutator routes above (`GET
        /// /api/workflows[/{id}]`, `GET /api/workflow-executions/{id}`,
        /// `POST /api/workflows`, `DELETE /api/workflows/{id}`,
        /// `POST /api/workflows/{id}/execute`) and the ProductPackStore
        /// install/uninstall fan-out (`make_item_delete_fn`) — none of these
        /// has a public REST v1/MCP twin of its own, so they are deliberately
        /// OUTSIDE the `WorkflowApi` seam below (mirrors the `schedule`
        /// family's own legacy-mutator carve-out). The READ routes that
        /// DO have a public twin (`GET /api/v1/workflows[/{id}]`,
        /// `GET /api/v1/workflow-executions[/{id}]`) route through
        /// `workflow_api` instead, below.
        WorkflowEngine* workflow_engine{nullptr};
        ExecutionTracker* execution_tracker{nullptr};
        /// ADR-0031 WS-A4 (eighth family): the workflow-read seam — replaces
        /// a direct `WorkflowEngine*` reach for `GET /api/v1/workflows`,
        /// `GET /api/v1/workflows/{id}`, `GET /api/v1/workflow-executions` and
        /// `GET /api/v1/workflow-executions/{id}` (the seamed reads; the legacy
        /// unversioned GET routes and every mutator above keep their own
        /// `WorkflowEngine*` wiring, unaffected by this seam). Unwired
        /// (default-constructed null `shared_ptr`) ⇒ every seamed v1
        /// route except the execution list answers its own pre-seam
        /// "workflow engine not available" 503 exactly (the list route is new and answers a plain 503 "service
        /// unavailable"), since
        /// `workflow_api` is constructed if-and-only-if `workflow_engine_`
        /// is (server.cpp) — see `workflow_api.hpp`'s own doc comment for
        /// the full carve-out list.
        std::shared_ptr<const WorkflowApi> workflow_api;
        /// The run port behind `POST /api/v1/workflows/{id}/execute` (`workflow_run_port.hpp`),
        /// built in server.cpp from `workflow_engine_`; the same closure MCP `execute_workflow`
        /// gets. Unset ⇒ that route answers "workflow engine not available". The legacy
        /// `POST /api/workflows/{id}/execute` keeps its own `workflow_engine` call.
        WorkflowRunFn workflow_run;
        /// The idempotency pre-check beside `workflow_run` (server.cpp wires both from
        /// `workflow_engine_`); the same function MCP `execute_workflow` gets.
        WorkflowIdempotencyLookupFn workflow_idempotency_lookup;
        /// The shared dispatch-chokepoint dry run (server.cpp's `authorize_dispatch`) that the v1
        /// execute route asks per distinct step pair before anything is sent. Unset ⇒ that
        /// route answers 503 "workflow dispatch not available" (fail closed, never "no gate").
        WorkflowAuthorizeFn authorize_dispatch;
        /// Four-eyes P2: the legacy `POST /api/workflows/{id}/execute` asks it per step before the
        /// execution row and step one, so a workflow with any step four-eyes refuses sends nothing.
        /// Unset = not asked (the send-time refusal still stops the run at the refused step).
        FourEyesRefusalFn four_eyes_refusal;
        /// The credential liveness check the v1 execute route hands its run (see
        /// `WorkflowExecuteRequest::reauthorize`). Unset == the run makes no per-step credential
        /// check: a test seam only, server.cpp always wires it (a lexical gate pins that).
        RevalidateFn revalidate;
        /// #7815: the stream authority seam of `GET /sse/executions/{id}` (recheck, close audit,
        /// clock, cadence). Unwired (null) fails CLOSED: the route answers 503 at attach, before
        /// it takes a lease or a bus subscription, because an unwired seam must never mean "the
        /// stream is never rechecked". server.cpp always wires it (a lexical gate pins that).
        std::shared_ptr<const stream_revalidate::StreamAuthorityApi> stream_authority_api;
        /// ADR-0031 WS-A4 (seventh family): the schedule-read seam — replaces
        /// a direct `ScheduleEngine*` reach for `GET /fragments/schedules` /
        /// `GET /api/v1/schedules` (the seamed read triad; the unversioned
        /// legacy `/api/schedules` mutators in `schedule_routes.cpp` are a
        /// separate, untouched capability and keep their own `ScheduleEngine*`
        /// wiring, unaffected by this seam). Unwired (default-constructed
        /// null `shared_ptr`) ⇒ each route answers its OWN pre-seam
        /// `!schedule_engine` behaviour exactly, and the two differ: the
        /// fragment answers 200 with `<div class="empty-state">Not
        /// available</div>`, while REST v1 answers 503 (adversarial-review-kimi
        /// round: this comment previously said "both routes answer 503",
        /// which was never true of the fragment).
        std::shared_ptr<const ScheduleApi> schedule_api;
        ProductPackStore* product_pack_store{nullptr};
        InstructionStore* instruction_store{nullptr};
        PolicyStore* policy_store{nullptr};
        /// WP06 F4: the SAME authorize-an-instruction closure `PolicyAdminRoutes` takes
        /// (`instruction_authority.hpp`), used by `POST /api/product-packs` to authorize the
        /// installing principal for every instruction a PolicyFragment item names. Unwired (the
        /// default) REFUSES a pack carrying a fragment that names an instruction.
        AuthorizeInstructionFn authorize_instruction_fn;
        /// #9402: asked by `POST /api/product-packs` before it stores a Policy document on a
        /// fragment that has a pair snapshot, the same decision `POST /api/policies` asks. Unwired
        /// (the default) REFUSES such a document.
        PolicyBindingRefusalFn policy_binding_refusal_fn;
        /// The shared "what still points at this definition?" lookup (instruction_referrers.hpp),
        /// the SAME closure the instruction DELETE routes take. `DELETE /api/product-packs/{id}`
        /// asks it about every InstructionDefinition item the pack carries BEFORE deleting any
        /// item, ignoring referrers that are the pack's own Workflow items and the own
        /// PolicyFragment items no policy uses (they go in the same uninstall; an own fragment a
        /// policy still uses survives the uninstall, so it IS counted and the 409 names the
        /// policy), and refuses with a 409 listing the rest, or a 503 (fail closed) when it is
        /// unwired or cannot answer, or when a pack carrying a definition and own fragments finds
        /// `policy_store` unwired or its policy read failing; nothing is deleted. A pack with no
        /// InstructionDefinition item never consults it.
        DefinitionReferrersFn referrers_fn;
        CommandDispatchFn command_dispatch_fn;
        /// ADR-1007. Default-constructed (empty) ⇒ the two call sites that
        /// use it fall back to `command_dispatch_fn` with no concurrency
        /// gate — same as today, never a hard failure — matching this
        /// codebase's "an unwired optional gate is a no-op, not a 503"
        /// convention for gates that do not universally apply (unlike
        /// `FleetReadFn`'s deliberate fail-closed-on-unwired contract, which
        /// gates a universally-required authorization check).
        ConcurrencyDispatchFn command_dispatch_fn_concurrency;
        /// K-R7-02 / PLAN-006: per-request DispatchCaller derivation for the
        /// execute handlers. nullptr → the handlers fail CLOSED on visibility
        /// (empty principal, present-empty visible set, deny all) rather than
        /// dispatching unfiltered.
        CallerFn caller_fn;
        ApprovalManager* approval_manager{nullptr};
        ResponseStore* response_store{nullptr};
        /// #4990: `ServerImpl::forensics_plugin_set_` (null = unwired: the drawer's response reads then
        /// refuse every row, see `tier_filter_for`). Feeds the `ResponseTierFilter` they take.
        const ForensicsPluginSet* forensics_plugins{nullptr};
        /// #4990: who may read Forensics-plugin rows (see `forensics_visibility.hpp`). Unwired
        /// (empty) resolves to present-empty at the use site.
        ForensicsVisibilityFn forensics_visibility_fn;
        /// PR 3 — per-execution SSE event bus for `/sse/executions/{id}`.
        /// When non-null, `ExecutionTracker` publishers (update_agent_status,
        /// refresh_counts, mark_cancelled) emit transitions onto this bus
        /// and the SSE handler subscribes per-connection. nullptr leaves
        /// the SSE route unregistered (test harnesses that don't need it).
        class ExecutionEventBus* execution_event_bus{nullptr};
        /// #2500 — counts `yuzu_server_dispatch_target_rejected_total` when a
        /// caller-supplied targeting argument names nothing and the execute
        /// route refuses it. nullptr = no metric (test harnesses that do not
        /// assert on it); the REFUSAL itself never depends on this being wired.
        yuzu::MetricsRegistry* metrics{nullptr};
        /// BR-001 (branch review) — the SAME `CommandCapabilityRegistry` the
        /// other three operator-facing dispatch surfaces (`/api/command`,
        /// MCP `execute_instruction`, the exec console) consult via
        /// `evaluate_destructive_targeting`/`requires_explicit_targets`
        /// (`dispatch_destructive_gate.hpp`) to refuse an untargeted
        /// Destructive dispatch or a non-single-target Forensics read.
        /// `POST /api/instructions/:id/execute` is a FOURTH real
        /// plugin.action dispatch producer that this gate had missed. A
        /// plain, never-conditional `ServerImpl` member in production
        /// (mirrors `command_routes::Deps::capability_registry`) — always
        /// wired there, exactly like that sibling field; a test harness
        /// that leaves this nullptr is asserting an unwired-classifier
        /// configuration never reached in production.
        const yuzu::server::CommandCapabilityRegistry* capability_registry{nullptr};
        /// The prepared `parameter_schema` validators for `POST /api/instructions/:id/execute`.
        /// One cache owned by ServerImpl for all call sites that take it from Deps (today the
        /// execute route), so its byte budget is global rather than per route-registration.
        /// nullptr = register_routes creates a private cache (test harnesses that build Deps by
        /// hand).
        std::shared_ptr<instr::ParamValidatorCache> param_validators;
    };

    /// Production overload — wraps `httplib::Server&` in an HttplibRouteSink
    /// and delegates to the sink-based overload below. New code should keep
    /// using this entrypoint; the sink overload exists for in-process unit
    /// tests that bypass httplib::Server's TSan-hostile acceptor thread (#438).
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload — used by tests. See `tests/unit/server/test_route_sink.hpp`.
    void register_routes(class HttpRouteSink& sink, Deps deps);
};

} // namespace yuzu::server
