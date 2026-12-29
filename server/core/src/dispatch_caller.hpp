#pragma once

#include <string>

#include "authz_model.hpp" // yuzu::server::authz::VisibleSet

/// @file dispatch_caller.hpp
/// PLAN-006 (verified): `ServerImpl::dispatch_confined` and the three
/// dispatch typedefs that feed it — `McpServer::DispatchFn`,
/// `DashboardRoutes::DispatchFn`, `WorkflowRoutes::CommandDispatchFn` — used
/// to carry only the caller's `exec_visible` VISIBILITY filter, never the
/// caller's IDENTITY. `dispatch_scope_ladder.hpp` can only recover a
/// principal from `ex->dispatched_by` for owner-scoped `from_result_set`
/// expressions; every other dispatch reached the seam anonymously even
/// though the handler had authenticated a real Session moments earlier
/// (CDX-P1-03/K-3 declined to widen the typedefs for this, judging the
/// benefit an audit-completeness LOW — see the comment this struct now
/// answers, at `server.cpp`'s `dispatch_confined`).
///
/// `DispatchCaller` is that missing identity, threaded alongside
/// `exec_visible` through the SAME injection point every surface already
/// uses (`ExecVisibleFn` → `CallerFn`). This header adds no behaviour: it is
/// pure plumbing so a later chokepoint wave can authorize on `principal`
/// instead of merely filtering on `exec_visible`.
namespace yuzu::server {

/// #1398: whether a dispatch is provably covered by an existing approval
/// decision — see `DispatchCaller::approval_provenance`'s doc comment below
/// for the full contract (the closed list of stamping sites). A free enum,
/// not nested in `DispatchCaller`, so `ApprovalProvenance::Ticket` reads the
/// same way `ExecuteGate::AdminOrApproval` (`command_capability.hpp`) does
/// at every comparison site.
enum class ApprovalProvenance : uint8_t {
    None,
    Ticket,
    GovernedPipeline,
    /// Four-eyes P1: the quarantine containment reconciler replaying a STORED quarantine record
    /// (re-apply, owed release, exception convergence). Stamping site 5 below. It is NOT an
    /// approval of anything: it admits only a system caller, only a containment pair
    /// (`yuzu::protective::is_firewall_control_plugin`), and only at the four-eyes check of the
    /// dispatch chokepoint (`four_eyes_gate.hpp`). The `ExecuteGate` arms do not count it as
    /// approval provenance.
    StoredContainmentReplay,
};

/// The caller behind a confined dispatch. `principal`/`principal_role` are
/// EMPTY for a call site that has no caller at all — see `system` below —
/// and for one that has a caller but has not yet been wired to identify it
/// (a defaulted/unwired `CallerFn` fails closed on `exec_visible`, never on
/// `principal`: an empty principal alongside a deny-all `exec_visible` is
/// indistinguishable in effect from a wired-but-anonymous caller, and that
/// is deliberate — the VISIBILITY filter is what does the denying here, not
/// the identity field).
struct DispatchCaller {
    /// STABLE authorization principal — mirrors `auth::Session::username`.
    /// Empty when unknown (unwired CallerFn) or not applicable (`system`).
    std::string principal;
    /// Mirrors `auth::role_to_string(auth::Session::role)`. Empty under the
    /// same conditions as `principal`.
    std::string principal_role;
    /// The caller's Execution:Execute visible set (#1788). `nullopt` means
    /// unfiltered — reserved for callers that have deliberately opted out of
    /// confinement (background/system dispatch); every operator-facing
    /// surface's unwired fallback is a PRESENT-EMPTY set (deny-all), never
    /// `nullopt`. See each surface's `CallerFn` doc comment for its specific
    /// fail-closed contract.
    yuzu::server::authz::VisibleSet exec_visible;
    /// True when the dispatch is authorized as the SYSTEM identity, with no
    /// operator principal: a background dispatcher with no session at all (a
    /// policy-engine tick, a scheduled fire with no operator in the loop, ...),
    /// and ONE operator-driven exception, `ServerImpl::derive_live_dispatch_caller`
    /// (#9703: the DEX perf/procperf polls and the device live cards). There the
    /// authorization identity is still system and `principal` stays empty, but
    /// `command_execution.owner_key` records the dispatching operator, so the
    /// result poll can bind to them (a display bind, not an authorization
    /// control). Set explicitly at each such call site — never a default
    /// stand-in for "principal happens to be empty" — so a system dispatch is
    /// a deliberate, greppable statement rather than a value that merely looks
    /// the same as an unwired one.
    bool system = false;

    /// #1398: mirrors `auth::effective_role(session) == auth::Role::admin`
    /// — JIT-elevation-aware, matching the SAME check the governed
    /// `POST /api/instructions/:id/execute` path already uses for its
    /// `role-gated` bypass (`workflow_routes.cpp`). Consulted by
    /// `classify_and_authorize_dispatch`'s `ExecuteGate::AdminOrApproval`
    /// arm. Deliberately NOT derived from `principal_role` (a string,
    /// unaffected by elevation) — computed once per caller derivation, not
    /// re-derived from `principal_role` at the chokepoint, so the chokepoint
    /// never has to parse a role string back into a decision.
    bool principal_is_admin = false;

    /// #1398: whether THIS dispatch is provably covered by an existing
    /// approval decision, consulted by `classify_and_authorize_dispatch`'s
    /// `ExecuteGate::AdminOrApproval`/`AlwaysApproval` arms. `Ticket` means a
    /// real `ApprovalManager` ticket was consumed for this exact dispatch;
    /// `GovernedPipeline` means the caller is a pipeline whose OWN
    /// independent governance (re-authorization, guarded transitions, full
    /// audit) is accepted as the substitute control (#1398 design doc,
    /// Decision 5) — deliberately a DISTINCT value from `Ticket` so neither
    /// an audit reader nor a future maintainer can mistake one for the
    /// other. Trust-by-construction, exactly like `system` above: set ONLY
    /// at these five production sites, closed list:
    ///   1. `CommandOutboxDelivery::deliver` (`command_outbox_delivery.cpp`,
    ///      WS-3 3.3) — `Ticket` when the outbox occurrence carries a non-empty
    ///      `approval_id`, `None` otherwise. This SUPERSEDES the former
    ///      `ScheduleRunner::dispatch_tracked` site: scheduled fires no longer
    ///      dispatch inline — `ScheduleRunner` records the `approval_id` on the
    ///      outbox row at enqueue time and the delivery loop stamps the
    ///      provenance here at send time (a re-authorized AlwaysApproval action
    ///      still clears the #1398 ExecuteGate because the approval that
    ///      admitted the occurrence already happened).
    ///   2. MCP `execute_instruction` / `quarantine_device` / `execute_bundle`
    ///      handlers and the echo-query arm of the result-set producers'
    ///      shared `rs_run_async` (`mcp_server.cpp`): `Ticket`, stamped only
    ///      after `approval_ticket_just_consumed` is true (supervised tier).
    ///      The `execute_instruction` handler ALONE also stamps it when
    ///      `approval_covers_continuation` is true: an already-spent ticket accepted for one
    ///      continuation slice of a READ whose catalogue row declares a continuation parameter
    ///      (`approval_continuation.hpp`). Nothing is consumed on that call; the cover holds only
    ///      for the same principal, the same canonical arguments minus the continuation
    ///      parameter, and a bounded window after the ticket's first use, so the pair dispatched
    ///      is still the one the human approved. No other stamping site reads that flag.
    ///      That handler is also the ONLY site that sets `continuation_binding` (below), beside
    ///      this stamp and only when it is `Ticket`.
    ///      Each is safe because the (plugin, action) pair(s) it dispatches are
    ///      bound by the ticket: `execute_instruction` takes them from its own
    ///      arguments, `execute_bundle` from its `steps` argument (the C8 canon
    ///      is the whole argument object and the recall rejects a row whose canon
    ///      differs), `quarantine_device` dispatches one fixed pair, and the echo
    ///      arm one fixed pair (`echo.sql`).
    ///      `create_result_set_from_instruction_result` and
    ///      `reevaluate_result_set` (the `kInstructionResult` arm of
    ///      `rs_run_async`) are NOT stamping sites and must never become one
    ///      (sg-1, the sec-F1 class): their pair is read from a STORED definition
    ///      an editor can repoint between approval and recall, and
    ///      `dispatch_pairs_for` returns no pair for them. Since L1 the ticket
    ///      binds the RESOLVED pair (`effect_binding`), so a repoint is refused
    ///      at the ticket match. The stamp stays withheld as a POLICY line, not a
    ///      technical necessity: the stamping tools take their pair(s) from the
    ///      caller's own arguments (or a fixed pair), whereas these resolve it
    ///      from a store, and an approval of that indirectly resolved effect has
    ///      not been ruled to lift the pair's own ExecuteGate. They force `None`;
    ///      the pair's own gate decides.
    ///      `execute_instruction_definition` (#2146) is NOT a stamping site and
    ///      must never become one (sec-F1): its (plugin, action) comes from a
    ///      STORED definition that an editor can repoint between approval and
    ///      recall. Since L1 its C8 ticket binds that resolved effect as well as
    ///      the arguments (a repoint is refused at the ticket match). The stamp
    ///      stays withheld for the same policy reason as the producers above: the
    ///      pair is resolved from a store, so an approval of it is not taken to
    ///      lift that pair's ExecuteGate. The handler forces `None`; the pair's
    ///      own gate decides (a non-admin caller on a gated pair is refused).
    ///   3. `DeploymentEngine` (`deployment_engine.cpp`, the pipeline caller it
    ///      builds for its content_dist dispatches) — `GovernedPipeline`. It is the
    ///      only file that stamps it; `deployment_routes.cpp` reaches the engine and
    ///      stamps nothing itself.
    ///   4. `FileSearchJobRunner::admit` (`file_search_job_runner.cpp`, the file search job tick)
    ///      — `Ticket`, for a job whose row holds an approval id and whose approval still covered
    ///      it at this turn (`file_search_job_approval_covers`, the second production caller of
    ///      `ApprovalManager::covers_continuation`; owner ruling 2026-12-07). The ticket was
    ///      spent by the surface in the request that created the job, and covers every slice of
    ///      that one job for the creator who spent it, for the cover window, and never past the
    ///      approval's lifetime; it binds the search, the device count and a digest of the device
    ///      ids (`file_search_job::approval_subject`, recomputed from the stored row at each
    ///      turn). The stamp is set after the claim and before the dispatch, and nothing is
    ///      consumed on this path. A job with no approval id is never stamped: the chokepoint
    ///      judges its creator's administrator role.
    ///   5. The quarantine containment reconciler's dispatch closure
    ///      (`ServerImpl`, server.cpp, the `QuarantineContainmentReconciler::Deps::dispatch_fn` it
    ///      wires): `StoredContainmentReplay`, on a `.system = true` caller, for every dispatch the
    ///      reconciler makes. Every such dispatch is a firewall containment pair built from the
    ///      stored record (`redispatch_stored_containment`, the owed release, the status reads).
    ///      While four-eyes is enforcing it is the only provenance that admits an in-scope row, and
    ///      only a containment pair under a system caller; it is not an exemption from RBAC or
    ///      classification. `BoundRedemption` and `EmergencyContainment` are later four-eyes
    ///      values and are NOT in this enum yet: each arrives with its own stamping site.
    /// `BundleOrchestrator::dispatch()` (`bundle_orchestrator.cpp`) is NOT a
    /// stamping site; it is a pass-through conduit. MCP `execute_bundle`
    /// derives provenance at site 2 above (via `approval_ticket_just_consumed`)
    /// and threads it in as a parameter, same as `principal`/`exec_visible`.
    /// REST `execute_bundle` (`rest_api_v1.cpp`) stamps NOTHING: it threads only
    /// `principal_is_admin` (REST has no ticket flow), so its provenance is always
    /// `None` and a non-admin REST caller never reaches a gated bundle step.
    /// `ServerImpl::
    /// derive_dispatch_caller_for_username` stamps ONLY `principal_is_admin`
    /// (see that field's comment above), never this one — do not confuse the
    /// two; a caller can be admin-stamped there and still reach the gate
    /// with `approval_provenance == None`.
    /// MCP `execute_workflow` / `POST /api/v1/workflows/{id}/execute` (`workflow_execute.hpp`)
    /// are NOT stamping sites: they thread the caller's own `DispatchCaller` to every step
    /// unchanged and leave this field `None` even after a consumed MCP ticket. That ticket binds
    /// the workflow id, the agent list and the ordered step effects (a repoint is refused), but
    /// the steps' pairs are resolved from stored instructions, so for the policy reason given
    /// for the other store-resolved tools above an approval of them is not taken to lift a
    /// step's own approval mode or ExecuteGate.
    /// A sixth stamping site (or a new pass-through conduit) is a diff
    /// against this stated list, not a silent addition — if you are adding
    /// one, update this comment too.
    ApprovalProvenance approval_provenance = ApprovalProvenance::None;

    /// The approval binding (`approval_continuation::approval_binding`): a digest of the spent
    /// approval id and the approved principal, set ONLY by the MCP `execute_instruction` handler
    /// beside the `Ticket` stamp above and empty everywhere else. The chokepoint
    /// (`finalize_classified_command`) sets it as the reserved `approval_binding` parameter of a
    /// covered row (`CommandCapability::continuation_param`) and erases any caller-typed value; a
    /// row that is not covered never carries it. A rebuilt caller that drops this field sends no
    /// binding, so the device answers no start token (fail closed).
    std::string continuation_binding;

    /// #9162: true when the caller's session is a SERVICE-SCOPED API token. The dispatch chokepoint
    /// decides a pair on the MINTER's grant (`principal`) and cannot see the token's scope, so this
    /// field tells the injected permission binders to hold the pair to the ITServiceOwner ceiling too
    /// (`visibility::dispatch_permission_for_caller`). Stamped by `ServerImpl::derive_dispatch_caller` for
    /// every caller derived from a session (and again by the MCP `execute_bundle` handler), so ANY
    /// dispatch a service-scoped session reaches through the shared chokepoint is held to the
    /// ceiling; the bundle surfaces (`POST /api/v1/bundles`, MCP `execute_bundle`) are where that
    /// was missing (the live device reads also decide the ceiling explicitly, before and after their
    /// dispatch). A dispatch from a caller that is NOT derived from the session (see below) is not held
    /// to it at the chokepoint: the REST quarantine routes and the REST echo retention-paused purge
    /// decide a service-scoped token at their scoped-permission gate (ITServiceOwner ceiling,
    /// service tag, and the minting account's state and per-device grant), and REST result-set
    /// create and the deployment routes refuse one. It is threaded
    /// unchanged through `BundleOrchestrator::dispatch`, which rebuilds the caller per step and
    /// must pass it on (the #1398 defect class: a rebuild that drops a field silently defeats its
    /// gate). NOT carried by the callers built by hand rather than derived from a session (the REST
    /// `caller_from_session` helpers, the REST result-set create literal,
    /// `DeploymentRoutes::caller_from_session`, `caller_for_stored_username` (the schedule fire
    /// path and the file search job tick), headless and `system` callers do not stamp it; MCP `quarantine_caller` and the REST
    /// bundle `pre_caller` DO, from the session's `token_scope_service`): a new surface that
    /// dispatches caller-chosen pairs on a service-scoped token's behalf must stamp it.
    /// `tests/test_dispatch_caller_stamping_sites_lexical.py` lists every construction site as
    /// stamped or unstamped (#9193) and fails on an unlisted one. Not an approval field: it only
    /// narrows.
    bool service_scoped = false;

    /// #9163: the owner string written to `command_execution.owner_key` for this dispatch, so a
    /// later result poll can bind a record to the session that dispatched it. WRITTEN ONLY by
    /// `stamp_record_owner` (`execution_scope_rules.hpp`), from `execution_owner_key(session)`
    /// through `record_owner_of`, and that helper is called only from the TWO sanctioned
    /// derivations in server.cpp: `ServerImpl::derive_dispatch_caller` (the operator session
    /// caller) and `ServerImpl::derive_live_dispatch_caller` (#9703: the system-authorized caller
    /// of the DEX perf panels and the device live cards, owner only, nothing else copied from the
    /// session). READ ONLY at the record call in `ServerImpl::build_classified_command` (pinned by
    /// `tests/test_record_owner_read_site_lexical.py`). NEVER an authorization input: no gate,
    /// visibility filter or audit row consults it. Empty means "owns nothing": a service-scoped
    /// session, an empty username, and every hand-built caller (REST `caller_from_session`,
    /// `DeploymentRoutes`, `caller_for_stored_username` (the schedule fire path and the file search job
    /// tick), the scheduler and system callers, and the
    /// callers `BundleOrchestrator::dispatch` rebuilds) leave it empty and so record `''`. A new
    /// stamping site is a diff against this comment, against
    /// `tests/test_record_owner_read_site_lexical.py` and against
    /// `tests/test_dispatch_caller_stamping_sites_lexical.py`.
    std::string record_owner{};
};

/// Build the `DispatchCaller` for a STORED username with no live session. Its two users are the
/// schedule fire path (`ScheduleRunner`) and the file search job tick (`FileSearchJobRunner`), which
/// re-resolve a stored creator's authority from a bare string at each dispatch. Pure so the one
/// decision that matters is directly testable:
///
/// `principal_resolves == false` (the account no longer exists, the auth
/// store errored, or no auth store is wired) returns an EMPTY-principal,
/// deny-all caller — which `build_classified_command` refuses as
/// `AnonymousOperator` BEFORE any permission check runs, independent of the
/// RBAC on/off toggle. This is the ADR-0033 §1 rule ("an unresolvable,
/// missing or unparseable input for a filter that applies denies") applied
/// to the authenticated-actor filter, and it is load-bearing precisely on
/// the RBAC-off default posture: every OTHER dispatch surface derives its
/// caller from a live `auth::Session`, which a deleted account cannot
/// produce, so this resolver is the only place where "the account still
/// exists" must be enforced explicitly rather than falling out of
/// authentication. (Round-2 review finding on #3133: an earlier version
/// returned the bare username with legacy-open visibility here, so a
/// deleted creator's schedule kept firing unfiltered on a default install.)
[[nodiscard]] inline DispatchCaller caller_for_stored_username(const std::string& username,
                                                               bool principal_resolves,
                                                               std::string principal_role,
                                                               authz::VisibleSet exec_visible,
                                                               bool principal_is_admin = false) {
    if (!principal_resolves)
        return DispatchCaller{.exec_visible = authz::deny_all()};
    return DispatchCaller{.principal = username,
                          .principal_role = std::move(principal_role),
                          .exec_visible = std::move(exec_visible),
                          .system = false,
                          .principal_is_admin = principal_is_admin};
}

} // namespace yuzu::server
