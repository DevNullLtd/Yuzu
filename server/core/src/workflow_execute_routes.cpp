#include "workflow_execute_routes.hpp"

#include "dispatch_target_shape.hpp"
#include "http_route_sink.hpp"
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth (#2437)
#include "rest_a4_envelope_http.hpp"
#include "workflow_execute.hpp"

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <mutex>

namespace yuzu::server {

namespace {

constexpr std::string_view kRestAuditContext = "surface=rest";

struct HttpShape {
    int code;
    bool retryable_hint; ///< true: the body carries retry_after_ms 5000
};

[[nodiscard]] HttpShape http_shape(const WorkflowExecuteOutcome& o) {
    using S = WorkflowExecuteStatus;
    switch (o.status) {
    case S::kOk:
        return {202, false};
    case S::kRunIncomplete: // sent something, did not fully succeed: typed status, never a retry hint
        return {202, false};
    case S::kIdempotentReplay: // a repeat of a key: the thin body of the run it is bound to
        return {202, false};
    case S::kIdempotencyConflict: // the key is bound to a different request: terminal
        return {422, false};
    case S::kUnavailable:
        return {503, false}; // a missing dependency is not a transient fault
    case S::kNoPrincipal:
    case S::kEffectDigestFailed:
    case S::kRunFailed: // started, failed part-way: steps may have been sent, so NO retry hint
        return {500, false};
    case S::kStoreFailed:
        return {503, true};
    case S::kDispatchDeniedRetryable: // a read failed (the four-eyes state): the same 500 a send-time refusal gives
        return {500, true};
    case S::kWorkflowNotFound:
    case S::kDestructiveNoVisibleTarget:
        return {404, false};
    case S::kRunCapReached: // capacity: nothing was read or sent, so a retry is safe
        return {429, true};
    case S::kDraining:
        return {503, true};
    case S::kExceedsSyncBudget:
        return {400, false};
    case S::kInvalidWorkflow:
    case S::kUnknownInstruction:
    case S::kUnclassifiedStep:
    case S::kDestructiveUntargeted:
    case S::kExecuteFailed:
    case S::kDefinitionChanged:
        return {400, false};
    case S::kApprovalRequired:
    case S::kDispatchDenied:
        return {403, false};
    case S::kAuditFailed:
        return {503, true};
    case S::kNoAgentsReached:
        return {503, o.retryable};
    }
    return {500, false};
}

/// A4 error body plus the route-local `reason` (and `execution_id` once a run exists), the same
/// extension the instruction-execute route's zero-reach 503s carry. A run that threw part-way
/// names its row as a typed `execution_id` (empty when none was admitted) and the lower-bound
/// `agents_sent` when known, as the instruction-execute route's `dispatch_exception` does.
std::string error_body(httplib::Response& res, const WorkflowExecuteOutcome& o, int code,
                       bool retry_hint, std::string_view remediation = {}) {
    const std::string cid = detail::ensure_correlation_id(res);
    detail::A4ErrorOpts opts;
    if (retry_hint)
        opts.retry_after_ms = kRetryableDenialRetryAfterMs;
    opts.remediation = remediation;
    auto j = nlohmann::json::parse(detail::error_json_a4(code, o.message, cid, opts));
    if (j.contains("error") && j["error"].is_object()) {
        if (!o.reason.empty())
            j["error"]["reason"] = o.reason;
        if (o.status == WorkflowExecuteStatus::kRunFailed) {
            j["error"]["execution_id"] = o.execution_id;
            if (o.agents_sent > 0)
                j["error"]["agents_sent"] = o.agents_sent;
        } else if (!o.execution_id.empty()) {
            j["error"]["execution_id"] = o.execution_id;
        }
    }
    return j.dump();
}

} // namespace

void register_workflow_execute_v1_route(HttpRouteSink& sink, WorkflowExecuteRouteDeps deps) {
    // POST /api/v1/workflows/:id/execute -- start a workflow run against named agents.
    //
    // SOLE surface gate: Workflow:Execute (global; the per-step confinement is the caller's own
    // DispatchCaller, applied at the shared dispatch chokepoint for every step). A service-scoped
    // token is refused by perm_fn (Workflow:Execute is not on kServiceScopeGlobalSafe, which is
    // empty); an engine principal resolves RBAC-only; a supervised MCP-tier token is refused by
    // the approval mirror in perm_fn (#520).
    sink.Post(
        R"(/api/v1/workflows/([^/]+)/execute)",
        [d = std::move(deps)](const httplib::Request& req, httplib::Response& res) {
            if (!d.perm_fn || !d.perm_fn(req, res, "Workflow", "Execute"))
                return;
            // An unwired audit sink fails CLOSED: this route is audit-first (the `requested` row is
            // written before any effect), so a deployment with no sink cannot be treated as
            // "audit off". Behind the gate (an unauthorised caller learns nothing about the
            // configuration) and before any body work, lease, store read or dispatch. No retry
            // hint: an unwired sink is a server defect, not a transient fault. The instruction
            // twin answers the same way.
            if (!d.persist_audit_fn && !d.audit_fn) {
                static std::once_flag logged; // once per process, not per request
                std::call_once(logged, [] {
                    spdlog::error("POST /api/v1/workflows/{{id}}/execute: no audit sink is wired; "
                                  "refusing every request with 503 (server configuration defect)");
                });
                res.status = 503;
                res.set_header("Sec-Audit-Failed", "true");
                nlohmann::json j = nlohmann::json::parse(detail::error_json_a4(
                    503, "audit subsystem not configured; nothing was sent",
                    detail::ensure_correlation_id(res),
                    detail::A4ErrorOpts{
                        .remediation = "the server has no audit sink wired; this is a server "
                                       "configuration defect and retrying will not help"}));
                j["error"]["reason"] = "audit_unavailable";
                res.set_content(j.dump(), "application/json");
                return;
            }

            // The call's ONE correlation id: the response header, the error body, the run's own
            // row and the `correlation_id=` token of every `workflow.execute` row this call writes.
            const std::string cid = detail::ensure_correlation_id(res);
            const std::string workflow_id = req.matches[1].str();
            const WorkflowAuditFn audit = [&](const std::string& action, const std::string& result,
                                              const std::string& target_id,
                                              const std::string& detail_text) {
                if (d.persist_audit_fn)
                    return d.persist_audit_fn(req, action, result, "workflow", target_id,
                                              detail_text);
                d.audit_fn(req, action, result, "workflow", target_id, detail_text);
                return true; // the plain sink reports no persist failure
            };
            // A refusal before the sequence runs still leaves a `denied` row (the instruction
            // twin's `audit_pre_core_denial`); a lost row sets Sec-Audit-Failed and the 400 itself
            // stands. The id is cleaned in the row (`workflow_audit_target`), never raw, and the
            // body never echoes it.
            const auto refuse_pre_core = [&](std::string_view message, const std::string& reason) {
                if (!audit_workflow_pre_core_denial(audit, kRestAuditContext, cid, reason,
                                                    workflow_id))
                    res.set_header("Sec-Audit-Failed", "true");
                res.status = 400;
                nlohmann::json j = nlohmann::json::parse(
                    detail::error_json_a4(400, message, cid, detail::A4ErrorOpts{}));
                j["error"]["reason"] = reason;
                res.set_content(j.dump(), "application/json");
            };

            // A malformed id (control byte, NUL included, invalid UTF-8, over-length) is refused
            // before the key, the body, the lease or any read, and never retryable: the store would
            // cut a NUL at the bind and run a DIFFERENT workflow, or raise 22021 and read as a 503.
            // The message never echoes the id, and the audit row carries it bounded and cleaned.
            if (const auto bad_id = check_workflow_id(workflow_id)) {
                refuse_pre_core(bad_id->message, bad_id->reason);
                return;
            }

            // The optional client idempotency key, bound-checked before anything is read or
            // leased. Exactly one header: two values are ambiguous, and which one a proxy kept
            // is not something to guess at when the answer decides whether steps are re-sent.
            std::string idempotency_key;
            if (req.has_header("Idempotency-Key")) {
                const auto bad =
                    req.get_header_value_count("Idempotency-Key") != 1
                        ? std::optional<WorkflowExecuteBodyError>{WorkflowExecuteBodyError{
                              "idempotency_key_invalid", "send the Idempotency-Key header once"}}
                        : check_workflow_idempotency_key(req.get_header_value("Idempotency-Key"));
                if (bad) {
                    refuse_pre_core(bad->message, bad->reason);
                    return;
                }
                idempotency_key = req.get_header_value("Idempotency-Key");
            }

            // #2437-class guard: raw-text depth check BEFORE the parse.
            if (mcp::json_exceeds_depth(req.body, mcp::kMcpMaxJsonDepth)) {
                refuse_pre_core("request body nests too deeply", "body_depth");
                return;
            }
            const auto body = nlohmann::json::parse(req.body, nullptr, false);
            if (body.is_discarded()) {
                refuse_pre_core("invalid JSON", "invalid_json");
                return;
            }
            auto agent_ids = parse_workflow_execute_body(body);
            if (!agent_ids) {
                if (d.metrics) {
                    try {
                        d.metrics
                            ->counter("yuzu_server_dispatch_target_rejected_total",
                                      {{"route", "workflow"}, {"reason", agent_ids.error().reason}})
                            .increment();
                    } catch (...) { // NOLINT(bugprone-empty-catch) observability must not fail a refusal
                    }
                }
                refuse_pre_core(agent_ids.error().message, agent_ids.error().reason);
                return;
            }

            // The caller's REAL DispatchCaller (identity, JIT-aware admin flag, visible set).
            // Unwired derivation fails closed on visibility (present-EMPTY set, never nullopt).
            // approval_provenance stays None: REST has no ticket flow.
            const DispatchCaller caller =
                d.caller_fn ? d.caller_fn(req) : DispatchCaller{.exec_visible = authz::deny_all()};

            // The run's clock starts here, so everything below counts against the budget.
            const auto deadline = std::chrono::steady_clock::now() + kWorkflowSyncBudget;

            WorkflowExecutePorts ports;
            ports.api = d.workflow_api.get();
            ports.run = d.workflow_run;
            ports.idempotency_lookup = d.workflow_idempotency_lookup;
            ports.instruction_store_open = d.instruction_store_open && d.instruction_store_open();
            ports.approval_gate_available = d.approval_gate_available && d.approval_gate_available();
            ports.lookup = d.lookup;
            ports.classify = d.classify;
            ports.authorize = d.authorize;
            if (d.command_dispatch_fn || d.command_dispatch_fn_concurrency) {
                ports.dispatch = [&d](const WorkflowStepInstruction& def,
                                      const std::vector<std::string>& ids,
                                      const std::unordered_map<std::string, std::string>& params,
                                      const DispatchCaller& c) {
                    // ADR-1007 per-device concurrency gate when wired; plain otherwise.
                    return d.command_dispatch_fn_concurrency
                               ? d.command_dispatch_fn_concurrency(def.plugin, def.action, ids, "",
                                                                   params, /*execution_id=*/"", c,
                                                                   def.id, def.concurrency_mode)
                               : d.command_dispatch_fn(def.plugin, def.action, ids, "", params,
                                                       /*execution_id=*/"", c);
                };
            }
            ports.audit = audit;
            ports.emit = bind_event_emit(d.emit_event_fn, req, d.metrics);
            ports.count_target_rejected = [&](std::string_view reason) {
                if (!d.metrics)
                    return;
                try {
                    d.metrics
                        ->counter("yuzu_server_dispatch_target_rejected_total",
                                  {{"route", "workflow"}, {"reason", std::string(reason)}})
                        .increment();
                } catch (...) { // NOLINT(bugprone-empty-catch) observability must not fail a refusal
                }
            };
            ports.count_run_threw = [&] {
                if (!d.metrics)
                    return;
                try {
                    d.metrics
                        ->counter("yuzu_server_dispatch_fanout_throw_total",
                                  {{"route", "workflow"}, {"phase", "dispatch"}})
                        .increment();
                } catch (...) { // NOLINT(bugprone-empty-catch) observability must not fail the answer
                }
            };
            ports.count_dispatch_denied = [&](std::string_view reason) {
                if (!d.metrics)
                    return;
                try {
                    d.metrics
                        ->counter("yuzu_server_dispatch_denied_total",
                                  {{"reason", std::string(reason)}})
                        .increment();
                } catch (...) { // NOLINT(bugprone-empty-catch) observability must not fail a refusal
                }
            };

            ports.count_run_outcome = make_workflow_run_outcome_counter(d.metrics);
            ports.count_idempotent = [&](std::string_view outcome) {
                if (!d.metrics)
                    return;
                try {
                    d.metrics
                        ->counter(kWorkflowRunIdempotentMetric, {{"outcome", std::string(outcome)}})
                        .increment();
                } catch (...) { // NOLINT(bugprone-empty-catch) observability must not fail an answer
                }
            };

            WorkflowExecuteRequest wreq;
            wreq.workflow_id = workflow_id;
            wreq.agent_ids = std::move(*agent_ids);
            wreq.caller = caller;
            wreq.audit_context = std::string(kRestAuditContext);
            wreq.correlation_id = cid;
            wreq.deadline = deadline;
            wreq.idempotency_key = idempotency_key;
            // The run is synchronous on this handler thread, so `req` outlives every use of the
            // closure and no copy of it is kept. The principal is the one `caller_fn` resolved
            // (the session's username), the value `revalidate_stream` compares the credential to.
            wreq.reauthorize_retry_delay = d.reauthorize_retry_delay;
            if (d.revalidate)
                wreq.reauthorize = [&req, &d, principal = caller.principal] {
                    return d.revalidate(req, principal);
                };

            WorkflowExecuteOutcome out;
            // The idempotency pre-check, BEFORE admission: a repeat of a key is a short read, so it
            // is answered while the server drains and when the run cap is full, and a replay never
            // holds a lease. A throw here is as retryable as one in prepare: nothing was sent.
            bool answered = false;
            if (!idempotency_key.empty()) {
                try {
                    if (auto early = check_workflow_idempotency(ports, wreq)) {
                        out = std::move(*early);
                        answered = true;
                    } else {
                        wreq.idempotency_prechecked = true;
                    }
                } catch (const std::exception& e) {
                    spdlog::error("workflow execute (REST v1) idempotency check threw: {}",
                                  e.what());
                    out.status = WorkflowExecuteStatus::kStoreFailed;
                    out.message = "workflow execution failed";
                    out.reason = "internal_error";
                    out.retryable = true;
                    answered = true;
                }
            }

            if (!answered) {
                // ADMISSION, before any read of the workflow and before the `requested` row: a
                // synchronous run holds this worker for up to the budget, so it leases from the
                // one shared held-open budget, and a draining server starts no new run. The lease
                // is a plain local: the response is synchronous, so a return or a throw releases
                // it.
                auto admission = admit_workflow_run(d.stream_budget, d.draining, caller.principal,
                                                    d.metrics);
                if (admission.refusal) {
                    const auto& refused = *admission.refusal;
                    const auto shape = http_shape(refused);
                    res.status = shape.code;
                    res.set_header("Retry-After",
                                   std::to_string((kWorkflowRunCapRetryAfterMs + 999) / 1000));
                    res.set_content(error_body(res, refused, shape.code, shape.retryable_hint,
                                               refused.remediation),
                                    "application/json");
                    return;
                }
                try {
                    out = apply_workflow_execute(ports, wreq);
                } catch (const std::exception& e) {
                    // Reached only for a throw BEFORE the `requested` row (the prepare half):
                    // nothing was sent, so retrying is safe. A throw after that row comes back as
                    // kRunFailed.
                    spdlog::error("workflow execute (REST v1) threw: {}", e.what());
                    out.status = WorkflowExecuteStatus::kStoreFailed;
                    out.message = "workflow execution failed";
                    out.reason = "internal_error";
                    out.retryable = true;
                }
            }

            // A repeat of a key: the thin body of the run it is bound to, never a new run. 202 like
            // the original; a run still in progress adds Retry-After (poll it, do not re-send).
            if (out.status == WorkflowExecuteStatus::kIdempotentReplay) {
                if (!out.audit_persisted)
                    res.set_header("Sec-Audit-Failed", "true");
                if (out.replay_status == kReplayRunning)
                    res.set_header("Retry-After",
                                   std::to_string((kIdempotentRunningRetryAfterMs + 999) / 1000));
                res.status = 202;
                res.set_content(
                    nlohmann::json({{"data", workflow_idempotent_replay_json(out, workflow_id)},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }

            // A run that sent something is a 202 whose `status` says how it ended: `completed`
            // for a full success, `partial`, `aborted` or `interrupted` (retryable:false) otherwise (D7: a 5xx
            // would invite a blind re-send of steps that were already sent).
            if (out.status == WorkflowExecuteStatus::kOk ||
                out.status == WorkflowExecuteStatus::kRunIncomplete) {
                if (!out.audit_persisted)
                    res.set_header("Sec-Audit-Failed", "true");
                res.status = 202;
                res.set_content(nlohmann::json({{"data", workflow_execute_result_json(out, workflow_id)},
                                                {"meta", {{"api_version", "v1"}}}})
                                    .dump(),
                                "application/json");
                return;
            }

            const auto shape = http_shape(out);
            res.status = shape.code;
            if (out.status == WorkflowExecuteStatus::kAuditFailed ||
                ((!out.execution_id.empty() || out.status == WorkflowExecuteStatus::kRunFailed) &&
                 !out.audit_persisted))
                res.set_header("Sec-Audit-Failed", "true");
            const std::string_view remediation =
                out.status == WorkflowExecuteStatus::kApprovalRequired
                    ? "run each instruction through its own approval; a workflow only runs steps "
                      "this caller may run without one"
                    : std::string_view{out.remediation};
            res.set_content(error_body(res, out, shape.code, shape.retryable_hint, remediation),
                            "application/json");
        });
}

} // namespace yuzu::server
