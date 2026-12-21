#include "command_v1_routes.hpp"

#include "authz_model.hpp"               // authz::to_string(Operation)
#include "dispatch_denial_text.hpp"      // describe_dispatch_denial
#include "dispatch_secrets.hpp"          // secret_reference_refusal
#include "dispatch_destructive_gate.hpp" // evaluate_destructive_targeting / confine_destructive_targets
#include "dispatch_send_progress.hpp"    // SendProgress / SendProgressScope
#include "http_route_sink.hpp"
#include "mcp_input_bounds.hpp"     // kExecInstr* bounds + check_exec_instruction_shape
#include "mcp_jsonrpc.hpp"          // mcp::json_exceeds_depth / kMcpMaxJsonDepth (#2437 depth guard)
#include "request_credential_pin.hpp" // request_pin::refused_principal
#include "rest_a4_envelope_http.hpp" // detail::a4_denial / ensure_correlation_id
#include "rest_audit.hpp"           // detail::emit_behavioral_audit
#include "sensitive_instruction_params.hpp" // redact_sensitive_instruction_params
#include "web_utils.hpp"            // audit_token (CWE-117)

#include <yuzu/log_token.hpp>
#include <yuzu/protective_actions.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <exception>
#include <string>
#include <mutex>
#include <utility>

namespace yuzu::server::command_v1 {

namespace {

// The shared retry hint (`dispatch_zero_reach.hpp`): a retryable denial and every other retryable
// answer on this route carry the same 5 s.
constexpr std::int64_t kRetryAfterMs = kRetryableDenialRetryAfterMs;

[[nodiscard]] std::string lowered(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

[[nodiscard]] bool is_targeting_reason(std::string_view reason) {
    for (const auto r : kTargetingShapeReasons)
        if (r == reason)
            return true;
    return false;
}

void count_target_rejected(yuzu::MetricsRegistry* metrics, std::string_view reason) {
    if (metrics == nullptr)
        return;
    try {
        metrics
            ->counter("yuzu_server_dispatch_target_rejected_total",
                      {{"route", "command_v1"}, {"reason", std::string(reason)}})
            .increment();
    } catch (const std::exception& e) {
        spdlog::error("dispatch_target_rejected_total counter threw (reason={}): {}", reason,
                      e.what());
    } catch (...) {
        spdlog::error("dispatch_target_rejected_total counter threw (reason={})", reason);
    }
}

/// A chokepoint refusal, counted by its closed reason token. Shared by the admission dry run and
/// the post-write repeat of it, so both report one series.
void count_dispatch_denied(yuzu::MetricsRegistry* metrics, std::string_view reason) {
    if (metrics == nullptr)
        return;
    try {
        metrics->counter("yuzu_server_dispatch_denied_total", {{"reason", std::string(reason)}})
            .increment();
    } catch (...) { // NOLINT(bugprone-empty-catch)
        // observability must never fail the request
    }
}

void count_bookkeeping_failed(yuzu::MetricsRegistry* metrics, const char* op) {
    if (metrics == nullptr)
        return;
    try {
        metrics
            ->counter("yuzu_exec_tracker_bookkeeping_failed_total",
                      {{"op", op}, {"surface", "rest"}})
            .increment();
    } catch (...) { // NOLINT(bugprone-empty-catch)
        // observability must never fail the request
    }
}

/// A dispatch that THREW (any exception type), counted on the shared fan-out-throw family so one
/// alert (YuzuDispatchFanoutThrew) covers every dispatch surface. `phase` is `dispatch`.
void count_dispatch_threw(yuzu::MetricsRegistry* metrics) {
    if (metrics == nullptr)
        return;
    try {
        metrics
            ->counter("yuzu_server_dispatch_fanout_throw_total",
                      {{"route", "command_v1"}, {"phase", "dispatch"}})
            .increment();
    } catch (...) { // NOLINT(bugprone-empty-catch)
        // observability must never fail the request
    }
}

/// The A4 envelope plus the machine-readable `reason` (and any extra string/int fields) inside
/// the `error` object. One builder, so every refusal of this route has the one shape.
[[nodiscard]] std::string error_body(httplib::Response& res, int status, std::string_view message,
                                     std::string_view reason,
                                     const detail::A4ErrorOpts& opts = {},
                                     const nlohmann::json& extra = nlohmann::json::object()) {
    auto j = nlohmann::json::parse(detail::a4_denial(res, status, message, opts), nullptr, false);
    if (j.is_discarded() || !j.contains("error") || !j["error"].is_object())
        return detail::a4_denial(res, status, message, opts); // never reached: the builder is ours
    if (!reason.empty())
        j["error"]["reason"] = std::string(reason);
    for (const auto& [k, v] : extra.items())
        j["error"][k] = v;
    return j.dump();
}

[[nodiscard]] Deps::AuditFn bind_audit(const Deps& d, const auth::Session& session) {
    // The effective role is read once per binding, as AuthRoutes' own binder does.
    std::string role = auth::role_to_string(auth::effective_role(session));
    return [writer = d.audit_as_session, session, role = std::move(role)](
               const httplib::Request& req, const std::string& action, const std::string& result,
               const std::string& target_type, const std::string& target_id,
               const std::string& detail) {
        return writer(req, session, role, action, result, target_type, target_id, detail);
    };
}

/// The 401 and the `denied` row for a request that carried a second account's credential.
void refuse_principal_changed(const Deps& d, const auth::Session& first, const std::string& other,
                              const httplib::Request& req, httplib::Response& res,
                              const std::string& cid) {
    res.status = 401;
    res.set_content(error_body(res, 401, "the authenticated principal changed during the request",
                               "principal_changed", {.remediation = "retry the request"}),
                    "application/json");
    const auto audit_first = bind_audit(d, first);
    (void)detail::emit_behavioral_audit(
        audit_first, req, res, "command.dispatch", "denied", "command", "",
        "reason=principal_changed now=" + audit_token(other) + " correlation_id=" + cid);
}

/// For a gate or a second lookup that answered 401 because the request pin refused another
/// account's credential (`request_credential_pin.hpp`): the same answer as the comparison in
/// `handle_post` would have given.
void refuse_pinned_out_principal(const Deps& d, const auth::Session& first,
                                 const httplib::Request& req, httplib::Response& res) {
    const std::string& other = request_pin::refused_principal();
    if (res.status != 401 || other.empty())
        return;
    refuse_principal_changed(d, first, other, req, res,
                             ::yuzu::log_token(detail::ensure_correlation_id(res)));
}

/// Everything after the gate. `first` is the session the route authenticated at entry.
void handle_post(const Deps& d, const auth::Session& first, const httplib::Request& req,
                 httplib::Response& res) {
    // The id as it is embedded in audit rows: through `log_token` like instruction_execute.cpp's
    // `cid_suffix`, so both twins write the same bytes (identical for any minted id). The BODY
    // and the response header re-read the header value untouched (`a4_denial`).
    const std::string cid = ::yuzu::log_token(detail::ensure_correlation_id(res));

    // The second resolution must name the SAME principal as the first: a request whose credentials
    // resolve to two principals was gated as one and would be attributed to, and dispatched as, the
    // other.
    auto resolved = d.auth_fn(req, res);
    if (!resolved) {
        refuse_pinned_out_principal(d, first, req, res);
        return;
    }
    const auth::Session& session = *resolved;
    if (session.username != first.username) {
        refuse_principal_changed(d, first, session.username, req, res, cid);
        return;
    }
    const Deps::AuditFn audit = bind_audit(d, session);

    // What was being attempted, once known, for every row after the body parses.
    std::string what;
    const auto detail_of = [&](std::string_view reason) {
        std::string out = "reason=" + std::string(reason);
        if (!what.empty())
            out += " " + what;
        return out + " correlation_id=" + cid;
    };
    // A refusal: the A4 body with `reason`, a `denied` row, and (for the closed targeting set) the
    // counter. The row's persist outcome does not change the refusal's status (a correct 400 must
    // not become an outage); emit_behavioral_audit sets Sec-Audit-Failed when it fails.
    const auto refuse = [&](int status, std::string_view reason, std::string_view message,
                            std::string_view remediation = {},
                            std::optional<std::int64_t> retry_after_ms = std::nullopt) {
        if (is_targeting_reason(reason) || reason == kReasonDestructiveUntargeted ||
            reason == kReasonForensicUntargeted || reason == kReasonDestructiveNoVisibleTarget ||
            reason == kReasonBodyType || reason == kReasonParamKeyInvalid)
            count_target_rejected(d.metrics, reason);
        (void)detail::emit_behavioral_audit(audit, req, res, "command.dispatch", "denied",
                                            "command", "", detail_of(reason));
        res.status = status;
        res.set_content(error_body(res, status, message, reason,
                                   {.retry_after_ms = retry_after_ms, .remediation = remediation}),
                        "application/json");
    };

    // #2437-class guard: the raw-text depth check BEFORE any parse of this body.
    if (mcp::json_exceeds_depth(req.body, mcp::kMcpMaxJsonDepth)) {
        refuse(400, "body_depth", "request body nests too deeply",
               "flatten the request body and re-send");
        return;
    }
    // Parsed with allow_exceptions=false: a parse failure (or std::bad_alloc) is a refusal here,
    // never a body that continues as "named no target" and broadcasts.
    const auto body = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
    if (!body.is_object()) {
        refuse(400, kReasonBodyType, "request body must be a JSON object");
        return;
    }
    if (auto bv = check_command_v1_request(body)) {
        refuse(400, bv->reason, bv->message, "correct the request to the documented shape and re-send");
        return;
    }

    // Agent plugins register actions in lowercase and match case-sensitively; normalise as MCP does.
    const std::string plugin = lowered(body["plugin"].get<std::string>());
    const std::string action = lowered(body["action"].get<std::string>());
    what = audit_token(plugin) + ":" + audit_token(action);

    std::unordered_map<std::string, std::string> params;
    if (body.contains("params"))
        for (const auto& [k, v] : body["params"].items())
            params[k] = v.is_string() ? v.get<std::string>() : v.dump();

    std::vector<std::string> agent_ids;
    if (body.contains("agent_ids"))
        for (const auto& v : body["agent_ids"])
            agent_ids.push_back(v.get<std::string>());
    std::string scope = body.contains("scope") ? body["scope"].get<std::string>() : std::string{};

    // An omitted target is the fleet; a SUPPLIED one that resolved to nothing is never widened.
    // check_command_v1_request already refuses those shapes, so this is the second line of defence
    // at the one place a bypass would turn a specific-looking target list into the whole fleet.
    // The legacy `POST /api/command` event carries the scope the CALLER sent ("" when omitted),
    // never the `__all__` default applied below, so the twin's event payload is identical.
    const std::string event_scope = scope;
    if (scope.empty() && agent_ids.empty()) {
        if (targeting_supplied(body)) {
            refuse(400, body.contains("agent_ids") ? kReasonAgentIdsEmpty : kReasonScopeEmpty,
                   "a targeting argument was supplied but resolved to no target; omit it entirely "
                   "to target all agents");
            return;
        }
        scope = std::string(kBroadcastScope);
    }

    // Destructive / Forensics targeting (#3685): ONE decision, shared with /api/command and MCP.
    // No `default:`: a new verdict is a build failure here, not a silent fall-through.
    const auto gate = evaluate_destructive_targeting(d.classify_fn(plugin, action),
                                                     /*valid_nonempty_agent_ids=*/!agent_ids.empty(),
                                                     /*scope_key_present=*/!scope.empty(),
                                                     /*agent_id_count=*/agent_ids.size());
    switch (gate.verdict) {
    case DestructiveTargetingVerdict::NotDestructive:
        break;
    case DestructiveTargetingVerdict::ClassifyMiss:
        // The dispatch-chokepoint dry run below denies a miss locally, with the discriminated
        // reason; nothing of its own to do here (MCP's Policy B).
        break;
    case DestructiveTargetingVerdict::Targeted:
    case DestructiveTargetingVerdict::RefuseUntargeted: {
        const auto& cap = *gate.capability;
        // The pair's own securable FIRST (403 before 400), as /api/command does: for the rows whose
        // securable is not Execution this is real elevation.
        if (!d.perm_fn(req, res, std::string(cap.securable),
                       std::string(authz::to_string(cap.operation))))
            return;
        if (gate.verdict == DestructiveTargetingVerdict::RefuseUntargeted) {
            refuse(400, gate.refusal_reason, gate.refusal_message,
                   remediation_for_refusal_reason(gate.refusal_reason));
            return;
        }
        // Confine to the caller's visible agents. FAIL CLOSED: an unwired or degraded read is
        // "none visible", the opposite of authz::VisibleSet's nullopt. An id outside the set is
        // dropped silently (it must not disclose that the device exists).
        std::optional<std::vector<std::string>> visible;
        if (d.visible_agents_fn)
            visible = d.visible_agents_fn(session.username);
        agent_ids = confine_destructive_targets(agent_ids, DestructiveVisibleAgents{std::move(visible)});
        if (agent_ids.empty()) {
            refuse(404, kReasonDestructiveNoVisibleTarget, kDestructiveNoVisibleAgentMessage);
            return;
        }
        break;
    }
    }

    // The caller: identity AND the real principal_is_admin / exec_visible (service-scoped and
    // engine principals included). approval_provenance stays None: REST has no ticket flow.
    DispatchCaller caller = d.derive_caller_fn(session); // re-derived after the last write below

    // The dispatch chokepoint's dry run (classify + authorize + kill switch), so a denial is a
    // discriminated refusal rather than an ambiguous zero-reach.
    const auto decision = d.authorize_dispatch_fn(caller, plugin, action);
    const auto refuse_denial = [&](const detail::DispatchDenial& denial) {
        const std::string_view reason = detail::to_string(denial.reason);
        auto text = describe_dispatch_denial(denial.reason, plugin, action, denial,
                                             DenialSurface::kRest);
        int status = 500;
        switch (text.cls) {
        case DispatchDenialClass::kInvalidParams:
            status = 400;
            break;
        case DispatchDenialClass::kPermissionDenied:
            status = 403;
            break;
        case DispatchDenialClass::kInternal:
            status = 500;
            break;
        }
        if (denial.reason == detail::DispatchDenialReason::ApprovalRequired)
            text.remediation = "this route creates no approval ticket and accepts none: dispatch "
                               "as an administrator. POST /api/instructions/{id}/execute "
                               "dispatches through the same gate, and an approval created there "
                               "cannot be redeemed yet (#6064)";
        spdlog::warn("dispatch denied: {} reason={} securable={} caller={}", what, reason,
                     audit_token(denial.securable), audit_token(session.username));
        count_dispatch_denied(d.metrics, reason);
        // No `.permission`: a chokepoint denial (approval, identity, kill switch) is not cured by
        // granting one securable, so the field would claim a false self-remediation.
        // A retryable class (a failed read: `secret_unavailable`, `four_eyes_state_unknown`) carries
        // the same hint the send-time answer carries; a permanent one carries none.
        refuse(status, reason, text.message, text.remediation,
               zero_reach_denial(denial.reason).retryable
                   ? std::optional<std::int64_t>(kRetryAfterMs)
                   : std::nullopt);
    };
    if (!decision) {
        refuse_denial(decision.error());
        return;
    }
    // A value typed into the row's secret-reference field is stored nowhere unless it is a
    // well-formed reference: judged here, before the `requested` row, the execution row or any
    // detail that carries the parameters. The refusal names the parameter's class, never the value.
    if (const auto refused = detail::secret_reference_refusal(*decision, params)) {
        refuse_denial(*refused);
        return;
    }

    // Fail-closed `requested` row BEFORE the dispatch (ADR-0033 section 9): no durable evidence,
    // no effect.
    {
        const auto arm = classify_dispatch_arm(!agent_ids.empty(), scope);
        const std::string requested = what + " arm=" + std::string(dispatch_arm_label(arm)) +
                                      " ids=" + std::to_string(agent_ids.size()) +
                                      " correlation_id=" + cid;
        if (!detail::emit_behavioral_audit(audit, req, res, "command.dispatch", "requested",
                                           "command", "", requested)) {
            res.status = 503;
            res.set_content(error_body(res, 503,
                                       "audit subsystem unavailable; refusing to dispatch without "
                                       "durable evidence",
                                       "audit_unavailable",
                                       {.retry_after_ms = kRetryAfterMs,
                                        .remediation = "retry the request"}),
                            "application/json");
            return;
        }
    }

    std::string execution_id;
    if (d.execution.create) {
        // The port may throw (a pool or driver fault). The `requested` row is already written
        // and nothing has been dispatched, so a throw answers 503 after a `failure` row rather
        // than unwinding with no outcome row.
        std::expected<std::string, std::string> created;
        bool create_threw = false;
        try {
            created = d.execution.create(
                session.username, scope,
                nlohmann::json(redact_sensitive_instruction_params(params)).dump());
        } catch (const std::exception& e) {
            spdlog::error("POST /api/v1/commands: create_execution threw: {}", e.what());
            create_threw = true;
        } catch (...) {
            spdlog::error("POST /api/v1/commands: create_execution threw an unknown exception");
            create_threw = true;
        }
        if (create_threw) {
            (void)detail::emit_behavioral_audit(audit, req, res, "command.dispatch", "failure",
                                                "command", "",
                                                "reason=execution_record_exception " + what +
                                                    " correlation_id=" + cid);
            res.status = 503;
            res.set_content(error_body(res, 503,
                                       "execution history unavailable: nothing was dispatched",
                                       "execution_record_unavailable",
                                       {.retry_after_ms = kRetryAfterMs,
                                        .remediation = "retry the request"}),
                            "application/json");
            return;
        }
        if (created.has_value()) {
            execution_id = *created;
        } else {
            spdlog::warn("POST /api/v1/commands: create_execution failed ({}); dispatching with "
                         "an empty execution_id principal={} command={}",
                         created.error(), audit_token(session.username), what);
        }
    }
    const auto cancel_execution = [&] {
        if (execution_id.empty() || !d.execution.mark_cancelled)
            return;
        bool ok = false;
        try {
            ok = d.execution.mark_cancelled(execution_id, session.username);
        } catch (...) { // a throwing cancel is a failed cancel: the refusal still answers
            ok = false;
        }
        if (!ok) {
            spdlog::error("POST /api/v1/commands: mark_cancelled failed for execution_id={}",
                          execution_id);
            count_bookkeeping_failed(d.metrics, "mark_cancelled");
        }
    };

    // #7110: the route's own writes are done (the requested row and the execution row); a grant, a
    // JIT elevation or a visible set can move while either is written, so decide again here.
    // Not re-decided: the chokepoint's own provenance-record write, see
    // docs/user-manual/rest-api.md 'Refused after the audit row'.
    {
        const auto revoked = [&](std::string_view how) {
            (void)detail::emit_behavioral_audit(audit, req, res, "command.dispatch", "failure",
                                                "command", "",
                                                "reason=permission_revoked " + std::string(how) +
                                                    " " + what + " correlation_id=" + cid +
                                                    " execution_id=" + audit_token(execution_id));
            cancel_execution();
            res.status = 403;
            res.set_content(
                error_body(res, 403, "permission revoked after the request was recorded",
                           "permission_revoked",
                           {.remediation = "this request was not dispatched; the permission it "
                                           "needs was withdrawn while it was being recorded"}),
                "application/json");
        };
        // The credentials resolve again to the same principal, and the caller is derived from THAT
        // resolution: the role and the admin bit are session snapshots (a JIT elevation that lapsed
        // during the writes is gone from the fresh one).
        //
        // `withdrawn` names the gate that refused; empty = admitted. The rechecks read stores (the
        // session, the RBAC and management-group views), so one can throw: that is a withdrawn
        // permission too (the deny-on-degrade mapping of `require_permission`, ADR-0041), refused
        // here with the failure row and the cancel, never an escape that leaves the `requested`
        // row and the execution row without an outcome.
        std::string withdrawn;
        try {
            const auto fresh = d.auth_fn(req, res);
            if (!fresh || fresh->username != session.username) {
                withdrawn = "gate=session";
            } else if (!d.perm_fn(req, res, "Execution", "Execute")) {
                // With RBAC off the dry run admits every human principal, so a JIT elevation
                // that lapsed during the writes is caught only by the route's own gate.
                withdrawn = "gate=route";
            } else if (gate.verdict == DestructiveTargetingVerdict::Targeted && gate.capability &&
                       !d.perm_fn(req, res, std::string(gate.capability->securable),
                                  std::string(authz::to_string(gate.capability->operation)))) {
                withdrawn = "gate=securable";
            } else {
                caller = d.derive_caller_fn(*fresh);
                if (const auto again = d.authorize_dispatch_fn(caller, plugin, action); !again) {
                    const std::string_view reason = detail::to_string(again.error().reason);
                    // A chokepoint refusal is counted as the admission dry run counts it.
                    count_dispatch_denied(d.metrics, reason);
                    withdrawn = std::string("gate=dispatch dispatch_reason=") + std::string(reason);
                }
            }
        } catch (const std::exception& e) {
            spdlog::error("POST /api/v1/commands: post-write admission recheck failed: {}",
                          e.what());
            withdrawn = "gate=exception";
        } catch (...) {
            spdlog::error("POST /api/v1/commands: post-write admission recheck failed: unknown "
                          "exception");
            withdrawn = "gate=exception";
        }
        if (!withdrawn.empty()) {
            revoked(withdrawn);
            return;
        }
    }

    // Built BEFORE the dispatch (execution_mutation.cpp's `threw_detail` pattern): a second
    // bad_alloc while building them after the throw must not escape without a `failure` row. The
    // arm upgrades them when it learns a partial count, and keeps these if that cannot allocate.
    // No retry hint in either: whether any agent received the command is unknown, and a blind
    // retry could dispatch it twice.
    const std::string cid_tail = " correlation_id=" + cid; // kept apart: agents_sent goes BEFORE it
    std::string threw_detail =
        "reason=dispatch_exception " + what + " execution_id=" + audit_token(execution_id) + cid_tail;
    std::string threw_remediation =
        execution_id.empty()
            ? "the dispatch failed part-way and some agents may already have received the "
              "command; no execution record was created to attach per-agent results to, so "
              "confirm on the devices before sending it again"
            : "the dispatch failed part-way and some agents may already have received the "
              "command; the execution was left running, not cancelled, so results from any agent "
              "that did receive it are still recorded against it: check its per-agent results "
              "before sending it again; the server closes the record by itself ONLY if no agent "
              "ever responds, a record an agent has answered will NOT close by itself, and "
              "cancel_execution (POST /api/v1/executions/{id}/cancel) closes it";

    ConfinedDispatchOutcome outcome;
    SendProgress progress; // sends accepted by the send path before a throw (dispatch_send_progress.hpp)
    bool threw = false;
    try {
        const SendProgressScope send_scope(progress);
        outcome = d.dispatch_fn(plugin, action, agent_ids, scope, params, execution_id, caller);
    } catch (const std::exception& e) {
        spdlog::error("POST /api/v1/commands: dispatch failed: {}", e.what());
        threw = true;
    } catch (...) {
        spdlog::error("POST /api/v1/commands: dispatch failed: unknown exception");
        threw = true;
    }
    if (threw) {
        count_dispatch_threw(d.metrics);
        // The execution row is deliberately NOT cancelled (up8-3 / sg-5): whether any agent
        // already received the command is unknown, and a `cancelled` row with agents_targeted 0
        // would tell every reader nothing was sent. It stays `running` (the tracker has no
        // `failed` status).
        //
        // When the send path accepted sends before the throw, that count is stored as the row's
        // `agents_targeted` (set_targeted also refreshes the counters), so those agents' results
        // complete the row through the ordinary refresh_counts path; without it the row could
        // never close (refresh_counts promotes only when agents_targeted > 0 and the
        // stuck-execution reaper excludes any row an agent has answered). With NO accepted send
        // the row stays at 0 and the reaper cancels it if no agent ever answers. The count is a
        // lower bound (see dispatch_send_progress.hpp).
        const bool any_sent = progress.sent > 0;
        bool recorded = false;
        if (any_sent && !execution_id.empty() && d.execution.set_targeted) {
            try {
                recorded = d.execution.set_targeted(execution_id, progress.sent);
            } catch (...) {
                recorded = false;
            }
            if (!recorded) {
                spdlog::error("POST /api/v1/commands: set_agents_targeted failed for "
                              "execution_id={} after a dispatch that threw",
                              execution_id);
                count_bookkeeping_failed(d.metrics, "set_agents_targeted");
            }
        }
        if (any_sent) {
            // `agents_sent` is on the row and in the body whenever it is known, whether or not
            // the count could be stored: it is the evidence of how far the fan-out got. The
            // remediation claims "will complete it" only when the count really was stored.
            try {
                threw_detail.insert(threw_detail.size() - cid_tail.size(),
                                    " agents_sent=" + std::to_string(progress.sent));
            } catch (...) { // NOLINT(bugprone-empty-catch): the pre-built row text stands
            }
            try {
                std::string remediation =
                    "the dispatch failed part-way: at least " + std::to_string(progress.sent) +
                    " agent(s) were sent the command before the failure, and others may also have "
                    "received it; ";
                if (execution_id.empty()) {
                    remediation += "no execution record was created, so there is no execution "
                                   "record to attach per-agent results to; confirm on the "
                                   "devices before sending it again";
                } else if (recorded) {
                    remediation +=
                        "the execution was left running (not cancelled) with " +
                        std::to_string(progress.sent) +
                        " agent(s) targeted, so results from those agents are still recorded "
                        "against it and will complete it: check its per-agent results before "
                        "sending it again, and close it with cancel_execution (POST "
                        "/api/v1/executions/{id}/cancel) if it should not wait";
                } else {
                    remediation +=
                        "the execution was left running (not cancelled) but its targeted count "
                        "could NOT be recorded; the server closes the record by itself ONLY if "
                        "no agent ever responds, and a record an agent has answered will NOT "
                        "close by itself: check its per-agent results before sending it again, "
                        "and close it with cancel_execution (POST "
                        "/api/v1/executions/{id}/cancel)";
                }
                threw_remediation = std::move(remediation);
            } catch (...) { // NOLINT(bugprone-empty-catch): keep the pre-built generic strings
            }
        }
        (void)detail::emit_behavioral_audit(audit, req, res, "command.dispatch", "failure",
                                            "command", "", threw_detail);
        res.status = 500;
        nlohmann::json threw_extra{{"execution_id", execution_id}};
        if (any_sent)
            threw_extra["agents_sent"] = progress.sent; // a lower bound, present only when known
        res.set_content(error_body(res, 500, "dispatch failed", "dispatch_exception",
                                   {.remediation = std::move(threw_remediation)}, threw_extra),
                        "application/json");
        return;
    }

    if (outcome.sent == 0) {
        cancel_execution();
        const auto cause = classify_zero_reach(outcome, yuzu::protective::is_protective_action(plugin, action));
        const auto reply = zero_reach_reply(cause, outcome.scope_parse_error.value_or(std::string{}),
                                            outcome.denied ? &*outcome.denied : nullptr, plugin,
                                            action);
        (void)detail::emit_behavioral_audit(
            audit, req, res, "command.dispatch", "failure", "command", outcome.command_id,
            detail_of(reply.reason) + " execution_id=" + audit_token(execution_id));
        detail::A4ErrorOpts opts;
        opts.retry_after_ms = reply.retry_after_ms;
        opts.remediation = reply.remediation;
        nlohmann::json extra{{"command_id", outcome.command_id},
                             {"execution_id", execution_id},
                             {"agents_reached", 0},
                             {"agents_quarantined", outcome.denied_quarantined_count},
                             {"agents_unknown_plugin", outcome.unknown_plugin_count},
                             {"agents_kill_switched_os", outcome.kill_switched_os_count}};
        res.status = reply.status;
        res.set_content(error_body(res, reply.status, reply.message, reply.reason, opts, extra),
                        "application/json");
        return;
    }

    if (!execution_id.empty() && d.execution.set_targeted) {
        // The dispatch is COMPLETE and cannot be undone: a throw from the count write (a
        // bad_alloc, a hook defect) is the same failed bookkeeping a `false` return is, never a
        // failure of the dispatch itself (which would answer a generic 500 for a command every
        // agent already holds, and skip the success row).
        bool count_stored = false;
        try {
            count_stored = d.execution.set_targeted(execution_id, outcome.sent);
        } catch (...) { // NOLINT(bugprone-empty-catch): reported just below as a failed write
        }
        if (!count_stored) {
            spdlog::error("POST /api/v1/commands: set_agents_targeted failed for execution_id={}",
                          execution_id);
            count_bookkeeping_failed(d.metrics, "set_agents_targeted");
        }
    }
    // The `requested` row is the fail-closed evidence; this outcome row is best effort (the
    // dispatch cannot be undone), and the helper sets Sec-Audit-Failed if it is lost.
    (void)detail::emit_behavioral_audit(
        audit, req, res, "command.dispatch", "success", "command", outcome.command_id,
        what + " -> " + std::to_string(outcome.sent) + " agent(s) execution_id=" +
            audit_token(execution_id) + " correlation_id=" + cid);
    // The legacy `POST /api/command` event, same attributes and payload (command_routes.cpp).
    // Best effort, after the effect and its evidence row: it can never change the answer.
    emit_event_guarded(bind_event_emit(d.emit_event_fn, req, d.metrics), "command.dispatched",
                       nlohmann::json{{"target_count", outcome.sent}},
                       nlohmann::json{{"plugin", plugin},
                                      {"action", action},
                                      {"command_id", outcome.command_id},
                                      {"scope", event_scope}});

    nlohmann::json data{{"command_id", outcome.command_id},
                        {"execution_id", execution_id},
                        {"agents_reached", outcome.sent},
                        {"plugin", plugin},
                        {"action", action},
                        {"withheld_quarantined", outcome.denied_quarantined_count},
                        {"withheld_unknown_plugin", outcome.unknown_plugin_count},
                        {"withheld_kill_switched_os", outcome.kill_switched_os_count}};
    res.status = 202; // accepted: collect via the execution (GET /api/v1/executions/{id})
    res.set_content(nlohmann::json({{"data", std::move(data)}, {"meta", {{"api_version", "v1"}}}}).dump(),
                    "application/json");
}

[[nodiscard]] bool fully_wired(const Deps& d) {
    return d.auth_fn && d.perm_fn && d.audit_as_session && d.classify_fn &&
           d.authorize_dispatch_fn && d.derive_caller_fn;
}

} // namespace

std::optional<BoundViolation> check_command_v1_request(const nlohmann::json& body) {
    if (!body.is_object())
        return BoundViolation{kReasonBodyType.data(), "request body must be a JSON object"};
    // A field this route does not take is refused, never ignored: `stagger` and `delay` of the
    // legacy route have no effect here, and a caller must not believe a command was held.
    for (const auto& [key, value] : body.items()) {
        (void)value;
        bool known = false;
        for (const auto allowed : kAllowedFields)
            known = known || allowed == key;
        if (!known)
            return BoundViolation{kReasonUnknownField.data(),
                                  "the request carries a field this route does not accept; the "
                                  "accepted fields are plugin, action, params, agent_ids, scope"};
    }
    // `params` is an object or absent. MCP ignores a non-object silently; a REST caller who sent a
    // string or an array would dispatch without the parameters they believed they set.
    if (body.contains("params") && !body["params"].is_object())
        return BoundViolation{kReasonParamsType.data(), "params must be a JSON object"};

    if (auto v = mcp::check_exec_instruction_shape(body))
        return v; // ident_empty, param_count, param_key_len, then the shared targeting shape

    constexpr auto ident_max = mcp::kExecInstrIdentMaxLen;
    if (body["plugin"].get_ref<const std::string&>().size() > ident_max ||
        body["action"].get_ref<const std::string&>().size() > ident_max)
        return BoundViolation{"ident_len", "plugin and action must each be at most " +
                                               std::to_string(ident_max) + " bytes"};
    if (body.contains("scope") && body["scope"].get_ref<const std::string&>().size() >
                                      mcp::kExecInstrScopeMaxLen)
        return BoundViolation{"scope_len", "scope must be at most " +
                                               std::to_string(mcp::kExecInstrScopeMaxLen) + " bytes"};
    if (body.contains("params")) {
        for (const auto& [k, v] : body["params"].items()) {
            (void)k;
            // Measure what the handler stores: a non-string value is dumped to text, and the dump
            // is what reaches the agent.
            const std::size_t vlen =
                v.is_string() ? v.get_ref<const std::string&>().size() : v.dump().size();
            if (vlen > mcp::kExecInstrParamValueMaxLen)
                return BoundViolation{"param_value_len",
                                      "a params value exceeds " +
                                          std::to_string(mcp::kExecInstrParamValueMaxLen) + " bytes"};
        }
    }
    if (body.contains("agent_ids")) {
        const auto& ids = body["agent_ids"];
        if (ids.size() > mcp::kExecInstrAgentIdsMaxItems)
            return BoundViolation{"agent_ids_count", "agent_ids must have at most " +
                                                         std::to_string(mcp::kExecInstrAgentIdsMaxItems) +
                                                         " entries"};
        for (const auto& id : ids)
            if (id.get_ref<const std::string&>().size() > ident_max)
                return BoundViolation{"agent_id_len", "an agent_ids entry exceeds " +
                                                          std::to_string(ident_max) + " bytes"};
    }
    return std::nullopt;
}

ZeroReachReply zero_reach_reply(ZeroReachCause cause, std::string_view scope_error,
                                const detail::DispatchDenial* denial, const std::string& plugin,
                                const std::string& action) {
    const std::string token(zero_reach_token(cause));
    ZeroReachReply r{503, zero_reach_token(cause), std::nullopt, {}, {}};
    if (zero_reach_retryable(cause))
        r.retry_after_ms = kRetryAfterMs;
    switch (cause) {
    case ZeroReachCause::Denied:
        // #7114: the chokepoint refused the pair before targeting. The admission dry run passes no
        // parameters, so a refusal that depends on one (ADR-3011: a secret reference that is not
        // configured, a secret that could not be read) arrives ONLY here; any other reason is a
        // race (the caller's grant or the action's gate moved between the two). The answer follows
        // the refusal's CLASS: a caller mistake is a 400 and a failed read a retryable 500, each
        // with the denial's own reason token and the shared wording; a permission-class refusal
        // keeps the 403 `dispatch_denied`, never "unreachable".
        if (denial != nullptr) {
            const auto z = zero_reach_denial(denial->reason);
            if (!is_grant_verdict(denial->reason)) {
                const auto text = describe_dispatch_denial(denial->reason, plugin, action, *denial,
                                                           DenialSurface::kRest);
                r.status = z.status;
                r.reason = z.token;
                r.retry_after_ms = z.retryable ? std::optional<std::int64_t>(kRetryAfterMs)
                                               : std::nullopt;
                r.message = text.message;
                r.remediation = text.remediation;
                break;
            }
        }
        r.status = 403;
        r.message = "No agents reached: the dispatch chokepoint refused this command for the "
                    "caller. This is an authorization denial, not unreachability.";
        r.remediation = "check the caller's permission and the action's execute gate; retrying "
                        "alone will not help";
        break;
    case ZeroReachCause::InvalidScope:
        r.status = 400;
        r.message = "No agents reached: the scope expression could not be parsed (" +
                    std::string(scope_error) +
                    "). This is a caller error, not a fleet-state fact.";
        r.remediation = "fix the scope expression and resubmit; retrying the same scope will not help";
        break;
    case ZeroReachCause::TargetResolutionFailed:
        r.status = 503;
        r.message = std::string(kTargetResolutionFailedMessage);
        r.remediation = "retry after the retry_after_ms interval";
        break;
    case ZeroReachCause::NoTargets:
        r.status = 422;
        r.message = std::string(kNoTargetsMessage);
        r.remediation = "check the agent ids, group or scope; retrying the same target will not "
                        "help unless a matching agent connects or your access changes";
        break;
    case ZeroReachCause::ContainmentUnreadable:
        r.status = 503;
        r.message = "No agents reached: the quarantine containment gate's state is unreadable, so "
                    "dispatch is failing closed rather than guessing who is quarantined.";
        r.remediation = "retry after the retry_after_ms interval; the gate recovers once the "
                        "containment store is reachable again";
        break;
    case ZeroReachCause::RouteUnreadable:
        r.status = 503;
        r.message = "No agents reached: the gateway routing directory could not be read for one or "
                    "more targets, so dispatch to them was withheld rather than guessing where to "
                    "route.";
        r.remediation = "retry after the retry_after_ms interval";
        break;
    case ZeroReachCause::OsGateUnreadable:
        r.status = 503;
        r.message = "No agents reached: agent presence could not be read while a per-OS kill "
                    "switch is set, so dispatch is failing closed.";
        r.remediation = "retry after the retry_after_ms interval";
        break;
    case ZeroReachCause::Quarantined:
        r.status = 409;
        r.message = "No agents reached: every target was withheld by the quarantine containment "
                    "gate. This is a policy denial, not unreachability.";
        r.remediation = "release the device (DELETE /api/v1/quarantine) or check its quarantine "
                        "status before retrying; retrying alone will not help";
        break;
    case ZeroReachCause::PluginNotFound:
        r.status = 422;
        r.message = "No agents reached: the dispatched plugin is not in any target agent's reported "
                    "inventory, so the command was withheld before dispatch.";
        r.remediation = "check the plugin name, or confirm the plugin is installed on the targets; "
                        "retrying alone will not help";
        break;
    case ZeroReachCause::KillSwitchedOs:
        r.status = 403;
        r.message = "No agents reached: every target runs an OS for which this plugin action is "
                    "switched off by a per-OS kill switch, so the command was withheld before "
                    "dispatch.";
        r.remediation = "an operator must re-enable the action for that OS before it can dispatch; "
                        "retrying alone will not help";
        break;
    case ZeroReachCause::Generic:
        r.status = 503;
        r.message = "No agents reached: every target was unreachable, or the dispatch was refused "
                    "at the final approval check.";
        r.remediation = "an offline device may reconnect: retry after the retry_after_ms interval. "
                        "An approval refusal is permanent and retrying will not help";
        break;
    }
    return r;
}

void register_command_v1_routes(HttpRouteSink& sink, Deps deps) {
    sink.Post("/api/v1/commands", [deps = std::move(deps)](const httplib::Request& req,
                                                           httplib::Response& res) {
        // An unwired dependency is a misconfiguration and FAILS CLOSED (500): never a gate-less
        // dispatch. The session writer is checked here with the rest, so no row is ever written
        // through the re-resolving writer for a request this route accepts.
        if (!fully_wired(deps)) {
            static std::once_flag logged; // once per process, not per request
            std::call_once(logged, [] {
                spdlog::error("POST /api/v1/commands: a required dependency is not wired (auth, "
                              "permission, session audit, classifier, authorizer or caller "
                              "derivation); refusing every request with 500 (server configuration "
                              "defect)");
            });
            res.status = 500;
            res.set_content(error_body(res, 500, "command dispatch is not configured",
                                       "not_configured"),
                            "application/json");
            if (deps.audit_fn)
                (void)deps.audit_fn(req, "command.dispatch", "failure", "command", "",
                                    "command dispatch is not configured");
            return;
        }
        // Authenticate first (401 before any body work), then the gate. This is the first gate.
        const auto first = deps.auth_fn(req, res);
        if (!first)
            return;
        if (!deps.perm_fn(req, res, "Execution", "Execute")) {
            refuse_pinned_out_principal(deps, *first, req, res);
            return;
        }
        if (!deps.dispatch_fn) {
            res.status = 503;
            res.set_content(error_body(res, 503, "command dispatch unavailable", "dispatch_unavailable",
                                       {.retry_after_ms = kRetryAfterMs}),
                            "application/json");
            return;
        }
        handle_post(deps, *first, req, res);
    });
}

} // namespace yuzu::server::command_v1
