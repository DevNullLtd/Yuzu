/// @file policy_admin_routes.cpp
/// Policy/fragment mutator + dispatch route registration. Moved verbatim out
/// of `compliance_routes.cpp` by ADR-0031 WS-A4 Task B — see
/// policy_admin_routes.hpp's file banner for why this stays outside the
/// compliance family's seam-closure enforcement (no public REST/MCP twin).

#include "policy_admin_routes.hpp"

#include "dispatch_target_shape.hpp" // check_targeting_shape (#2500)
#include "policy_evaluator.hpp"
#include "rest_a4_envelope_http.hpp" // detail::a4_error (the refusal 409)
#include "rest_audit.hpp"              // detail::emit_behavioral_audit (comp-1)
#include "store_errors.hpp"
#include "web_utils.hpp" // audit_token

#include <nlohmann/json.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace yuzu::server {

namespace {

// Detail for the policy.create audit row: the targeting AS STORED, so what a
// policy actually acts on can be reconstructed after the fact (CC6.1/CC6.3;
// #2123 governance G6-CO-1 — an empty detail is why silently-broadened scopes
// left no trace). Read back from the store, not re-derived from the request, so
// it records what evaluation will use. Every caller-influenced value goes
// through audit_token (CWE-117). The row is bounded: at most 32 ids, each id
// and the scope cut to a fixed byte budget with a trailing `~`.
std::string policy_targeting_audit_detail(const PolicyStore& store, const std::string& policy_id) {
    auto pol = store.get_policy(policy_id);
    if (!pol || !pol->has_value())
        return "scope=unreadable groups=unreadable";
    const auto& p = **pol;
    constexpr std::size_t kMaxScopeBytes = 1024;
    constexpr std::size_t kMaxIdBytes = 64;
    constexpr std::size_t kMaxListedGroups = 32;
    auto capped = [](std::string v, std::size_t max) {
        if (v.size() > max) {
            v.resize(max);
            v += '~';
        }
        return v;
    };
    std::string out = "scope=";
    out += p.scope_expression.empty() ? std::string{"-"}
                                      : capped(audit_token(p.scope_expression), kMaxScopeBytes);
    out += " groups=" + std::to_string(p.management_groups.size());
    for (std::size_t i = 0; i < p.management_groups.size() && i < kMaxListedGroups; ++i)
        out += (i == 0 ? ":" : ",") + capped(audit_token(p.management_groups[i]), kMaxIdBytes);
    if (p.management_groups.size() > kMaxListedGroups)
        out += ",~";
    return out;
}

} // namespace

void PolicyAdminRoutes::register_routes(httplib::Server& svr,
                                        AuthFn auth_fn,
                                        PermFn perm_fn,
                                        AuditFn audit_fn,
                                        EmitEventFn emit_event_fn,
                                        PolicyStore* policy_store,
                                        PolicyEvaluator* policy_evaluator,
                                        yuzu::MetricsRegistry* metrics) {
    // Production shim — wrap the real server in an HttplibRouteSink and
    // delegate to the sink-based overload. Same handlers, same lambdas,
    // same observable behaviour.
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(auth_fn), std::move(perm_fn), std::move(audit_fn),
                    std::move(emit_event_fn), policy_store, policy_evaluator, metrics);
}

namespace {

/// The remediation text of a refused dispatch or a refused authoring request: the closed
/// reason token first (it is how a client tells these bodies from the string-error 400s on the
/// same routes), then what to do. `unwired` is not the instruction's fault: the server could
/// not check the pair at all, so changing the instruction would not help.
std::string refusal_remediation(PolicyDispatchDenialReason reason, bool authoring,
                                std::string_view fragment_id = {}) {
    std::string out = "policy_dispatch_refused: " + std::string(to_string(reason)) + ". ";
    // er-2: the snapshot reasons are fixed on the fragment, so the route names it when it can.
    const std::string reapprove_path =
        "POST /api/policy-fragments/" +
        (fragment_id.empty() ? std::string("{id}") : std::string(fragment_id)) + "/reapprove";
    if (reason == PolicyDispatchDenialReason::Unwired)
        return out + "Policy evaluation cannot check this action now, because the server's "
                     "capability registry is not available. Try again later, and tell the "
                     "administrator if it persists.";
    // WP06 F4: the two snapshot reasons are refused at dispatch only; authoring never yields them.
    if (reason == PolicyDispatchDenialReason::InstructionPairMismatch)
        return out + "The action behind an instruction the policy's check or fix names differs "
                     "from the one its author was authorised for when the fragment was stored. "
                     "Restore the instruction's action, or re-approve the fragment (" +
               reapprove_path +
               ") under an account that is authorised for the instruction as it is now.";
    if (reason == PolicyDispatchDenialReason::SnapshotMissing)
        return out + "The fragment has no record of the actions its instructions were approved "
                     "for, so policy evaluation cannot confirm that anyone approved the action it "
                     "would dispatch. Re-approve the fragment (" +
               reapprove_path + ") under an account that is authorised for its instructions.";
    // Four-eyes P2 (CA-M1): dispatch only; authoring never yields it (the /evaluate route answers it
    // with its own 403, this text is its remediation).
    if (reason == PolicyDispatchDenialReason::CheckBlockedFourEyes)
        return out + "Four-eyes is enforcing on this server and the policy's check names an action "
                     "that changes a device, so the check is refused until a later release can "
                     "record a second person's approval for it. Nothing was sent; the devices "
                     "show blocked with this reason. A check that only reads still runs.";
    if (reason == PolicyDispatchDenialReason::ApprovalRequired) {
        if (authoring)
            return out + "The instruction has an approval mode that needs approval, and policy "
                         "evaluation has no approval step. Use an instruction whose approval "
                         "mode is auto.";
        return out + "The policy's check or fix names an instruction whose approval mode needs "
                     "approval, and policy evaluation has no approval step. Change the "
                     "instruction the policy uses, or set its approval mode to auto.";
    }
    if (authoring)
        return out + "The instruction names an action that policy evaluation does not "
                     "dispatch. Use a different instruction.";
    return out + "The policy's check or fix names an action that policy evaluation does not "
                 "dispatch. Change the instruction the policy uses.";
}

/// WP06 F4 (F2): a policy instruction that no longer exists. Its own 409 on /evaluate and
/// /remediate, told apart from the "nothing to dispatch" and "already in flight" 409s by the A4
/// `reason` token (the machine-readable code), not by message text. Nothing was sent; the devices
/// were recorded as `error` with `result` `instruction_missing`.
constexpr const char* kReasonInstructionMissing = "instruction_missing";

void answer_instruction_missing(httplib::Response& res, std::string_view which) {
    res.status = 409;
    detail::A4ErrorOpts opts;
    const std::string remediation =
        std::string("The policy's ") + std::string(which) +
        " instruction was deleted, so nothing was sent and the policy's devices are recorded as "
        "error. Restore the instruction, or delete the policy and create one whose fragment names "
        "an instruction that exists (a fragment is never edited).";
    opts.remediation = remediation;
    opts.reason = kReasonInstructionMissing;
    res.set_content(detail::a4_error(res, "policy instruction no longer exists", opts),
                    "application/json");
}

// The lookup could not be answered, so the request is neither accepted nor refused. When the
// instruction store failed, a retry may answer it after this long; the constant is used only
// then (an unwired evaluator is not retried).
constexpr std::int64_t kInstructionLookupRetryMs = 5000;

} // namespace

void PolicyAdminRoutes::answer_dispatch_refused(httplib::Response& res,
                                                PolicyDispatchDenialReason reason,
                                                std::string_view fragment_id) {
    // A refusal is its own 409: the shared A4 builder gives it a correlation id and the
    // retry field, and the remediation text names the reason token. The existing 409 on these
    // routes ("nothing to dispatch", "already in flight") is a different body, so a client
    // can tell them apart. WP06 F4: the two snapshot refusals also set `error.reason`, as
    // instruction_missing does; a machine-readable reason for the G01 refusals is #5555's work.
    res.status = 409;
    detail::A4ErrorOpts opts;
    const std::string remediation = refusal_remediation(reason, /*authoring=*/false, fragment_id);
    opts.remediation = remediation;
    if (reason == PolicyDispatchDenialReason::InstructionPairMismatch ||
        reason == PolicyDispatchDenialReason::SnapshotMissing)
        opts.reason = to_string(reason);
    res.set_content(detail::a4_error(res, "policy dispatch refused", opts), "application/json");
}

std::string PolicyAdminRoutes::fragment_of(const std::string& policy_id) const {
    if (!policy_store_)
        return {};
    auto pol = policy_store_->get_policy(policy_id);
    if (!pol || !*pol)
        return {};
    return (*pol)->fragment_id;
}

bool PolicyAdminRoutes::refuse_unusable_instructions(
    const httplib::Request& req, httplib::Response& res,
    const std::vector<std::string>& instruction_ids, const char* audit_verb,
    const char* target_type, const std::string& target_id) {
    if (!policy_evaluator_)
        return false;
    for (const auto& id : instruction_ids) {
        const auto check = policy_evaluator_->authorize_instruction(id);
        if (check.kind == PolicyEvaluator::InstructionCheck::Kind::Allowed)
            continue;
        if (check.kind == PolicyEvaluator::InstructionCheck::Kind::Degraded) {
            // Never an accept and never a refusal: the lookup could not be answered.
            res.status = 503;
            detail::A4ErrorOpts opts;
            // A hint only when a retry can help: a store failure may clear, an unwired
            // evaluator will not. The message agrees with the hint.
            if (check.transient)
                opts.retry_after_ms = kInstructionLookupRetryMs;
            res.set_content(detail::a4_error(res,
                                             check.transient
                                                 ? "instruction lookup unavailable, try again"
                                                 : "instruction lookup unavailable",
                                             opts),
                            "application/json");
            return true;
        }
        const std::string token(to_string(check.denial->reason));
        audit_fn_(req, audit_verb, "denied", target_type, target_id,
                  "reason=" + token + " instruction=" + audit_token(id));
        res.status = 400;
        detail::A4ErrorOpts opts;
        const std::string remediation = refusal_remediation(check.denial->reason, /*authoring=*/true);
        opts.remediation = remediation;
        res.set_content(detail::a4_error(
                            res,
                            check.denial->reason == PolicyDispatchDenialReason::ApprovalRequired
                                ? "instruction " + id +
                                      " has an approval mode that policy evaluation does not "
                                      "dispatch (" + token + ")"
                                : "instruction " + id +
                                      " names an action that policy evaluation does not "
                                      "dispatch (" + token + ")",
                            opts),
                        "application/json");
        return true;
    }
    return false;
}

void PolicyAdminRoutes::refuse_session_unwired(const httplib::Request& req, httplib::Response& res,
                                               const char* audit_verb,
                                               const std::string& audit_target) {
    // cpp-g8-2: the approval is stored in the caller's name, so with no session lookup wired
    // nothing is stored. A server defect a retry cannot clear: no retry hint.
    audit_fn_(req, audit_verb, "error", "policy_fragment", audit_target, "reason=session_unwired");
    res.status = 503;
    res.set_content(detail::a4_error(res, "session lookup is not available on this server",
                                     detail::A4ErrorOpts{}),
                    "application/json");
}

bool PolicyAdminRoutes::authorize_fragment_instructions(const httplib::Request& req,
                                                        httplib::Response& res,
                                                        const std::string& yaml_source,
                                                        std::string& instruction_pairs_out,
                                                        const char* audit_verb,
                                                        const std::string& audit_target) {
    // An outage (503) is audited as an `error` and carries a retry hint; only a definite answer
    // about the caller or the instruction is `denied` (classify_authority_refusal).
    // C-g8-4: `retry` is false for a 503 that a retry cannot clear (no authoriser wired, or an
    // answer with no pair): A4 asks for an honest hint, so those carry none.
    // `reason` is the closed machine token the answer carries in `error.reason` (empty: none).
    const auto refuse = [&](int status, const std::string& message, std::string_view result,
                            const std::string& detail_text, bool retry = true,
                            std::string_view reason = {}) {
        audit_fn_(req, audit_verb, std::string(result), "policy_fragment",
                  audit_target.empty() ? PolicyStore::peek_fragment_name(yaml_source) : audit_target,
                  detail_text);
        res.status = status;
        detail::A4ErrorOpts opts;
        if (status == 503 && retry)
            opts.retry_after_ms = kAuthorizationRetryAfterMs;
        opts.reason = reason;
        res.set_content(detail::a4_error(res, message, opts), "application/json");
        return false;
    };
    const auto named = PolicyStore::peek_fragment_instructions(yaml_source);
    if (named.empty())
        return true; // nothing will be dispatched: no authoriser needed, no snapshot to take
    if (!authorize_instruction_fn_) // unwired = refused, never admitted
        return refuse(503, "instruction authorization is not available", "error",
                      "reason=authorize_unwired", /*retry=*/false);

    // What was authorised, as two fields per id (D8): an instruction definition can be edited
    // later, and the evaluator compares the pair it resolves to then with this.
    nlohmann::json pairs = nlohmann::json::object();
    for (const auto& n : named) {
        if (pairs.contains(n.id))
            continue; // one id named by two sections is authorised once; the first names the role
        const auto a = authorize_instruction_fn_(req, n.id);
        if (!a.ok) {
            const int status = a.status == 0 ? 403 : a.status;
            const auto cls = classify_authority_refusal(status);
            std::string detail_text = "reason=" + std::string(cls.reason) + " role=" + n.role;
            if (!a.denial_reason.empty())
                detail_text += " dispatch_reason=" + audit_token(a.denial_reason);
            // error.reason: an outage (an unreadable RBAC, kill-switch or four-eyes state) is
            // `authorization_unavailable`; a 403 carries the dispatch refusal's own token
            // (`second_person_required`, `forbidden`, ...) when the dry run gave one.
            return refuse(status, a.message, cls.result, detail_text, /*retry=*/true,
                          status == 503 ? cls.reason : std::string_view(a.denial_reason));
        }
        if (a.plugin.empty() || a.action.empty())
            return refuse(503, "instruction authorization returned no plugin and action", "error",
                          "reason=authorize_no_pair role=" + n.role, /*retry=*/false);
        pairs[n.id] = nlohmann::json{{"plugin", a.plugin}, {"action", a.action}};
    }
    instruction_pairs_out = pairs.dump();
    return true;
}

void PolicyAdminRoutes::register_routes(HttpRouteSink& sink,
                                        AuthFn auth_fn,
                                        PermFn perm_fn,
                                        AuditFn audit_fn,
                                        EmitEventFn emit_event_fn,
                                        PolicyStore* policy_store,
                                        PolicyEvaluator* policy_evaluator,
                                        yuzu::MetricsRegistry* metrics) {
    auth_fn_ = std::move(auth_fn);
    perm_fn_ = std::move(perm_fn);
    audit_fn_ = std::move(audit_fn);
    emit_event_fn_ = std::move(emit_event_fn);
    policy_store_ = policy_store;
    policy_evaluator_ = policy_evaluator;
    metrics_ = metrics;

    // POST /api/policy-fragments -- create fragment from YAML
    sink.Post("/api/policy-fragments",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Write"))
                return;
            if (!policy_store_ || !policy_store_->is_open()) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy store not available"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            std::string yaml_source;
            // Accept raw YAML body or JSON with yaml_source field
            if (req.get_header_value("Content-Type").find("application/json") != std::string::npos) {
                try {
                    auto j = nlohmann::json::parse(req.body);
                    yaml_source = j.value("yaml_source", "");
                } catch (const std::exception& e) {
                    res.status = 400;
                    res.set_content(nlohmann::json({{"error", e.what()}}).dump(), "application/json");
                    return;
                }
            } else {
                yaml_source = req.body;
            }

            // G01: refuse early a fragment that names an instruction policy evaluation will not
            // dispatch. Advisory: the dispatch check is the control.
            std::vector<std::string> named_ids; // the dispatch seam ignores the role
            for (const auto& named : PolicyStore::peek_fragment_instructions(yaml_source))
                named_ids.push_back(named.id);
            if (refuse_unusable_instructions(req, res, named_ids, "policy_fragment.create",
                                             "policy_fragment",
                                             PolicyStore::peek_fragment_name(yaml_source)))
                return;

            // WP06 F4: the author must be authorised for every instruction the fragment will later
            // run as the system caller, and what was authorised is stored with it. Runs after the
            // G01 advisory check above, which is unchanged.
            std::string instruction_pairs;
            if (!authorize_fragment_instructions(req, res, yaml_source, instruction_pairs))
                return;

            // comp-2: the snapshot is stored in the name of the principal it was authorised for.
            std::string approver;
            if (!instruction_pairs.empty()) {
                if (!auth_fn_) {
                    refuse_session_unwired(req, res, "policy_fragment.create",
                                           PolicyStore::peek_fragment_name(yaml_source));
                    return;
                }
                const auto sess = auth_fn_(req, res);
                if (!sess)
                    return; // auth_fn_ answered 401
                approver = sess->username;
            }
            auto result = policy_store_->create_fragment(yaml_source, instruction_pairs, approver);
            if (!result) {
                // #396: store-level kConflictPrefix maps to HTTP 409. Strip
                // the internal prefix from the operator-facing JSON body
                // (governance enterprise-N1) and emit a denied audit so
                // name-enumeration leaves a trace (governance compliance-1,
                // up-18). The fragment name is recovered from the error
                // string when audit needs it — the parsed YAML name isn't
                // available here without re-extracting.
                bool is_conflict = is_conflict_error(result.error());
                bool is_degraded = is_db_error(result.error());
                if (result.error().rfind(std::string(yuzu::server::kReasonParamKeyInvalid) + ":", 0) == 0) {
                    // sg10 / UP-1: counted and audited like every other ingress refusal.
                    yuzu::server::count_param_key_invalid(metrics_, "policy_fragment");
                    audit_fn_(req, "policy_fragment.create", "denied", "policy_fragment",
                              PolicyStore::peek_fragment_name(yaml_source),
                              std::string("reason=") + std::string(yuzu::server::kReasonParamKeyInvalid));
                }
                res.status = is_conflict ? 409 : (is_degraded ? 503 : 400);
                if (is_conflict) {
                    // iter-M1: target_id is the fragment name (parsed from
                    // YAML) so SOC 2 audit reviewers can answer "duplicate
                    // of which fragment?" without re-correlating timestamps.
                    auto attempted_name = PolicyStore::peek_fragment_name(yaml_source);
                    audit_fn_(req, "policy_fragment.create", "denied",
                              "policy_fragment", attempted_name, "duplicate_name");
                }
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    std::string body_msg = is_conflict ? std::string(strip_conflict_prefix(result.error()))
                                                        : result.error();
                    res.set_content(nlohmann::json({{"error", body_msg}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy_fragment.create", "success", "policy_fragment", *result, "");
            emit_event_fn_("policy_fragment.created", req, {}, {{"fragment_id", *result}});
            res.status = 201;
            res.set_content(nlohmann::json({{"id", *result}, {"status", "created"}}).dump(),
                            "application/json");
        });

    // POST /api/policy-fragments/:id/reapprove -- WP06 F4 (D4, F7): replace a stored fragment's
    // authorised-pair snapshot. The ONLY way a snapshot changes after creation, and never automatic:
    // a fragment with no snapshot stays `snapshot_missing` until someone who is
    // authorised for every instruction it names says so here. Permission is the same as creating a
    // fragment (Policy:Write), PLUS the caller authorised for each instruction through the same
    // authoriser the create route and pack install use, so approving is never easier than storing.
    sink.Post(R"(/api/policy-fragments/([^/]+)/reapprove)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Write"))
                return;
            if (!policy_store_ || !policy_store_->is_open()) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy store not available"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }
            const auto id = req.matches[1].str();
            const auto answer = [&](int status, const std::string& message) {
                res.status = status;
                res.set_content(detail::a4_error(res, message), "application/json");
            };
            const auto deny = [&](int status, const std::string& message, const std::string& reason) {
                audit_fn_(req, "policy_fragment.reapprove", "denied", "policy_fragment", id,
                          "reason=" + reason);
                answer(status, message);
            };

            auto frag = policy_store_->get_fragment(id);
            if (!frag) {
                audit_fn_(req, "policy_fragment.reapprove", "error", "policy_fragment", id,
                          "reason=store_degraded");
                answer(503, "policy store degraded - try again");
                return;
            }
            if (!*frag) {
                deny(404, "policy fragment not found", "not_found");
                return;
            }
            const PolicyFragment& f = **frag;

            // G01's advisory check first, as on create: there is no point approving a pair policy
            // evaluation will refuse to dispatch.
            std::vector<std::string> named_ids;
            for (const auto& named : PolicyStore::peek_fragment_instructions(f.yaml_source))
                named_ids.push_back(named.id);
            if (refuse_unusable_instructions(req, res, named_ids, "policy_fragment.reapprove",
                                             "policy_fragment", id))
                return;

            // The caller must be authorised for every instruction NOW; what they were told is the
            // new snapshot. A refusal (or an unwired authoriser) stores nothing.
            std::string instruction_pairs;
            if (!authorize_fragment_instructions(req, res, f.yaml_source, instruction_pairs,
                                                 "policy_fragment.reapprove", id))
                return;
            // comp-2: the approval is stored in the name of the principal just authorised.
            if (!auth_fn_) {
                refuse_session_unwired(req, res, "policy_fragment.reapprove", id);
                return;
            }
            const auto approver = auth_fn_(req, res);
            if (!approver)
                return; // auth_fn_ answered 401

            // The snapshot as it stands in audit text: re-serialised, never the stored bytes.
            const auto compact = [](const std::string& s) {
                const auto j = nlohmann::json::parse(s, nullptr, false);
                return j.is_discarded() ? std::string(s.empty() ? "none" : "unreadable") : j.dump();
            };
            // comp-1 (ADR-0033 section 9, "no audit row, no mutation"): an `attempted` row naming
            // the approval is stored BEFORE the snapshot changes, and a row that cannot be stored
            // refuses the approval. The outcome row follows.
            if (!detail::emit_behavioral_audit(audit_fn_, req, res, "policy_fragment.reapprove",
                                               "attempted", "policy_fragment", id,
                                               "old=" + compact(f.instruction_pairs) +
                                                   " new=" + compact(instruction_pairs))) {
                res.status = 503;
                detail::A4ErrorOpts opts;
                opts.retry_after_ms = kAuthorizationRetryAfterMs;
                opts.reason = "audit_unavailable";
                opts.remediation = "The approval was not stored. Retry the request.";
                res.set_content(
                    detail::a4_error(res, "audit log unavailable; the fragment was not re-approved",
                                     opts),
                    "application/json");
                return;
            }
            // Compare-and-set against the snapshot this request read, so an approver cannot
            // overwrite a newer approval that landed while they were being authorised.
            auto outcome = policy_store_->reapprove_fragment(id, f.instruction_pairs, instruction_pairs,
                                                             approver->username);
            if (!outcome) {
                const bool degraded = is_db_error(outcome.error());
                audit_fn_(req, "policy_fragment.reapprove", degraded ? "error" : "denied",
                          "policy_fragment", id,
                          degraded ? "reason=store_degraded" : "reason=snapshot_refused");
                answer(degraded ? 503 : 400,
                       degraded ? std::string(strip_db_error_prefix(outcome.error())) : outcome.error());
                return;
            }
            switch (*outcome) {
                case PolicyStore::ReapproveOutcome::Updated:
                case PolicyStore::ReapproveOutcome::Unchanged: {
                    const bool changed = *outcome == PolicyStore::ReapproveOutcome::Updated;
                    // Both the pair the fragment held and the pair now authorised are recorded: the
                    // approval is evidence of who blessed what, and what it replaced. The attempted
                    // row already exists, so a lost outcome row does not undo the approval; it is
                    // surfaced (Sec-Audit-Failed, `audit_persisted: false`).
                    const bool persisted = detail::emit_behavioral_audit(
                        audit_fn_, req, res, "policy_fragment.reapprove", "success",
                        "policy_fragment", id,
                        std::string("changed=") + (changed ? "true" : "false") +
                            " old=" + compact(f.instruction_pairs) +
                            " new=" + compact(instruction_pairs));
                    if (changed)
                        emit_event_fn_("policy_fragment.reapproved", req, {}, {{"fragment_id", id}});
                    res.status = 200;
                    nlohmann::json body{{"id", id},
                                        {"status", changed ? "reapproved" : "unchanged"}};
                    if (!persisted)
                        body["audit_persisted"] = false;
                    res.set_content(body.dump(), "application/json");
                    return;
                }
                case PolicyStore::ReapproveOutcome::Stale:
                    deny(409, "the fragment's authorization changed while this request was being "
                              "processed; read it again and retry",
                         "stale");
                    return;
                case PolicyStore::ReapproveOutcome::NotFound:
                    deny(404, "policy fragment not found", "not_found");
                    return;
            }
        });

    // DELETE /api/policy-fragments/:id
    sink.Delete(R"(/api/policy-fragments/([^/]+))",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Delete"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto id = req.matches[1].str();
            bool deleted = policy_store_->delete_fragment(id);
            if (deleted) {
                audit_fn_(req, "policy_fragment.delete", "success", "policy_fragment", id, "");
                emit_event_fn_("policy_fragment.deleted", req, {}, {{"fragment_id", id}});
            }
            res.set_content(nlohmann::json({{"deleted", deleted}}).dump(), "application/json");
        });

    // POST /api/policies -- create policy from YAML
    sink.Post("/api/policies",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Write"))
                return;
            if (!policy_store_ || !policy_store_->is_open()) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy store not available"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            std::string yaml_source;
            if (req.get_header_value("Content-Type").find("application/json") != std::string::npos) {
                try {
                    auto j = nlohmann::json::parse(req.body);
                    yaml_source = j.value("yaml_source", "");
                } catch (const std::exception& e) {
                    res.status = 400;
                    res.set_content(nlohmann::json({{"error", e.what()}}).dump(), "application/json");
                    return;
                }
            } else {
                yaml_source = req.body;
            }

            // G01: the same advisory check through the policy's fragment. A fragment that cannot
            // be read is refused; an unknown one is refused as the store would answer it, never
            // left to create_policy, which would bind a fragment committed after this lookup
            // without the Forensics:Read decision having been asked.
            if (const auto fragment_ref = PolicyStore::peek_policy_fragment(yaml_source);
                !fragment_ref.empty()) {
                auto frag = policy_store_->get_fragment(fragment_ref);
                const auto target = PolicyStore::peek_fragment_name(yaml_source);
                // #9402: the creator picks the inputs and the scope of a fragment that checks a
                // restricted action, so the Forensics:Read decision is asked here. An outage is
                // never a pass: a failed fragment read or an unwired function refuses.
                const auto refuse_binding = [&](int status, const std::string& message,
                                                std::string_view result, const std::string& detail_text,
                                                bool retry) {
                    audit_fn_(req, "policy.create", std::string(result), "policy", target, detail_text);
                    res.status = status;
                    detail::A4ErrorOpts opts;
                    if (status == 503 && retry)
                        opts.retry_after_ms = kAuthorizationRetryAfterMs;
                    res.set_content(detail::a4_error(res, message, opts), "application/json");
                };
                if (!frag) {
                    refuse_binding(503, "policy fragment could not be read, try again", "error",
                                   "reason=authorization_unavailable", true);
                    return;
                }
                if (!*frag) {
                    res.status = 400;
                    res.set_content(
                        nlohmann::json({{"error", "fragment '" + fragment_ref + "' not found"}}).dump(),
                        "application/json");
                    return;
                }
                if (!(*frag)->instruction_pairs.empty()) {
                    if (!policy_binding_refusal_fn_) {
                        refuse_binding(503, "policy authorization is not available", "error",
                                       "reason=authorize_unwired", false);
                        return;
                    }
                    if (const auto refusal = policy_binding_refusal_fn_(req, (*frag)->instruction_pairs)) {
                        const auto cls = classify_authority_refusal(refusal->status);
                        std::string detail_text = "reason=" + std::string(cls.reason);
                        if (!refusal->denial_reason.empty())
                            detail_text += " dispatch_reason=" + audit_token(refusal->denial_reason);
                        refuse_binding(refusal->status, refusal->message, cls.result, detail_text, true);
                        return;
                    }
                }
                std::vector<std::string> ids;
                for (const auto* instr : {&(*frag)->check_instruction, &(*frag)->fix_instruction,
                                          &(*frag)->post_check_instruction})
                    if (!instr->empty())
                        ids.push_back(*instr);
                if (refuse_unusable_instructions(req, res, ids, "policy.create", "policy",
                                                 PolicyStore::peek_fragment_name(yaml_source)))
                    return;
            }

            auto result = policy_store_->create_policy(yaml_source);
            if (!result) {
                bool is_degraded = is_db_error(result.error());
                res.status = is_degraded ? 503 : 400;
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    res.set_content(nlohmann::json({{"error", result.error()}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy.create", "success", "policy", *result,
                      policy_targeting_audit_detail(*policy_store_, *result));
            emit_event_fn_("policy.created", req, {}, {{"policy_id", *result}});
            res.set_header("HX-Trigger",
                R"({"showToast":{"message":"Policy created","level":"success"}})");
            res.status = 201;
            res.set_content(nlohmann::json({{"id", *result}, {"status", "created"}}).dump(),
                            "application/json");
        });

    // DELETE /api/policies/:id
    sink.Delete(R"(/api/policies/([^/]+))",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Delete"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto id = req.matches[1].str();
            bool deleted = policy_store_->delete_policy(id);
            if (deleted) {
                audit_fn_(req, "policy.delete", "success", "policy", id, "");
                emit_event_fn_("policy.deleted", req, {}, {{"policy_id", id}});
                res.set_header("HX-Trigger",
                    R"({"showToast":{"message":"Policy deleted","level":"success"}})");
            }
            res.set_content(nlohmann::json({{"deleted", deleted}}).dump(), "application/json");
        });

    // POST /api/policies/:id/enable
    sink.Post(R"(/api/policies/([^/]+)/enable)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Write"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto id = req.matches[1].str();
            // G01: enabling is where a policy starts to run, so the advisory check runs here
            // too (a policy installed by a pack was never checked at install).
            if (auto pol = policy_store_->get_policy(id); pol && *pol) {
                auto frag = policy_store_->get_fragment((*pol)->fragment_id);
                if (frag && *frag) {
                    std::vector<std::string> ids;
                    for (const auto* instr : {&(*frag)->check_instruction, &(*frag)->fix_instruction,
                                              &(*frag)->post_check_instruction})
                        if (!instr->empty())
                            ids.push_back(*instr);
                    if (refuse_unusable_instructions(req, res, ids, "policy.enable", "policy", id))
                        return;
                }
            }
            auto result = policy_store_->enable_policy(id);
            if (!result) {
                bool is_degraded = is_db_error(result.error());
                res.status = is_degraded ? 503 : 400;
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    res.set_content(nlohmann::json({{"error", result.error()}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy.enable", "success", "policy", id, "");
            emit_event_fn_("policy.enabled", req, {}, {{"policy_id", id}});
            res.set_header("HX-Trigger",
                R"({"showToast":{"message":"Policy enabled","level":"success"}})");
            res.set_content(R"({"status":"ok"})", "application/json");
        });

    // POST /api/policies/:id/disable
    sink.Post(R"(/api/policies/([^/]+)/disable)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Write"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto id = req.matches[1].str();
            auto result = policy_store_->disable_policy(id);
            if (!result) {
                bool is_degraded = is_db_error(result.error());
                res.status = is_degraded ? 503 : 400;
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    res.set_content(nlohmann::json({{"error", result.error()}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy.disable", "success", "policy", id, "");
            emit_event_fn_("policy.disabled", req, {}, {{"policy_id", id}});
            res.set_header("HX-Trigger",
                R"({"showToast":{"message":"Policy disabled","level":"warning"}})");
            res.set_content(R"({"status":"ok"})", "application/json");
        });

    // POST /api/policies/:id/invalidate -- invalidate cache for one policy
    sink.Post(R"(/api/policies/([^/]+)/invalidate)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Execute"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto id = req.matches[1].str();
            auto result = policy_store_->invalidate_policy(id);
            if (!result) {
                bool is_degraded = is_db_error(result.error());
                res.status = is_degraded ? 503 : 400;
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    res.set_content(nlohmann::json({{"error", result.error()}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy.invalidate", "success", "policy", id, "");
            emit_event_fn_("policy.invalidated", req, {}, {{"policy_id", id}, {"agents_reset", std::to_string(*result)}});
            res.set_header("HX-Trigger",
                R"({"showToast":{"message":"Policy cache invalidated","level":"success"}})");
            res.set_content(
                nlohmann::json({{"status", "ok"}, {"agents_invalidated", *result}}).dump(),
                "application/json");
        });

    // POST /api/policies/invalidate-all -- invalidate cache for all policies
    sink.Post("/api/policies/invalidate-all",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Execute"))
                return;
            if (!policy_store_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"service unavailable"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }

            auto result = policy_store_->invalidate_all_policies();
            if (!result) {
                bool is_degraded = is_db_error(result.error());
                res.status = is_degraded ? 503 : 500;
                if (is_degraded) {
                    res.set_content(
                        nlohmann::json({{"error", {{"code", 503},
                                                    {"message", std::string(strip_db_error_prefix(result.error()))}}},
                                        {"meta", {{"api_version", "v1"}}}})
                            .dump(),
                        "application/json");
                } else {
                    res.set_content(nlohmann::json({{"error", result.error()}}).dump(), "application/json");
                }
                return;
            }
            audit_fn_(req, "policy.invalidate_all", "success", "", "", "");
            emit_event_fn_("policy.invalidated_all", req, {}, {{"total_reset", std::to_string(*result)}});
            res.set_header("HX-Trigger",
                R"({"showToast":{"message":"All policy caches invalidated","level":"success"}})");
            res.set_content(
                nlohmann::json({{"status", "ok"}, {"total_invalidated", *result}}).dump(),
                "application/json");
        });

    // POST /api/policies/:id/evaluate -- force an immediate compliance check
    // (the background evaluator picks it up on its next collect cycle).
    sink.Post(R"(/api/policies/([^/]+)/evaluate)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Execute"))
                return;
            if (!policy_store_ || !policy_store_->is_open() || !policy_evaluator_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy evaluation not available"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }
            auto id = req.matches[1].str();
            auto policy_check = policy_store_->get_policy(id);
            if (!policy_check) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy store degraded"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }
            if (!*policy_check) {
                res.status = 404;
                res.set_content(R"({"error":{"code":404,"message":"policy not found"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }
            auto exec_res = policy_evaluator_->evaluate_now(id);
            if (!exec_res) {
                // ADR-0058 / gov Gate 6: this 503 covers a genuine InstructionStore DB/lease
                // failure (among the other internal-degrade causes evaluate_now can return) —
                // audited the same as every other denial branch on this route, re-applied here
                // in evaluate_now's new std::expected shape after ADR-0056's durable-claim
                // rework (governance ledger finding gov8r1-cas-timestamp-aba's re-verify).
                // "error", not "denied" (merge-time re-verify finding): an infra degrade is not
                // an operator denial — matches /remediate's own degraded ? "error" : "denied"
                // convention a few lines below, which this re-add had missed.
                //
                // #4981 PR-1 (gov Gate 6, enterprise-readiness): thread the real cause
                // (exec_res.error(), e.g. "kickoff_check degraded for <id>: scope
                // evaluation degraded: owner_check_failed") into both the message and
                // the audit detail, matching /remediate's own result.error convention
                // below and the rest-api.md contract this route is documented against —
                // the previous generic "policy evaluation degraded" literal discarded
                // the specific reason on this route while /remediate already surfaced it.
                audit_fn_(req, "policy.evaluate", "error", "policy", id, exec_res.error());
                res.status = 503;
                res.set_content(
                    nlohmann::json({{"error", {{"code", 503}, {"message", exec_res.error()}}},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            // G01: a refused dispatch comes back as a value with `denial` set and no execution
            // id. It is its own 409, ahead of the "nothing to dispatch" 409 below, and is always
            // audited (an operator-triggered refusal is evidence of the attempt).
            if (exec_res->instruction_missing) {
                audit_fn_(req, "policy.evaluate", "denied", "policy", id,
                          std::string("reason=") + kReasonInstructionMissing);
                answer_instruction_missing(res, "check");
                return;
            }
            if (exec_res->four_eyes_held) {
                // Four-eyes P2 (CA-M1): the check changes a device and the four-eyes state could
                // not be read. Nothing was sent and no device status was written (evaluate_now has
                // already stamped the dispatch time): a failed read, 503 with a retry hint.
                const std::string reason(
                    detail::to_string(detail::DispatchDenialReason::FourEyesStateUnknown));
                audit_fn_(req, "policy.evaluate", "error", "policy", id, "reason=" + reason);
                res.status = 503;
                detail::A4ErrorOpts opts;
                opts.reason = reason;
                opts.retry_after_ms = kAuthorizationRetryAfterMs;
                opts.remediation = "retry shortly; if it persists, an administrator should check "
                                   "the server's database connection (see the "
                                   "YuzuFourEyesStateUnknown alert)";
                res.set_content(detail::a4_error(res,
                                                 "the four-eyes state could not be read, so the "
                                                 "check was not sent",
                                                 opts),
                                "application/json");
                return;
            }
            if (exec_res->denial) {
                audit_fn_(req, "policy.evaluate", "denied", "policy", id,
                          "reason=" + std::string(to_string(exec_res->denial->reason)));
                if (exec_res->denial->reason == PolicyDispatchDenialReason::CheckBlockedFourEyes) {
                    // Four-eyes P2 (CA-M1): a permanent refusal while enforcing, 403 with the typed
                    // token, as /remediate answers fix_blocked_four_eyes.
                    res.status = 403;
                    detail::A4ErrorOpts opts;
                    opts.reason = to_string(exec_res->denial->reason);
                    const std::string remediation =
                        refusal_remediation(exec_res->denial->reason, /*authoring=*/false);
                    opts.remediation = remediation;
                    res.set_content(
                        detail::a4_error(res, "check refused: four-eyes is enforcing", opts),
                        "application/json");
                    return;
                }
                answer_dispatch_refused(res, exec_res->denial->reason, fragment_of(id));
                return;
            }
            auto exec_id = exec_res->execution_id;
            if (exec_id.empty()) {
                res.status = 409;
                res.set_content(
                    nlohmann::json({{"error",
                                     {{"code", 409},
                                      {"message",
                                       "policy has no check instruction or matches no agents"}}},
                                    {"meta", {{"api_version", "v1"}}}})
                        .dump(),
                    "application/json");
                return;
            }
            audit_fn_(req, "policy.evaluate", "success", "policy", id, "execution_id=" + exec_id);
            emit_event_fn_("policy.evaluated", req, {},
                           {{"policy_id", id}, {"execution_id", exec_id}});
            res.status = 202;
            res.set_content(
                nlohmann::json({{"status", "dispatched"}, {"execution_id", exec_id}}).dump(),
                "application/json");
        });

    // POST /api/policies/:id/remediate -- manual, gated remediation. Requires
    // the bound fragment to define a fix_instruction. Optional body
    // {"agent_ids":[...]} scopes the fix; absent => all non_compliant agents.
    sink.Post(R"(/api/policies/([^/]+)/remediate)",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "Policy", "Execute"))
                return;
            if (!policy_store_ || !policy_store_->is_open() || !policy_evaluator_) {
                res.status = 503;
                res.set_content(R"({"error":{"code":503,"message":"policy evaluation not available"},"meta":{"api_version":"v1"}})", "application/json");
                return;
            }
            auto id = req.matches[1].str();

            // ── #2500, FIFTH instance ────────────────────────────────────────
            // An empty vector means "every non-compliant agent in this policy"
            // (policy_evaluator.cpp, remediate()). The parse below used to drop
            // non-string entries and accept an empty/non-array/unparseable body
            // silently, so `{"agent_ids":[1,2,3]}` remediated the ENTIRE
            // non-compliant set, answered 202, and audited
            // `policy.remediate|success`. Identical to the /api/command defect
            // this issue is about, on a MUTATING remediation path, and missed by
            // every diff-focused review because the reviews cleared
            // PolicyEvaluator as a DISPATCH caller and never read this route's
            // own parsing.
            //
            // ABSENT body or ABSENT key still means "all non-compliant" - that
            // is the omitted case and it is legitimate. Everything supplied that
            // names nothing is refused.
            std::vector<std::string> agent_ids;
            if (!req.body.empty()) {
                auto j = nlohmann::json::parse(req.body, nullptr, false);
                const auto refuse = [&](std::string_view reason, const std::string& msg) {
                    if (metrics_)
                        metrics_
                            ->counter("yuzu_server_dispatch_target_rejected_total",
                                      {{"route", "policy_remediate"},
                                       {"reason", std::string(reason)}})
                            .increment();
                    if (audit_fn_)
                        audit_fn_(req, "policy.remediate", "denied", "policy", id,
                                  std::string("reason=") + std::string(reason));
                    res.status = 400;
                    res.set_content(nlohmann::json({{"error", {{"code", 400}, {"message", msg}}},
                                                    {"meta", {{"api_version", "v1"}}}})
                                        .dump(),
                                    "application/json");
                };
                if (j.is_discarded() || !j.is_object()) {
                    refuse(yuzu::server::kReasonBodyType,
                           "request body must be a JSON object");
                    return;
                }
                // `scope` is NOT honoured on this route: PolicyEvaluator::remediate
                // takes only (policy_id, agent_ids). Refuse it BEFORE the shared
                // shape check, which would otherwise type-check it, empty-check
                // it, and then let the route discard it — so `{"scope":"tag:x"}`
                // passed validation, left agent_ids empty, and empty here means
                // EVERY non-compliant agent in the policy. A narrowing selector
                // producing a wider MUTATING remediation: this PR's own defect
                // class, arriving through the guard added to prevent it.
                //
                // Worse than the silent drop it replaced, until now: the shared
                // check's `target_conflict` message tells a caller who sends both
                // fields to "supply exactly one", steering them straight into the
                // widening case. Refusing scope outright is the only honest
                // answer on a route that cannot act on it. (Review finding, #2548.)
                if (j.contains("scope")) {
                    refuse(yuzu::server::kReasonScopeUnsupported,
                           "scope is not supported on this route; remediation targets are "
                           "selected by agent_ids, or by omitting it to target every "
                           "non-compliant agent in the policy");
                    return;
                }
                if (auto bv = yuzu::server::check_targeting_shape(j)) {
                    refuse(bv->reason, bv->message);
                    return;
                }
                if (j.contains("agent_ids")) {
                    for (const auto& a : j["agent_ids"])
                        agent_ids.push_back(a.get<std::string>());
                }
            }
            // WP06 F4 (F1): this is an OPERATOR remediation. The fix runs as the system caller, so
            // the operator is authorised here for the exact pair the evaluator will dispatch (the
            // pair is handed to the callback, which refuses when its own resolution differs), and
            // the fix reaches only the devices the operator may execute on. Unwired means none
            // and refused, never everything and allowed.
            PolicyEvaluator::RemediateCaller caller;
            {
                const CallerVisibility visibility =
                    caller_visible_fn_ ? caller_visible_fn_(req) : CallerVisibility{true, authz::deny_all()};
                if (!visibility.available) {
                    // An RBAC read failed: an outage, not "outside your visible device scope".
                    // Decided before the evaluator runs, so nothing is claimed or written.
                    audit_fn_(req, "policy.remediate", "error", "policy", id,
                              "reason=visibility_unavailable");
                    res.status = 503;
                    detail::A4ErrorOpts opts;
                    opts.retry_after_ms = kAuthorizationRetryAfterMs;
                    opts.reason = "visibility_unavailable";
                    res.set_content(
                        detail::a4_error(res, "the devices you may act on could not be read, try again",
                                         opts),
                        "application/json");
                    return;
                }
                caller.visible = visibility.visible;
            }
            caller.authorize = [this, &req](const std::string& instruction_id,
                                            const std::string& plugin, const std::string& action)
                -> std::optional<PolicyEvaluator::CallerRefusal> {
                if (!authorize_instruction_fn_)
                    return PolicyEvaluator::CallerRefusal{
                        503, "instruction authorization is not available", /*retryable=*/false};
                const auto a = authorize_instruction_fn_(req, instruction_id);
                // A four-eyes refusal (second_person_required, or four_eyes_state_unknown) is
                // taken as authority over the fix pair (four-eyes P2), so it must be about that
                // pair: one for another pair (the fix was repointed between the two reads, or
                // the refusal names none) is the changed-instruction answer below.
                if (!a.ok &&
                    (a.denial_reason ==
                         detail::to_string(detail::DispatchDenialReason::SecondPersonRequired) ||
                     a.denial_reason ==
                         detail::to_string(detail::DispatchDenialReason::FourEyesStateUnknown)) &&
                    (a.plugin != plugin || a.action != action))
                    return PolicyEvaluator::CallerRefusal{
                        409, "the fix instruction changed while the request was being authorized; "
                             "try again"};
                if (!a.ok) {
                    PolicyEvaluator::CallerRefusal refusal{a.status == 0 ? 403 : a.status,
                                                           a.message};
                    refusal.denial_reason =
                        a.denial_reason; // four-eyes P2 tells its own refusal apart
                    return refusal;
                }
                if (a.plugin != plugin || a.action != action)
                    return PolicyEvaluator::CallerRefusal{
                        409, "the fix instruction changed while the request was being authorized; "
                             "try again"};
                return std::nullopt;
            };
            PolicyEvaluator::RemediateResult result;
            try {
                result = policy_evaluator_->remediate(id, agent_ids, caller);
            } catch (...) {
                // UP-g8b-1: a remediation that threw still leaves a policy.remediate row. Before the
                // send the evaluator released the claim; once the send may have started it counted
                // the failure, marked the devices fixing and kept the claim.
                audit_fn_(req, "policy.remediate", "error", "policy", id, "reason=remediate_failed");
                res.status = 500;
                res.set_content(detail::a4_error(res, "the remediation failed; check the policy's "
                                                      "device status before trying again",
                                                 detail::A4ErrorOpts{}),
                                "application/json");
                return;
            }
            if (!result.ok && result.four_eyes) {
                // Four-eyes P2 (ADR-1009, owner ruling D2 A): refused before any claim was taken,
                // or after it by the operator check or the send (the claims released), and
                // nothing was sent. Enforcing: 403 with the typed token, and the eligible
                // unclaimed devices (after the claim, every claimed device) show `blocked` with
                // the same reason. State unknown: a failed read, 503
                // with a retry hint, nothing written.
                const bool unknown =
                    *result.four_eyes == detail::DispatchDenialReason::FourEyesStateUnknown;
                const std::string reason =
                    unknown
                        ? std::string(detail::to_string(*result.four_eyes))
                        : std::string(to_string(PolicyDispatchDenialReason::FixBlockedFourEyes));
                audit_fn_(req, "policy.remediate", unknown ? "error" : "denied", "policy", id,
                          "reason=" + reason);
                res.status = unknown ? 503 : 403;
                detail::A4ErrorOpts opts;
                opts.reason = reason;
                if (unknown) {
                    opts.retry_after_ms = kAuthorizationRetryAfterMs;
                    opts.remediation = "retry shortly; if it persists, an administrator should "
                                       "check the server's database connection (see the "
                                       "YuzuFourEyesStateUnknown alert)";
                } else {
                    opts.remediation =
                        "four-eyes is enforcing on this server and the policy's fix instruction "
                        "changes a device, so policy remediation is refused until a later release "
                        "can record a second person's approval for it. Nothing was sent; the "
                        "devices no other remediation owns, and below the retry cap, show "
                        "blocked with reason fix_blocked_four_eyes.";
                }
                res.set_content(
                    detail::a4_error(res,
                                     unknown ? "the four-eyes state could not be read, "
                                               "so the fix was not sent"
                                             : "remediation refused: four-eyes is enforcing",
                                     opts),
                    "application/json");
                return;
            }
            if (!result.ok && result.caller_refusal) {
                // The operator may not run the fix, the fix changed under the request, or the
                // authoriser could not answer: the authoriser's own status, no status row was
                // written. Only a definite answer about the operator is `denied`; an outage is an
                // `error` with a retry hint, and a definition edited mid-request is its own token.
                // The result (`error` vs `denied`) is the shared classify_authority_refusal's; the
                // reason is the fix-specific token for the same status.
                const int code = result.caller_refusal->status;
                const std::string_view audit_result = classify_authority_refusal(code).result;
                std::string_view reason = "fix_instruction_not_authorized";
                if (code == 503)
                    reason = "fix_instruction_authorization_unavailable";
                else if (code == 409)
                    reason = "fix_instruction_changed";
                else if (code == 400)
                    reason = "fix_instruction_unknown";
                else if (code == 401)
                    reason = "fix_instruction_unauthenticated";
                audit_fn_(req, "policy.remediate", std::string(audit_result), "policy", id,
                          "reason=" + std::string(reason));
                res.status = code;
                detail::A4ErrorOpts opts;
                opts.reason = reason;
                if ((code == 503 && result.caller_refusal->retryable) || code == 409)
                    opts.retry_after_ms = kAuthorizationRetryAfterMs;
                res.set_content(detail::a4_error(res, result.caller_refusal->message, opts),
                                "application/json");
                return;
            }
            if (!result.ok && result.instruction_missing) {
                audit_fn_(req, "policy.remediate", "denied", "policy", id,
                          std::string("reason=") + kReasonInstructionMissing);
                answer_instruction_missing(res, "fix");
                return;
            }
            if (!result.ok && result.denial) {
                // G01: a refused fix is a 409 of its own, decided before any matching on the
                // error text (which would have made it a 400).
                audit_fn_(req, "policy.remediate", "denied", "policy", id,
                          "reason=" + std::string(to_string(result.denial->reason)));
                answer_dispatch_refused(res, result.denial->reason, fragment_of(id));
                return;
            }
            if (!result.ok) {
                // Governance (2026-08-24): a genuine store-degrade error
                // used to fall through to the 400/"denied" default below —
                // a false diagnosis (this isn't a malformed/rejected
                // request) AND a false audit entry (an infra failure is not
                // an operator denial). Classified via RemediateResult::degraded
                // (set explicitly by remediate() itself), not a string prefix
                // guess (consistency-auditor SHOULD-2: an unshared,
                // untested string contract on the route side).
                bool degraded = result.degraded;
                int code = 400;
                if (degraded)
                    code = 503;
                else if (result.error.find("not found") != std::string::npos)
                    code = 404;
                else if (result.error.find("remediation pathway") != std::string::npos ||
                         result.error.find("no non_compliant") != std::string::npos ||
                         result.error.find("no in-scope") != std::string::npos ||
                         result.error.find("already in flight") != std::string::npos)
                    code = 409;
                audit_fn_(req, "policy.remediate", degraded ? "error" : "denied", "policy", id,
                          result.error);
                res.status = code;
                // Nested A4 error envelope, matching /evaluate and the other
                // policy endpoints (gov consistency SHOULD-1).
                res.set_content(nlohmann::json({{"error", {{"code", code}, {"message", result.error}}},
                                                {"meta", {{"api_version", "v1"}}}})
                                    .dump(),
                                "application/json");
                return;
            }
            audit_fn_(req, "policy.remediate", "success", "policy", id,
                      "execution_id=" + result.execution_id +
                          " agents=" + std::to_string(result.agents));
            emit_event_fn_("policy.remediated", req, {},
                           {{"policy_id", id},
                            {"execution_id", result.execution_id},
                            {"agents", result.agents}});
            res.status = 202;
            res.set_content(nlohmann::json({{"status", "remediating"},
                                            {"execution_id", result.execution_id},
                                            {"agents", result.agents}})
                                .dump(),
                            "application/json");
        });
}

} // namespace yuzu::server
