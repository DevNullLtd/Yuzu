#include "approval_routes.hpp"

#include "approval_manager.hpp"
#include "approval_model.hpp" // approval_row_json (the shared read-row builder)
#include "approval_read_admission.hpp" // admit_approval_read (#4654 R8)
#include "approval_read_audit.hpp" // audit_read_tier_unavailable (#4654 adb-2)
#include "approval_read_tier.hpp" // approval_read_tier, TierTally (#4654)
#include "approver_assurance.hpp"
#include "audited_write.hpp" // WriteGate (same-site gate for the cookie-authorised write)
#include "http_route_sink.hpp"
#include "json_extract.hpp" // extract_json_string
#include "outbound_submit_ticket.hpp" // approver_permission_for (the extra approver permission table)
#include "pg_error_class.hpp" // is_permanent_pg_error (store-failure classification)
#include <yuzu/log_token.hpp>

#include "refusal_log_throttle.hpp" // RefusalLogThrottle (repeated person-mapping refusals)
#include "rest_a4_envelope.hpp" // detail::error_json_a4, make_correlation_id
#include "rest_audit.hpp" // detail::emit_behavioral_audit (audit-before-mutate)
#include "web_utils.hpp" // log_safe (#2542 PR-7 promotion, reused not duplicated)

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::server::approval {

namespace {

enum class ReviewDecision { kApprove, kReject };

/// A4 error body for a refusal that happens BEFORE the ticket is touched.
void write_a4(httplib::Response& res, int code, std::string_view message,
              std::string_view remediation, std::int64_t retry_after_ms = -1) {
    res.status = code;
    const auto cid = detail::make_correlation_id();
    res.set_content(retry_after_ms >= 0
                        ? detail::error_json_a4(code, message, cid, retry_after_ms, remediation)
                        : detail::error_json_a4(code, message, cid, remediation),
                    "application/json");
}

/// 503 for a failed approval-store READ (#4654). Same classification and wording as the v1
/// routes' `detail::approval_store_error_json` (rest_api_v1.cpp, file-local there, so this is
/// the minimal equivalent): a store that is not open, or a permanent SQLSTATE, will not clear
/// on retry (retry_after_ms null); anything else is transient (retry_after_ms 5000).
void write_store_read_503(httplib::Response& res, const ApprovalManager& mgr,
                          std::string_view sqlstate) {
    if (!mgr.is_open() || is_permanent_pg_error(sqlstate))
        write_a4(res, 503, "approval store unavailable",
                 "this will NOT clear on retry; escalate to an operator");
    else
        write_a4(res, 503, "approval store degraded",
                 "retry shortly; if this persists, escalate to an operator", 5000);
}

/// The 503 for a legacy approval route (read, approve or reject) registered with no approval
/// manager (a wiring or
/// configuration fault, not a transient one): the standard A4 envelope, `retry_after_ms` null
/// because retrying will not clear it, never an empty list or a zero count.
void write_manager_unwired_503(httplib::Response& res) {
    write_a4(res, 503, "approval service unavailable",
             "the approval service is not configured on this server; this will NOT clear on "
             "retry, escalate to an operator");
}

/// The 503 for a read-tier or owner-admission probe that could not be decided (an unwired tier
/// probe, an RBAC read that failed, an unresolvable session): no rows, never a silent answer.
void write_read_tier_503(httplib::Response& res) {
    write_a4(res, 503, "approval read tier unavailable",
             "retry shortly; if this persists, escalate to an operator", 5000);
}

/// The 403 written only if the route's own gate admits an owner-mode caller to a request the
/// owner rule refuses (see `refuse_owner_request`).
void write_forbidden(httplib::Response& res) {
    write_a4(res, 403, "permission denied: Approval:Read",
             "you may read only tickets you submitted");
}

/// Remediation text for a refusal (class check or MFA gate, #6079). The un-enrolled case is
/// role-aware: the Settings page is an administrator's enrolment path, so a non-admin is
/// not sent there. A non-admin is told to sign in again (a session minted before the
/// deployment's `--mfa-enforcement` required MFA for its role never went through the
/// enrol-at-login step) and otherwise to ask an administrator. The text deliberately reads
/// no configuration: it must hold whichever mode is active.
std::string mfa_refusal_remediation(approval::ApproverRefusal refusal,
                                    const auth::Session& session) {
    switch (refusal) {
    case approval::ApproverRefusal::kMfaNotEnrolled:
        return auth::effective_role(session) == auth::Role::admin
                   ? "enrol under Settings > Security and sign-in > Two-factor sign-in, then "
                     "retry and enter a code when prompted."
                   : "sign out and sign in again: enrolment is offered at sign-in when this "
                     "deployment's --mfa-enforcement mode requires it for your role. If you are "
                     "not offered it, ask your Yuzu administrator to enrol you "
                     "(see \"Enrolling a non-admin approver\" in the Auth Store Recovery "
                     "Runbook), then retry.";
    case approval::ApproverRefusal::kMfaProofMissing:
        return "your single sign-on login left no usable second-factor proof: the identity "
               "provider sent no MFA amr, or the clocks of the identity provider, the Yuzu server "
               "and its database disagree. Sign in again through your identity provider with MFA, "
               "or ask an administrator to have the provider require MFA for approvers and report "
               "it in amr. If it repeats, ask your administrator to check clock synchronisation "
               "between the identity provider, the Yuzu server and its database.";
    case approval::ApproverRefusal::kSamlMfaUnsupported:
        return "MFA attestation is not available for SAML sessions (#4935); decide the request "
               "from a local or OIDC session.";
    case approval::ApproverRefusal::kAccountUnavailable:
        return "this account is deactivated or no longer exists. Sign in again, or contact an "
               "administrator.";
    default:
        return "approving or rejecting requires an interactive human session (local or OIDC "
               "login) with an enrolled MFA factor and a fresh proof; API-token, MCP and engine "
               "credentials cannot decide an approval. Use the dashboard Approvals page.";
    }
}

/// An approval id as the store mints it is 32 hex characters; this is the wider shape any
/// id in a request path may take before it is allowed into an audit row. The route regex is
/// `[^/]+`, so the captured segment can otherwise carry control bytes or arbitrary length.
/// It is the same shape GET /api/v1/approvals/{id} accepts in its route regex
/// (rest_api_v1.cpp), where it exists only as an inline pattern, not a shared predicate.
[[nodiscard]] bool approval_id_shape_ok(std::string_view id) {
    if (id.empty() || id.size() > 128)
        return false;
    return std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               c == '_' || c == '-';
    });
}

/// Detail on the `attempted` and `success` rows: the decision was taken behind the enrolled-
/// factor, fresh-proof gate. It is also the cutover marker for rows written before that gate.
constexpr const char* kAssuranceDetail = "approver_assurance:enrolled_fresh_mfa";

/// Fixed, bounded stand-in written as an audit `target_id` when the path segment fails
/// `approval_id_shape_ok` (CWE-117: the raw bytes must never reach an audit row).
constexpr const char* kInvalidIdPlaceholder = "invalid-id";

/// Shared body of POST /api/approvals/:id/{approve,reject}. The two routes were
/// byte-twins; one copy means the four-eyes gates below cannot drift apart.
/// See approval_routes.hpp "APPROVER ASSURANCE" for the order and the rationale.
void handle_review(const Deps& deps, const httplib::Request& req, httplib::Response& res,
                   ReviewDecision decision) {
    const bool is_approve = decision == ReviewDecision::kApprove;
    const char* const verb = is_approve ? "approve" : "reject";
    const std::string audit_action = is_approve ? "approval.approve" : "approval.reject";

    if (!deps.perm_fn(req, res, "Approval", "Approve"))
        return;

    // Every audit row and log line below names the ticket through `audit_id`: the raw path
    // segment is attacker-shaped (the route regex is `[^/]+`) and a refusal row is written
    // before any ticket-existence check, so it is validated once here and a non-conforming
    // value is replaced by a fixed placeholder. The order of refusals is unchanged.
    const std::string id = req.matches[1].str();
    const bool id_ok = approval_id_shape_ok(id);
    const std::string audit_id = id_ok ? id : std::string(kInvalidIdPlaceholder);

    // Session first, store second: an unresolvable session or a non-human class
    // must be refused whether or not the store is reachable, and neither may
    // touch it. This is the SECOND, non-atomic resolve (perm_fn resolved once
    // internally); #4128 -- when it fails the request fails closed.
    auto session = deps.resolve_session_fn(req);
    if (!session) {
        spdlog::warn("approval {} refused: session could not be resolved after the permission "
                     "gate passed (#4128)",
                     verb);
        write_a4(res, 503, "session could not be resolved; the decision was not recorded",
                 "retry the request; the approval ticket is unchanged and still pending",
                 /*retry_after_ms=*/5000);
        return;
    }

    // Same-site gate (#6061, governance SG-1): after this change approve/reject
    // admit ONLY cookie sessions, which is exactly the ambient-credential class
    // `browser_write_is_cross_site` exists for -- every sibling cookie-write route
    // family carries it. The central pre-routing gate answers a cookie-session write
    // first, then the central step-up check runs in the post-read stage; this copy is
    // defence in depth and runs after both and after the permission gate (an
    // unauthorised caller keeps its 403), BEFORE the class check, this handler's
    // step-up call and the `attempted` row, so a cross-site request mutates nothing
    // and the handler's step-up call is never reached. It is handed the session
    // resolved above rather than re-resolving (a third, non-atomic resolve). A
    // bearer/MCP token is exempt here and is refused by the class check below.
    const WriteGate write_gate{[&session](const httplib::Request&) { return session; },
                               deps.csrf_trusted_origins};
    if (write_gate.refuse_cross_site(deps.audit_fn, req, res, "approval"))
        return;

    if (const auto refusal = approval::check_approver_class(*session);
        refusal != approval::ApproverRefusal::kNone) {
        spdlog::warn("approval {} refused: reviewer={} auth_source={} principal_kind={} reason={}",
                     verb, log_safe(session->username), log_safe(session->auth_source, 64),
                     log_safe(session->principal_kind, 64),
                     approval::approver_refusal_reason(refusal));
        // Evidence that a non-interactive caller reached the decision surface. Over REST that
        // is a bearer-token (or other non-interactive) caller: an engine principal is refused
        // by the central step-up check and is reachable only via MCP. The refusal is the
        // control and stands whether or not this row persists; a failed row is surfaced as
        // Sec-Audit-Failed rather than swallowed.
        (void)detail::emit_behavioral_audit(
            deps.audit_fn, req, res, audit_action, "denied", "approval", audit_id,
            "approver_assurance:" + std::string(approval::approver_refusal_reason(refusal)));
        write_a4(res, 403, approval::approver_refusal_message(refusal),
                 mfa_refusal_remediation(refusal, *session)); // class reasons: the default text
        return;
    }

    if (!deps.approval_manager) {
        write_manager_unwired_503(res);
        return;
    }

    // A ticket of some definitions may be decided only by a caller who also holds the permission
    // that table row names (kApproverPermissions, outbound_submit_ticket.hpp: an outbound submit
    // ticket needs OutboundRequest:Execute). One lookup, one row per definition; the refusal is
    // the ordinary permission gate's (403 and its own audit row), so it comes before the MFA
    // gate and spends none of the caller's proof. The ticket is read once here; an unreadable
    // store refuses (the decision below would fail the same way), and an absent ticket falls
    // through to the answers the decision itself gives.
    if (id_ok) {
        const auto ticket = deps.approval_manager->get_checked(id);
        if (!ticket) {
            write_store_read_503(res, *deps.approval_manager, ticket.error().sqlstate);
            return;
        }
        if (*ticket) {
            if (const auto* row = outbound::approver_permission_for((*ticket)->definition_id);
                row != nullptr &&
                !deps.perm_fn(req, res, std::string{row->securable}, std::string{row->operation}))
                return;
        }
    }

    if (!deps.step_up_fn) {
        spdlog::error("approval {} refused: no step_up_fn wired (fail closed)", verb);
        write_a4(res, 503, "MFA verification is not available; the decision was not recorded",
                 "contact an administrator");
        return;
    }
    if (!deps.approver_mfa_fn) {
        spdlog::error("approval {} refused: no approver_mfa_fn wired (fail closed)", verb);
        write_a4(res, 503, "MFA verification is not available; the decision was not recorded",
                 "contact an administrator");
        return;
    }
    // Each label is spelled out as a literal (not a prefix plus the verb) because the label pin in
    // test_step_up_route_inventory.cpp reads these call sites lexically and must see the text
    // kStepUpPolicy carries for the two approval rows.
    const bool stepped_up =
        is_approve ? deps.step_up_fn(req, res, *session, "POST /api/approvals/{id}/approve")
                   : deps.step_up_fn(req, res, *session, "POST /api/approvals/{id}/reject");
    if (!stepped_up)
        return; // step-up wrote its own 401 envelope

    // The approver gate (#6079) is stricter than the generic step-up above and does not
    // replace it: the pass the central check armed is consumed by the call above, and this
    // check then requires an ENROLLED factor with a proof no older than the approver window.
    const auto mfa =
        deps.approver_mfa_fn(req, res, *session, std::string("POST /api/approvals/{id}/") + verb);
    using MfaKind = ApproverMfaOutcome::Kind;
    switch (mfa.kind) {
    case MfaKind::kPass:
        break;
    case MfaKind::kChallengeWritten:
        // The gate wrote the 401 step-up envelope; add the ticket-specific evidence row.
        (void)detail::emit_behavioral_audit(
            deps.audit_fn, req, res, audit_action, "denied", "approval", audit_id,
            "approver_assurance:" + std::string(approval::approver_refusal_reason(
                                        approval::ApproverRefusal::kMfaProofStale)));
        return;
    case MfaKind::kStoreUnavailable:
        spdlog::error("approval {} refused: reviewer={} MFA state unreadable (fail closed)", verb,
                      log_safe(session->username));
        (void)detail::emit_behavioral_audit(deps.audit_fn, req, res, audit_action, "error",
                                            "approval", audit_id,
                                            "approver_assurance:mfa_store_unavailable");
        if (mfa.persistent) {
            // The condition does not clear by itself (a binding trigger or rebind guard not in
            // force, or an enrolled row with an unusable factor generation): no retry can
            // succeed until an operator repairs it, so no retry hint and no "retry the request".
            write_a4(res, 503,
                     "the approver's MFA binding cannot be verified, so the decision was not "
                     "recorded",
                     "ask an administrator to follow the MFA binding enforcement runbook (if the "
                     "account's factor generation is not positive, the administrator resets it "
                     "with `yuzu-server --mfa-reset <user>`; otherwise they restore the auth "
                     "store's MFA binding triggers and restart the server); the approval ticket "
                     "is unchanged and still pending");
            return;
        }
        write_a4(res, 503,
                 "the approver's MFA state could not be read, so the decision was not recorded",
                 "retry the request; the approval ticket is unchanged and still pending",
                 /*retry_after_ms=*/5000);
        return;
    case MfaKind::kProofClockSkew:
        // An SSO proof dated after the database clock: a server-side clock fault, not a store
        // fault and not something signing in again fixes. Same ordering and audit shape as the
        // store-unavailable arm (result=error, before any attempted row), with its own detail
        // token, no retry hint (retrying cannot help until the clocks are corrected) and no
        // increment of the store-fault counter (the gate did not touch it).
        spdlog::error("approval {} refused: reviewer={} MFA proof dated after the database clock "
                      "(fail closed)",
                      verb, log_safe(session->username));
        (void)detail::emit_behavioral_audit(deps.audit_fn, req, res, audit_action, "error",
                                            "approval", audit_id,
                                            "approver_assurance:mfa_proof_clock_skew");
        write_a4(res, 503,
                 "the approver's identity-provider MFA proof is dated after the database clock",
                 "an administrator must correct clock synchronisation between the identity "
                 "provider, the Yuzu server and its database; retrying will not help until then");
        return;
    case MfaKind::kRefuse:
    default: {
        // Unmapped factor states still refuse (kNone coerced), never fall through.
        auto refusal = approval::refusal_for_factor(mfa.factor);
        if (refusal == approval::ApproverRefusal::kNone)
            refusal = approval::ApproverRefusal::kMfaNotEnrolled;
        spdlog::warn("approval {} refused: reviewer={} auth_source={} reason={}", verb,
                     log_safe(session->username), log_safe(session->auth_source, 64),
                     approval::approver_refusal_reason(refusal));
        (void)detail::emit_behavioral_audit(
            deps.audit_fn, req, res, audit_action, "denied", "approval", audit_id,
            "approver_assurance:" + std::string(approval::approver_refusal_reason(refusal)));
        write_a4(res, 403, approval::approver_refusal_message(refusal),
                 mfa_refusal_remediation(refusal, *session));
        return;
    }
    }

    const auto comment = extract_json_string(req.body, "comment");
    const auto& reviewer = session->username;

    // A denied review is an access-control decision (e.g. the self-approval segregation-of-
    // duties block) -- leave an audit trace like the other denial paths in this file
    // (governance compliance CC6.1/CC6.3), and a greppable server-side line. htmx doesn't
    // swap a non-2xx response, so without a trigger the denial is a silent no-op in the
    // dashboard (#1821). HX-Trigger headers ARE processed on error responses, so the reason
    // is surfaced as a toast. dump() uses `replace`: the default handler throws on invalid
    // UTF-8 (governance UP-5).
    const auto write_denied = [&](const std::string& error, const std::string& audit_detail) {
        res.status = 400;
        (void)deps.audit_fn(req, audit_action, "denied", "approval", audit_id, audit_detail);
        spdlog::warn("approval {} denied: id={} reviewer={} reason={}", verb, audit_id,
                     log_safe(reviewer), log_safe(error, 256));
        nlohmann::json trigger = {{"showToast", {{"message", error}, {"level", "error"}}}};
        res.set_header("HX-Trigger",
                       trigger.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
        res.set_content(nlohmann::json({{"error", error}})
                            .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
                        "application/json");
    };

    // No ticket id has this shape, so there is nothing to decide and nothing to echo: the
    // store is not asked and the raw segment is neither audited nor reflected.
    // The denied row goes through the guarded helper (an audit failure or throw is absorbed
    // and flagged as Sec-Audit-Failed; the refusal stands either way), and the body is the
    // full A4 envelope. The legacy `{"error":"approval not found"}` shape of write_denied
    // remains only for the store-result arms below.
    if (!id_ok) {
        spdlog::warn("approval {} denied: id={} reviewer={} reason=invalid_approval_id", verb,
                     audit_id, log_safe(reviewer));
        (void)detail::emit_behavioral_audit(deps.audit_fn, req, res, audit_action, "denied",
                                            "approval", audit_id, "invalid_approval_id");
        nlohmann::json trigger = {
            {"showToast", {{"message", "approval not found"}, {"level", "error"}}}};
        res.set_header("HX-Trigger",
                       trigger.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
        write_a4(res, 400, "approval not found",
                 "check the approval id and retry; list pending approvals at "
                 "GET /api/approvals");
        return;
    }

    // ADR-0033 section 9 / #5823: no audit row, no mutation. The attempt row is
    // written BEFORE the store call; emit_behavioral_audit sets
    // `Sec-Audit-Failed: true` on failure, and the ticket stays pending. The detail names
    // the assurance the gate above established, so a row written by this build is told
    // apart from one written before the enrolled-factor requirement existed.
    if (!detail::emit_behavioral_audit(deps.audit_fn, req, res, audit_action, "attempted",
                                       "approval", audit_id, kAssuranceDetail)) {
        write_a4(res, 503, "the audit record could not be written, so the decision was not applied",
                 "retry the request; the approval ticket is unchanged and still pending",
                 /*retry_after_ms=*/5000);
        return;
    }

    ReviewDecisionNote decision_note;
    auto result = is_approve ? deps.approval_manager->approve(id, reviewer, comment, &decision_note)
                             : deps.approval_manager->reject(id, reviewer, comment, &decision_note);
    if (!result) {
        // Four-eyes P3: a person mapping that can NEVER be decided (an ambiguous SCIM link, too
        // many '#' splits, an invalid name) refuses the APPROVE for good. 409, not the 400 of a
        // refusal the request itself caused and not the retryable 503 of a read that failed: the
        // request conflicts with the state of the mapping. When the reviewer's own account is the
        // undecidable side and the request side is otherwise approvable, another reviewer may
        // approve. Otherwise an ambiguous link is resolved by correcting the link data or by
        // rejecting the ticket, and a name cause only by rejecting it (no link edit changes a
        // name). No retry hint (retry_after_ms null), so an
        // agentic worker stops instead of looping; the ticket is unchanged and still pending.
        const bool blocked_reviewer =
            decision_note.undecidable_side == UndecidableSide::kReviewerBlocked;
        const bool reviewer_side =
            blocked_reviewer || decision_note.undecidable_side == UndecidableSide::kReviewer;
        if (result.error() == kReviewerPersonUndecidableMessage ||
            result.error() == kBlockedReviewerPersonUndecidableMessage ||
            result.error() == kPersonMappingUndecidableMessage) {
            res.status = 409;
            (void)deps.audit_fn(req, audit_action, "denied", "approval", audit_id,
                                "person_mapping_undecidable");
            // A caller can repeat this for as long as it likes: one warn per ticket per minute.
            static RefusalLogThrottle undecidable_log;
            if (undecidable_log.should_warn(audit_id))
                spdlog::warn(
                    "approval {} refused: id={} reviewer={} reason=person_mapping_undecidable",
                    verb, audit_id, log_safe(reviewer));
            else
                spdlog::debug("approval {} refused again: id={} reviewer={} cause={} "
                              "person_mapping_undecidable",
                              verb, audit_id, ::yuzu::log_token(reviewer),
                              decision_note.undecidable_cause);
            nlohmann::json trigger = {
                {"showToast", {{"message", result.error()}, {"level", "error"}}}};
            res.set_header("HX-Trigger",
                           trigger.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
            // The remediation follows the side and the cause: only an ambiguous link can be
            // corrected by an administrator; a name that is too long or has too many '#' splits is
            // the name's own fault and no link edit changes it.
            const bool link_cause = decision_note.undecidable_cause == "ambiguous_link";
            std::string remediation;
            if (reviewer_side) {
                remediation = blocked_reviewer
                                  ? "this will NOT clear on retry for this reviewer: rejecting is "
                                    "possible"
                                  : "this will NOT clear on retry for this reviewer: another "
                                    "reviewer whose account resolves may approve, and rejecting is "
                                    "also possible";
                if (link_cause)
                    remediation += ". The cause is an ambiguous account link, which an "
                                   "administrator can repair (docs/user-manual/server-admin.md, "
                                   "\"Repairing an ambiguous account link\")";
                remediation += "; the approval ticket is unchanged and still pending";
            } else if (link_cause) {
                remediation =
                    "this will NOT clear on retry: an account link behind this decision is "
                    "ambiguous. Reject the request, or ask an administrator to correct the "
                    "account links (docs/user-manual/server-admin.md, \"Repairing an ambiguous "
                    "account link\"); the approval ticket is unchanged and still pending";
            } else {
                remediation =
                    "this will NOT clear on retry: an account name behind this decision cannot be "
                    "resolved to a person, and no account link edit changes that. Reject the "
                    "request; the approval ticket is unchanged and still pending";
            }
            write_a4(res, 409, result.error(), remediation);
            return;
        }
        // Four-eyes P3: an unreadable person mapping decided nothing, so it is a retryable 503
        // (and a denied row), never the 400 of a decision the store made.
        if (result.error() == kPersonMappingUnreadableMessage) {
            res.status = 503;
            (void)deps.audit_fn(req, audit_action, "denied", "approval", audit_id,
                                "person_mapping_unreadable");
            static RefusalLogThrottle unreadable_log;
            if (unreadable_log.should_warn(audit_id))
                spdlog::warn(
                    "approval {} refused: id={} reviewer={} reason=person_mapping_unreadable", verb,
                    audit_id, log_safe(reviewer));
            else
                spdlog::debug("approval {} refused again: id={} reviewer={} "
                              "person_mapping_unreadable",
                              verb, audit_id, ::yuzu::log_token(reviewer));
            nlohmann::json trigger = {
                {"showToast", {{"message", result.error()}, {"level", "error"}}}};
            res.set_header("HX-Trigger",
                           trigger.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
            write_a4(res, 503, result.error(),
                     "retry the request; the approval ticket is unchanged and still pending",
                     /*retry_after_ms=*/5000);
            return;
        }
        write_denied(result.error(), result.error());
        return;
    }
    // A reject that went ahead through a permanently undecidable comparison says so, with the
    // closed cause token, so the audit row shows the decision was made without the comparison.
    const std::string success_detail =
        decision_note.undecidable_cause.empty()
            ? std::string(kAssuranceDetail)
            : std::string(kAssuranceDetail) + " person_mapping_undecidable=" +
                  decision_note.undecidable_cause;
    (void)deps.audit_fn(req, audit_action, "success", "approval", audit_id, success_detail);
    if (is_approve) {
        // #4654 R9 (2026-12-12): analytics is readable under Infrastructure:Read and
        // exportable to sinks, so these events carry the reviewer only: never the review
        // comment or the approval id. The audit rows keep both.
        deps.emit_event_fn("approval.approved", req, {{"reviewer", reviewer}}, {});
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Approved","level":"success"},"refreshApprovals":true})");
        res.set_content(R"({"status":"approved"})", "application/json");
    } else {
        // Same R9 rule as approval.approved above: no comment, no approval id.
        deps.emit_event_fn("approval.rejected", req, {{"reviewer", reviewer}}, {});
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Rejected","level":"warning"},"refreshApprovals":true})");
        res.set_content(R"({"status":"rejected"})", "application/json");
    }
}

} // namespace

void register_approval_routes(HttpRouteSink& sink, Deps deps) {
    // -- Approval API -----------------------------------------------------

    sink.Get("/api/approvals", [deps](const httplib::Request& req, httplib::Response& res) {
        // Admission (#4654 R8): the caller holds Approval:Read, or reads only their OWN tickets.
        const auto session = deps.resolve_session_fn ? deps.resolve_session_fn(req)
                                                     : std::optional<auth::Session>{};
        // Every tier-unavailable 503 of this route writes the same audit row (adb-2).
        const auto write_unavailable = [&](httplib::Response& r) {
            audit_read_tier_unavailable(deps.audit_fn, req, "legacy_list");
            write_read_tier_503(r);
        };
        const auto admission = admit_approval_read(req, res, session ? &*session : nullptr,
                                                   deps.perm_fn, deps.read_probe_fn,
                                                   write_unavailable);
        if (admission == ApprovalReadAdmission::kRefused)
            return;
        const bool owner_mode = admission == ApprovalReadAdmission::kOwner;
        if (!deps.approval_manager) {
            write_manager_unwired_503(res);
            return;
        }

        ApprovalQuery q;
        if (req.has_param("status")) {
            q.status = req.get_param_value("status");
            // Gate 8 governance finding (#2146 A2-R4, same defect class just
            // fixed on GET /api/v1/approvals and MCP list_pending_approvals):
            // an unrecognized status silently produced a false-empty result
            // rather than a 400.
            if (std::find(ApprovalManager::allowed_status().begin(),
                          ApprovalManager::allowed_status().end(),
                          q.status) == ApprovalManager::allowed_status().end()) {
                res.status = 400;
                res.set_content(
                    R"({"error":{"code":400,"message":"invalid status"},"meta":{"api_version":"v1"}})",
                    "application/json");
                return;
            }
        }
        if (owner_mode) {
            // Owner mode (R8a): the caller's own tickets only, forced in the QUERY so the cap and
            // the truncation flag stay honest. A filter naming anyone else is the standard refusal.
            if (!req.get_param_value("submitted_by").empty() &&
                req.get_param_value("submitted_by") != session->username) {
                refuse_owner_request(req, res, deps.perm_fn, write_forbidden);
                return;
            }
            q.submitted_by = session->username;
        } else if (req.has_param("submitted_by")) {
            q.submitted_by = req.get_param_value("submitted_by");
        }

        // Checked read (#4654): a store failure is a 503, never a 200 with an empty list.
        auto list_result = deps.approval_manager->query_checked(q);
        if (!list_result) {
            write_store_read_503(res, *deps.approval_manager, list_result.error().sqlstate);
            return;
        }
        // Read tier (#4654), resolved ONCE per request before any row is built. Neither an
        // unwired probe, an RBAC outage nor an unresolvable session is allowed to pick a tier.
        // An owner-mode caller reads only their own tickets, which are full by the submitter
        // rule whatever the Approve answer is, so the tier probe is not consulted for them.
        const auto authority = owner_mode
                                   ? std::optional<TierAuthority>{TierAuthority::kApproveDenied}
                                   : resolve_tier_authority(deps.tier_fn, req);
        if (!authority || !session) {
            write_unavailable(res);
            return;
        }
        nlohmann::json arr = nlohmann::json::array();
        TierTally tally;
        // Shared builder (approval_model.hpp): the SAME rows as GET /api/v1/approvals and
        // MCP list_pending_approvals, a bound ticket's frozen request included (#6062) for a
        // reader at the full tier.
        for (const auto& a : list_result->approvals) {
            const auto tier = approval_read_tier(a.submitted_by, session->username, *authority);
            tally.add(tier);
            arr.push_back(approval_row_json(a, tier));
        }
        // Audit the read, matching GET /api/v1/approvals (success path only, best effort).
        (void)deps.audit_fn(req, "approval.read", "success", "Approval", "",
                            "surface=legacy_list count=" + std::to_string(arr.size()) +
                                tally.detail() +
                                (owner_mode ? std::string(kOwnerAdmissionDetail) : std::string{}));
        nlohmann::json out = {{"approvals", arr}};
        if (owner_mode)
            out[std::string(kAdmissionField)] = std::string(kAdmissionOwner);
        res.set_content(out.dump(), "application/json");
    });

    sink.Get("/api/approvals/pending/count",
             [deps](const httplib::Request& req, httplib::Response& res) {
                 const auto session = deps.resolve_session_fn ? deps.resolve_session_fn(req)
                                                              : std::optional<auth::Session>{};
                 const auto admission = admit_approval_read(
                     req, res, session ? &*session : nullptr, deps.perm_fn, deps.read_probe_fn,
                     [&](httplib::Response& r) {
                         audit_read_tier_unavailable(deps.audit_fn, req, "legacy_count");
                         write_read_tier_503(r);
                     });
                 if (admission == ApprovalReadAdmission::kRefused)
                     return;
                 if (!deps.approval_manager) {
                     write_manager_unwired_503(res);
                     return;
                 }
                 // Checked count (#4654): a store failure is a 503, never a false zero. No audit
                 // row: the nav badge polls this every 30 s per open tab. An owner-mode caller
                 // (R8a) is answered their OWN pending count, never the fleet's.
                 auto count = admission == ApprovalReadAdmission::kOwner
                                  ? own_pending_count(*deps.approval_manager, session->username)
                                  : deps.approval_manager->pending_count_checked();
                 if (!count) {
                     write_store_read_503(res, *deps.approval_manager, count.error().sqlstate);
                     return;
                 }
                 nlohmann::json out = {{"count", *count}};
                 if (admission == ApprovalReadAdmission::kOwner)
                     out[std::string(kAdmissionField)] = std::string(kAdmissionOwner);
                 res.set_content(out.dump(), "application/json");
             });

    sink.Post(R"(/api/approvals/([^/]+)/approve)",
              [deps](const httplib::Request& req, httplib::Response& res) {
                  handle_review(deps, req, res, ReviewDecision::kApprove);
              });

    sink.Post(R"(/api/approvals/([^/]+)/reject)",
              [deps](const httplib::Request& req, httplib::Response& res) {
                  handle_review(deps, req, res, ReviewDecision::kReject);
              });
}

} // namespace yuzu::server::approval
