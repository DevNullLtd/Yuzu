// Registry-resident Guardian Baseline write tools (see mcp_tool_registry.hpp): the MCP twins of
// POST /api/v1/guaranteed-state/baselines, PUT /api/v1/guaranteed-state/baselines/{baseline_id},
// POST .../baselines/{baseline_id}/deploy and DELETE .../baselines/{baseline_id}.
// Four tools: `create_guardian_baseline`, `update_guardian_baseline`, `deploy_guardian_baseline`
// and `delete_guardian_baseline`.
//
// ONE write path. The create and update tools call ToolDeps::guardian_baseline_write_fn, the
// deploy and delete tools ToolDeps::guardian_baseline_lifecycle_fn; each is a pure forward of the
// matching guardian_baseline_ops.hpp function: the same functions the REST twin and the dashboard
// call, so there is no second member-id check, no second uniqueness rule, no second deploy
// sequence and no second push. The refusal text, the closing audit rows and the view the tools
// answer with come from the same shared functions the REST twin uses (baseline_failure,
// baseline_lifecycle_failure, baseline_success_detail, baseline_deploy_audit, baseline_fan_out,
// baseline_view_json, parse_baseline_write).
//
// Posture, which differs from REST in the places named here:
//   * Both tools are supervised-tier only: GuaranteedState:Write is not an operator-tier
//     operation (tier_allows). The record declares GuaranteedState:Write with
//     ServiceScopeClass::denied, so the central gate refuses a service-scoped token before the
//     handler runs; the handler repeats the tier check and then asks ctx.perm_fn (the loud pair
//     tier_allows + perm_fn, never probe_permission).
//   * Create and update take an approval ticket at the supervised tier (requires_approval: every
//     non-read pair off the closed exempt lists). The generic gate consumes `approval_id`; the
//     handler removes it before parse_baseline_write. Neither applies the MFA step-up the REST
//     routes apply.
//   * deploy_guardian_baseline (GuaranteedState:Push) and delete_guardian_baseline
//     (GuaranteedState:Delete) are supervised-tier only too. Delete is approval-gated by the
//     generic Delete rule; its ticket is bound to the Baseline's lifecycle, version token and
//     snapshot digest. Deploy is on mcp_policy.hpp's kApprovalForcedTools: it needs a ticket
//     unless every member Guard (enabled or not) is in audit mode and, for a redeploy, so is every
//     previously deployed member the deploy drops. The approval gate in mcp_server.cpp asks
//     evaluate_baseline_lifecycle_gate (below; mcp_baseline_lifecycle_gate.hpp) before it mints,
//     recalls or spends anything, and hands the handler the member digest the call may deploy
//     (ToolCallContext::approval_effect_digest) and whether a ticket was consumed
//     (approval_ticket_consumed). The shared deploy checks the digest (a ticketed call) or the
//     observe-only condition (a waived call) against the members as it reads them at snapshot
//     time, so a member change after the approval or after a waiver is refused.
//   * An update's absent `member_rule_ids` keeps the members and a present one replaces them;
//     the dashboard form differs on purpose (there an absent guard list clears all members).
//   * An update that sends `member_rule_ids` must carry `if_match` (the shared operation answers
//     PreconditionRequired, -32602, before any audit row is spent on it); a name or description
//     update may omit it. The dashboard form differs: it posts its own version token when it has
//     one.
//
// Audit. Domain rows carry the REST twin's verbs (guaranteed_state.baseline.create / .update):
// an `attempted` row is written by the operation's attempt hook after its reads and before its
// first write, and when it cannot be stored nothing is changed and the answer is a retryable
// -32603; a refusal or failure writes one closing row (`denied` / `failure`); a success writes a
// `success` row, and a closing row that cannot be stored leaves the change in place and the
// answer carries `audit_persisted:false`. Every domain row is stamped from the one session this
// request resolved (ToolDeps::session_fn plus audit_as_session_fn), as REST's rows are. The
// generic `mcp.<tool>` row is the dispatcher's and is written per outcome by ctx.audit.
//
// Handlers. Everything up to the operation's result is the shared helper run_baseline_write; the
// final answer, which carries the retry advice, is written in each tool's own handle_* body so
// scripts/ci/check-mcp-retry-hints.py scans it there. The helpers that answer outside a handler
// (refuse_params, tier_admits, deny_fleet_wide_service_scoped, authority_still_held and the
// refusals inside run_baseline_write) are non-retryable by design, each marked
// `// retry-hint-exempt:` on its a4_error line with the reason: a caller-input rejection, a tier
// or scope that never changes, a credential that no longer resolves.

#include "mcp_tool_registry.hpp"

#include "guardian_baseline_ops.hpp" // the shared operations, parse and failure description
#include "mcp_baseline_lifecycle_gate.hpp" // the approval gate of the two lifecycle tools
#include "mcp_jsonrpc.hpp"           // kInvalidParams, kInternalError, kTierDenied, success_response
#include "mcp_policy.hpp"            // tier_allows
#include "mcp_retry.hpp"             // kMcpStoreFaultRetryMs
#include "mcp_tool_deps.hpp"         // ToolDeps (provider closures)
#include "mcp_tool_helpers.hpp"      // answer, answer_unwired, dump_replace
#include "rest_audit.hpp"            // detail::try_persist_audit (the shared audit kernel)

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>   // log_key_token (store text is never logged raw)
#include <yuzu/server/auth_types.hpp> // auth::Session, effective_role, role_to_string

#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server::mcp {
namespace {

namespace guardian_ops = ::yuzu::server::guardian;

constexpr std::string_view kTargetType = "GuaranteedState";

// Mirrors the OpenAPI GuaranteedStateBaselineWriteResult keys (rest_api_v1.cpp) and every key
// baseline_view_json writes, plus the audit flag.
constexpr const char* kOutputSchema =
    R"j({"type":"object","properties":{)j"
    R"j("baseline_id":{"type":"string","description":"The 12 lower-case hex characters that name the Baseline"},)j"
    R"j("name":{"type":"string"},)j"
    R"j("description":{"type":"string"},)j"
    R"j("lifecycle":{"type":"string","enum":["draft","deployed"],"description":"draft: no agent enforces it; deployed: agents enforce the snapshot taken at the last deploy"},)j"
    R"j("updated_at":{"type":"integer","description":"The Baseline's version token: it changes on every write (epoch seconds, but a write within the same second of the last still moves it forward, so it is not a reliable time of day). Send it as if_match on update_guardian_baseline to apply the update only if nothing changed since"},)j"
    R"j("member_rule_ids":{"type":"array","items":{"type":"string"},"description":"The Guards in the Baseline now, sorted"},)j"
    R"j("members_changed_since_deploy":{"type":"boolean","description":"True when the Baseline is deployed, its snapshot is readable and the live members differ from it"},)j"
    R"j("redeploy_required":{"type":"boolean","description":"True when members_changed_since_deploy is true, and also when the deployed snapshot cannot be read. False for a draft"},)j"
    R"j("audit_persisted":{"type":"boolean","description":"Present and false only when an audit row failed to persist; the change stands"})j"
    R"j(},"required":["baseline_id","name","description","lifecycle","updated_at","member_rule_ids","members_changed_since_deploy","redeploy_required"]})j";

// deploy_guardian_baseline: the Baseline as stored after the deploy (the same keys as above) plus
// the `deploy` block the REST twin answers with.
constexpr const char* kDeployOutputSchema =
    R"j({"type":"object","properties":{)j"
    R"j("baseline_id":{"type":"string","description":"The 12 lower-case hex characters that name the Baseline"},)j"
    R"j("name":{"type":"string"},)j"
    R"j("description":{"type":"string"},)j"
    R"j("lifecycle":{"type":"string","enum":["deployed"],"description":"deployed after a successful deploy"},)j"
    R"j("updated_at":{"type":"integer","description":"The Baseline's version token after the deploy (epoch seconds, but a write within the same second of the last still moves it forward, so it is not a reliable time of day). Send it as if_match on a later update, deploy or delete to apply that call only if nothing changed since"},)j"
    R"j("member_rule_ids":{"type":"array","items":{"type":"string"},"description":"The Guards in the Baseline now, sorted"},)j"
    R"j("members_changed_since_deploy":{"type":"boolean","description":"False straight after a deploy"},)j"
    R"j("redeploy_required":{"type":"boolean","description":"False straight after a deploy"},)j"
    R"j("deploy":{"type":"object","properties":{)j"
    R"j("was_deployed":{"type":"boolean","description":"True when the Baseline was already deployed before this call (a redeploy)"},)j"
    R"j("member_count":{"type":"integer","description":"How many Guards were in the Baseline's member list at the snapshot"},)j"
    R"j("fan_out":{"type":"string","enum":["dispatched","not_dispatched","deferred"],"description":"What became of the fleet push after the deploy was recorded. dispatched: sent to every connected agent (agents = how many); not_dispatched: no push ran or it failed, or the policy generation could not be raised (generation_bump failed); the Baseline is still deployed, and agents converge only once the policy generation was raised, see Restoring the policy generation; deferred: a store read degraded during the push, and agents converge only once the policy generation was raised, see Restoring the policy generation"},)j"
    R"j("agents":{"type":["integer","null"],"description":"The number of agents the push reached when fan_out is dispatched, otherwise null"},)j"
    R"j("generation_bump":{"type":"string","enum":["applied","failed"],"description":"Whether the policy generation was raised after the deploy was recorded. failed: an agent that was offline is not told of the deploy until the generation is raised (see Restoring the policy generation)"})j"
    R"j(},"required":["was_deployed","member_count","fan_out","agents","generation_bump"]},)j"
    R"j("audit_persisted":{"type":"boolean","description":"Present and false only when an audit row failed to persist; the deploy stands"})j"
    R"j(},"required":["baseline_id","name","description","lifecycle","updated_at","member_rule_ids","members_changed_since_deploy","redeploy_required","deploy"]})j";

// delete_guardian_baseline: what was removed and what became of the fleet push.
constexpr const char* kDeleteOutputSchema =
    R"j({"type":"object","properties":{)j"
    R"j("baseline_id":{"type":"string","description":"The 12 lower-case hex characters that named the Baseline"},)j"
    R"j("name":{"type":"string","description":"The Baseline's name as read before the delete"},)j"
    R"j("was_deployed":{"type":"boolean","description":"True when the Baseline was deployed: the policy generation was raised and a fleet push followed"},)j"
    R"j("fan_out":{"type":"string","enum":["dispatched","not_dispatched","deferred","not_applicable"],"description":"What became of the fleet push after a delete of a deployed Baseline. not_dispatched: no push ran or it failed, or the policy generation could not be raised; deferred: a store read degraded during the push; for both, agents converge only once the policy generation was raised, see Restoring the policy generation. not_applicable: a draft was deleted and nothing needed to converge"},)j"
    R"j("agents":{"type":["integer","null"],"description":"The number of agents the push reached when fan_out is dispatched, otherwise null"},)j"
    R"j("generation_bump":{"type":"string","enum":["applied","failed"],"description":"Present for a deployed Baseline only: whether the policy generation was raised after the delete. failed: an agent that was offline is not told until the generation is raised (see Restoring the policy generation)"},)j"
    R"j("audit_persisted":{"type":"boolean","description":"Present and false only when an audit row failed to persist; the delete stands"})j"
    R"j(},"required":["baseline_id","name","was_deployed","fan_out","agents"]})j";

constexpr std::string_view kAttemptRefusedMessage =
    "the audit log could not record the attempt; nothing was changed";

/// A caller-input rejection answered before any write: the generic `mcp.<tool>|denied` row, then
/// the A4 envelope (-32602, non-retryable) with `remediation` and the row's persistence flag.
void refuse_params(const ToolCallContext& ctx, const std::string& message,
                   std::string_view remediation) {
    const bool audited = ctx.audit("denied", "invalid arguments");
    answer(ctx, ctx.a4_error(kInvalidParams, message, remediation, -1, {}, audited)); // retry-hint-exempt: caller-input rejection
}

/// The handler's own tier check (the generic gate has already run; this is the defence in depth
/// every registry handler repeats). False = the answer is written.
bool tier_admits(const ToolCallContext& ctx, const char* operation = "Write") {
    if (tier_allows(ctx.tier, "GuaranteedState", operation))
        return true;
    (void)ctx.audit("denied", "tier does not allow this operation");
    answer(ctx, ctx.a4_error(kTierDenied, "MCP tier does not allow this operation",
                             kTierRemediation, -1, {}, true)); // retry-hint-exempt: the token's tier never changes
    return false;
}

/// Refuse a service-scoped token. Baselines are fleet-wide configuration, so the tools carry the
/// ServiceScopeClass `denied` and the dispatch chain refuses such a token before a handler runs;
/// this is the handler's own check behind it, the MCP sibling of the REST routes'
/// deny_fleet_wide_service_scoped, and it is what the API-parity gate-parity check reads as the
/// tool's refusal. True = the answer is written. An unresolvable session returns false and is
/// refused by run_baseline_write.
bool deny_fleet_wide_service_scoped(const ToolCallContext& ctx) {
    if (ctx.deps == nullptr || !ctx.deps->session_fn)
        return false;
    const auto session = ctx.deps->session_fn(ctx.req);
    if (!session || session->token_scope_service.empty())
        return false;
    const bool audited = ctx.audit("denied", "service-scoped token");
    answer(ctx, ctx.a4_error(kPermissionDenied,
                             "a service-scoped token cannot change Guardian Baselines",
                             "use a token that is not scoped to a service", -1, {}, audited)); // retry-hint-exempt: the token's scope never changes
    return true;
}

/// One request's domain-audit writer: every row goes through the session-bound writer with the
/// session and effective role resolved ONCE, and `persisted()` reports whether any row of the
/// request was dropped. Not copyable or movable: the bound writer points at this object.
class DomainRows {
public:
    DomainRows(const ToolCallContext& ctx, auth::Session session, std::string action)
        : DomainRows(ctx.req, *ctx.deps, std::move(session), std::move(action)) {}
    DomainRows(const httplib::Request& req, const ToolDeps& deps, auth::Session session,
               std::string action)
        : req_(req), session_(std::move(session)),
          role_(auth::role_to_string(auth::effective_role(session_))), action_(std::move(action)),
          bound_([this, &deps](const httplib::Request& request, const std::string& verb,
                               const std::string& outcome, const std::string& type_name,
                               const std::string& target_id, const std::string& text) {
              return deps.audit_as_session_fn(request, session_, role_, verb, outcome, type_name,
                                              target_id, text);
          }) {}
    DomainRows(const DomainRows&) = delete;
    DomainRows& operator=(const DomainRows&) = delete;

    /// Write one row. A throwing writer is caught by the shared kernel and counts as dropped.
    bool write(const std::string& result, const std::string& target, const std::string& detail) {
        const bool ok = yuzu::server::detail::try_persist_audit(
            bound_, req_, action_, result, std::string(kTargetType), target, detail);
        if (!ok)
            persisted_ = false;
        return ok;
    }
    [[nodiscard]] bool persisted() const noexcept { return persisted_; }
    [[nodiscard]] const std::string& username() const noexcept { return session_.username; }

private:
    const httplib::Request& req_;
    auth::Session session_;
    std::string role_;
    std::string action_;
    bool persisted_{true};
    std::function<bool(const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&)>
        bound_;
};

/// The check that follows the `attempted` row, which can wait on the audit pool: the tier, the
/// caller's session (the same account) and GuaranteedState:<operation> are looked at again, so a
/// token revoked or a grant withdrawn in that window changes nothing. False = the request is over: one
/// closing `denied` row and the generic row are written and the answer is written (by perm_fn
/// for a missing permission).
bool authority_still_held(const ToolCallContext& ctx, DomainRows& rows, const std::string& target,
                          const char* operation = "Write") {
    // Everything is judged on the session as it resolves now, not on the one the call started with.
    const auto fresh = ctx.deps->session_fn(ctx.req);
    if (!fresh || fresh->username != rows.username()) {
        const bool row_ok = rows.write("denied", target, "session no longer valid");
        const bool audited = ctx.audit("denied", "session no longer valid") && row_ok;
        answer(ctx, ctx.a4_error(kPermissionDenied, "the caller's session is no longer valid; nothing was changed",
                                 "authenticate again and repeat the call", -1, {}, audited)); // retry-hint-exempt: the credential no longer resolves; resending as sent fails identically
        return false;
    }
    if (!tier_allows(fresh->mcp_tier, "GuaranteedState", operation)) {
        const bool row_ok = rows.write("denied", target, "tier no longer allows this operation");
        const bool audited = ctx.audit("denied", "tier does not allow this operation") && row_ok;
        answer(ctx, ctx.a4_error(kTierDenied, "MCP tier does not allow this operation",
                                 kTierRemediation, -1, {}, audited)); // retry-hint-exempt: the token's tier never changes
        return false;
    }
    if (!ctx.perm_fn(ctx.req, ctx.res, "GuaranteedState", operation)) { // loud: writes its own 403
        (void)rows.write("denied", target, "permission no longer held");
        return false;
    }
    return true;
}

/// What run_baseline_write hands back to a handler, which writes the final answer.
struct Run {
    enum class Phase {
        Answered,       ///< the helper already wrote the answer
        AttemptRefused, ///< the attempted audit row could not be stored; nothing was changed
        Failed,         ///< the operation refused or failed; `failure` says how
        ReadBackFailed, ///< the change was applied but the Baseline could not be read back
        Done,           ///< applied; `view` is the Baseline as stored
    };
    Phase phase{Phase::Answered};
    std::optional<guardian_ops::BaselineFailure> failure;
    std::optional<guardian_ops::BaselineView> view;
    /// A deploy or delete: what the operation returned (the fan-out and the counts come from it).
    guardian_ops::BaselineOpResult result;
    std::string baseline_id;
    /// Every row this request wrote persisted (the generic row included). On an AttemptRefused
    /// run the refused attempted row is not counted: it is the reason for the answer.
    bool audited{true};
};

/// Everything before the final answer: gates, argument checks, the one write path and the audit
/// rows. `action` is the domain audit verb. An update reads `baseline_id` from the arguments.
Run run_baseline_write(const ToolCallContext& ctx, guardian_ops::BaselineWriteMode mode,
                       const char* action) {
    using Mode = guardian_ops::BaselineWriteMode;
    const bool create = mode == Mode::Create;
    Run run;

    if (!tier_admits(ctx))
        return run;
    if (!ctx.perm_fn(ctx.req, ctx.res, "GuaranteedState", "Write"))
        return run; // loud: the gate wrote its own 403

    const std::string tool = create ? "create_guardian_baseline" : "update_guardian_baseline";
    // An unwired closure or an unresolvable caller answers before any row or read: a
    // misconfiguration (or a credential that no longer resolves) is not retryable as sent.
    if (ctx.deps == nullptr || !ctx.deps->guardian_baseline_write_fn ||
        !ctx.deps->guardian_baseline_read_fn || !ctx.deps->session_fn ||
        !ctx.deps->audit_as_session_fn) {
        answer_unwired(ctx, "service unavailable", "guardian baseline provider unwired; nothing changed",
                       {},
                       tool + ": write, read, session or session-bound audit closure unwired - "
                              "misconfigured call site; failing closed, nothing changed");
        return run;
    }
    auto session = ctx.deps->session_fn(ctx.req);
    if (!session || session->username.empty()) {
        spdlog::error("{}: the caller's session could not be resolved - failing closed, nothing "
                      "changed",
                      tool);
        const bool audited = ctx.audit("failure", "caller identity unresolved; nothing changed");
        answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, audited)); // retry-hint-exempt: the caller's credential no longer resolves; resending as sent fails identically
        return run;
    }
    DomainRows rows(ctx, std::move(*session), action);

    // The target the request names: a create has none until the store mints one.
    std::string request_target;
    nlohmann::json body = ctx.args; // ctx.args is a JSON object (the dispatch chain checks it)
    body.erase("approval_id");      // the ticket id, already consumed by the generic gate
    if (!create) {
        const auto it = body.find("baseline_id");
        if (it == body.end() || !it->is_string() ||
            !guardian_ops::baseline_id_is_wellformed(it->get_ref<const std::string&>())) {
            refuse_params(ctx, "baseline_id must be the 12 lower-case hex characters that name a Baseline",
                          "pass the baseline_id returned by create_guardian_baseline or "
                          "list_guardian_baselines");
            return run;
        }
        request_target = it->get<std::string>();
        body.erase(it);
    }
    // The optional precondition of an update (`if_match`): not a Baseline field, so it is read out
    // here and never reaches parse_baseline_write. A create has no such argument (its schema
    // refuses it).
    std::optional<std::int64_t> if_match;
    if (!create) {
        if (const auto m = body.find("if_match"); m != body.end()) {
            if (!m->is_string()) {
                refuse_params(ctx, "if_match must be a string",
                              "send the updated_at that get_guardian_baseline returned as a "
                              "string of digits, or omit if_match");
                return run;
            }
            auto precondition = guardian_ops::parse_baseline_if_match(m->get<std::string>(), "if_match");
            if (!precondition) {
                const bool row_ok = rows.write("denied", request_target, "invalid if_match");
                const bool audited = ctx.audit("denied", "invalid arguments") && row_ok;
                answer(ctx, ctx.a4_error(kInvalidParams, precondition.error(),
                                         "send the updated_at that get_guardian_baseline "
                                         "returned as a string of digits, or omit if_match",
                                         -1, {}, audited)); // retry-hint-exempt: caller-input rejection
                return run;
            }
            if_match = *precondition;
            body.erase(m);
        }
    }

    auto parsed = guardian_ops::parse_baseline_write(body, mode);
    if (!parsed) {
        // The audit detail is a fixed literal: the parse text can echo a caller's field name.
        const bool row_ok = rows.write("denied", request_target, "invalid request body");
        const bool audited = ctx.audit("denied", "invalid arguments") && row_ok;
        answer(ctx, ctx.a4_error(kInvalidParams, parsed.error(),
                                 create ? "send name (required), description and member_rule_ids"
                                        : "send baseline_id and at least one of name, description, "
                                          "member_rule_ids",
                                 -1, {}, audited)); // retry-hint-exempt: caller-input rejection
        return run;
    }

    parsed->expected_updated_at = if_match;

    const std::string summary = guardian_ops::baseline_request_summary(*parsed);
    // Set by the attempt hook when it ends the request itself (authority lost after the row).
    bool authority_lost = false;
    const auto result = ctx.deps->guardian_baseline_write_fn(
        mode, request_target, *parsed, rows.username(),
        [&ctx, &rows, &request_target, &summary, &authority_lost]() {
            if (!rows.write("attempted", request_target, summary))
                return false;
            authority_lost = !authority_still_held(ctx, rows, request_target);
            return !authority_lost;
        });

    if (authority_lost)
        return run; // authority_still_held wrote the closing rows and the answer
    if (result.status == guardian_ops::BaselineOpStatus::AuditRefused) {
        // The attempted row was refused, so nothing was changed.
        run.phase = Run::Phase::AttemptRefused;
        run.audited = ctx.audit("failure", "attempted audit row refused; nothing changed");
        return run;
    }
    if (auto failure = guardian_ops::baseline_failure(guardian_ops::BaselineSurface::Mcp, mode,
                                                      request_target, result)) {
        if (failure->kind == guardian_ops::BaselineFailureKind::StoreFault ||
            failure->kind == guardian_ops::BaselineFailureKind::OutcomeUnconfirmed)
            spdlog::warn("{}: {} ({})", tool, guardian_ops::baseline_op_status_name(result.status),
                         ::yuzu::log_key_token(result.error));
        const bool row_ok = rows.write(failure->audit_result, failure->audit_target,
                                       failure->audit_detail);
        const bool generic_ok = ctx.audit(failure->audit_result, failure->audit_detail);
        run.phase = Run::Phase::Failed;
        run.audited = row_ok && generic_ok;
        run.failure = std::move(failure);
        return run;
    }

    const bool row_ok = rows.write("success", result.baseline_id,
                                   guardian_ops::baseline_success_detail(mode, result));
    run.baseline_id = result.baseline_id;
    // The operation returns no read-back: the answer is the Baseline as stored now.
    auto view = ctx.deps->guardian_baseline_read_fn(result.baseline_id);
    if (!view || !*view) {
        spdlog::warn("{}: read-back after the change failed", tool);
        run.phase = Run::Phase::ReadBackFailed;
        // Evaluate the generic row first: a dropped domain row must not skip it.
        const bool generic_ok = ctx.audit("failure", "read-back after the change failed");
        run.audited = row_ok && generic_ok;
        return run;
    }
    run.phase = Run::Phase::Done;
    const bool generic_ok = ctx.audit("success", "baseline_id=" + result.baseline_id);
    run.audited = row_ok && generic_ok;
    run.view = std::move(**view);
    guardian_ops::stamp_write_token(*run.view, result);
    return run;
}

/// The success body: the shared view projection, plus the audit flag only when a row was dropped.
std::string success_body(const ToolCallContext& ctx, const Run& run) {
    auto out = guardian_ops::baseline_view_json(*run.view);
    if (!run.audited)
        out["audit_persisted"] = false;
    return success_response(ctx.id, ctx.tool_result(dump_replace(out), kOutputSchema));
}

std::string read_back_message(const Run& run) {
    return "the change was applied (baseline_id " + run.baseline_id +
           ") but the Baseline could not be read back";
}

constexpr std::string_view kReadBackRemediation =
    "read the Baseline with get_guardian_baseline before changing it again";

/// The -32603 kinds; every other failure kind is a caller or lookup refusal (-32602).
bool is_internal_failure(guardian_ops::BaselineFailureKind k) {
    using Kind = guardian_ops::BaselineFailureKind;
    return k == Kind::StoreFault || k == Kind::ActorUnavailable || k == Kind::OutcomeUnconfirmed;
}

// ── create_guardian_baseline ──────────────────────────────────────────────────────────────
void handle_create_guardian_baseline(const ToolCallContext& ctx) {
    using Phase = Run::Phase;
    if (deny_fleet_wide_service_scoped(ctx))
        return;
    const auto run = run_baseline_write(ctx, guardian_ops::BaselineWriteMode::Create,
                                        "guaranteed_state.baseline.create");
    switch (run.phase) {
    case Phase::Answered:
        return;
    case Phase::AttemptRefused:
        answer(ctx, ctx.a4_error(kInternalError, kAttemptRefusedMessage, "retry shortly",
                                 /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs), {},
                                 run.audited));
        return;
    case Phase::ReadBackFailed:
        answer(ctx, ctx.a4_error(kInternalError, read_back_message(run),
                                 std::string(kReadBackRemediation), -1, {}, run.audited)); // retry-hint-exempt: the change is applied; the caller reads before any repeat
        return;
    case Phase::Failed: {
        const auto& f = *run.failure;
        if (f.retryable) {
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs),
                                     {}, run.audited));
        } else if (is_internal_failure(f.kind)) {
            answer(ctx,
                   ctx.a4_error(
                       kInternalError, f.message, f.remediation, -1, {},
                       run.audited)); // retry-hint-exempt: the acting principal no longer resolves,
                                      // or the create's outcome is not confirmed (a repeat could be
                                      // a second create; the caller lists the Baselines first)
        } else {
            answer(ctx,
                   ctx.a4_error(
                       kInvalidParams, f.message, f.remediation, -1, {},
                       run.audited)); // retry-hint-exempt: input, unknown rule ids, a name conflict
                                      // or a name that is not allowed; resending fails identically
        }
        return;
    }
    case Phase::Done:
        answer(ctx, success_body(ctx, run));
        return;
    }
}

// ── update_guardian_baseline ──────────────────────────────────────────────────────────────
void handle_update_guardian_baseline(const ToolCallContext& ctx) {
    using Phase = Run::Phase;
    if (deny_fleet_wide_service_scoped(ctx))
        return;
    const auto run = run_baseline_write(ctx, guardian_ops::BaselineWriteMode::Update,
                                        "guaranteed_state.baseline.update");
    switch (run.phase) {
    case Phase::Answered:
        return;
    case Phase::AttemptRefused:
        answer(ctx, ctx.a4_error(kInternalError, kAttemptRefusedMessage, "retry shortly",
                                 /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs), {},
                                 run.audited));
        return;
    case Phase::ReadBackFailed:
        answer(ctx, ctx.a4_error(kInternalError, read_back_message(run),
                                 std::string(kReadBackRemediation), -1, {}, run.audited)); // retry-hint-exempt: the change is applied; the caller reads before any repeat
        return;
    case Phase::Failed: {
        const auto& f = *run.failure;
        if (f.retryable) {
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs),
                                     {}, run.audited));
        } else if (is_internal_failure(f.kind)) {
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation, -1, {}, run.audited)); // retry-hint-exempt: the acting principal no longer resolves, or the update's outcome is not confirmed (a repeat could be a second change; the caller reads first)
        } else {
            answer(ctx, ctx.a4_error(kInvalidParams, f.message, f.remediation, -1, {},
                                     run.audited)); // retry-hint-exempt: input, unknown rule ids,
                                                    // no such Baseline, a name conflict, a stale or
                                                    // missing if_match; resending fails identically
        }
        return;
    }
    case Phase::Done:
        answer(ctx, success_body(ctx, run));
        return;
    }
}

// ── deploy_guardian_baseline / delete_guardian_baseline ───────────────────────────────────
//
// The arguments, read the same way by the approval gate (evaluate_baseline_lifecycle_gate) and by
// the handler. The gate runs BEFORE the tool's schema check on a call that needs no ticket, so the
// handler is where an unreadable argument is refused: a gate that cannot read the arguments hands
// the call on (`Passthrough`) and the handler, or the schema check ahead of a ticket, refuses it.
struct LifecycleArgs {
    std::string baseline_id;
    guardian_ops::BaselineLifecycleInput input; // acknowledgement and version token only
};

enum class LifecycleParse { Ok, Malformed, IfMatchInvalid };

/// `why` is a fixed literal for Malformed and the parser's own text for IfMatchInvalid.
LifecycleParse parse_lifecycle_args(const nlohmann::json& args, LifecycleArgs& out,
                                    std::string& why) {
    if (!args.is_object()) {
        why = "arguments must be a JSON object";
        return LifecycleParse::Malformed;
    }
    for (const auto& [key, value] : args.items()) {
        if (key == "baseline_id" || key == "if_match" || key == "acknowledge_empty_rule_set" ||
            key == "approval_id")
            continue;
        why = "unknown argument";
        return LifecycleParse::Malformed;
    }
    const auto id = args.find("baseline_id");
    if (id == args.end() || !id->is_string() ||
        !guardian_ops::baseline_id_is_wellformed(id->get_ref<const std::string&>())) {
        why = "baseline_id must be the 12 lower-case hex characters that name a Baseline";
        return LifecycleParse::Malformed;
    }
    out.baseline_id = id->get<std::string>();
    if (const auto a = args.find("approval_id"); a != args.end() && !a->is_string()) {
        why = "approval_id must be a string";
        return LifecycleParse::Malformed;
    }
    if (const auto a = args.find("acknowledge_empty_rule_set"); a != args.end()) {
        if (!a->is_boolean()) {
            why = "acknowledge_empty_rule_set must be a boolean";
            return LifecycleParse::Malformed;
        }
        out.input.acknowledge_empty_rule_set = a->get<bool>();
    }
    if (const auto m = args.find("if_match"); m != args.end()) {
        if (!m->is_string()) {
            why = "if_match must be a string";
            return LifecycleParse::Malformed;
        }
        auto precondition = guardian_ops::parse_baseline_if_match(m->get<std::string>(), "if_match");
        if (!precondition) {
            why = precondition.error();
            return LifecycleParse::IfMatchInvalid;
        }
        out.input.expected_updated_at = *precondition;
    }
    return LifecycleParse::Ok;
}

constexpr std::string_view kIfMatchRemediation =
    "send the updated_at that get_guardian_baseline returned as a string of digits, or omit if_match";
constexpr std::string_view kBaselineIdRemediation =
    "pass the baseline_id returned by create_guardian_baseline or list_guardian_baselines";

const char* lifecycle_domain_action(guardian_ops::BaselineLifecycleAction action) {
    return action == guardian_ops::BaselineLifecycleAction::Deploy ? "guaranteed_state.baseline.deploy"
                                                                  : "guaranteed_state.baseline.delete";
}

/// The failure kinds that are the server's fault or an unconfirmed outcome (-32603); every other
/// kind refuses the request (-32602).
int lifecycle_failure_code(const guardian_ops::BaselineFailure& f) {
    return f.retryable || is_internal_failure(f.kind) ? kInternalError : kInvalidParams;
}

/// Everything before the final answer of a deploy or a delete: gates, the arguments, the one write
/// path and the audit rows. The approval gate has already settled the ticket (see
/// mcp_baseline_lifecycle_gate.hpp); this handler re-checks what it can no longer trust: a deploy
/// carries the member digest the call was allowed to deploy and, when no ticket was consumed, must
/// still find the deploy observe-only (every member, and every dropped previous member, in audit
/// mode), both checked by the operation against the
/// members as it reads them at snapshot time.
Run run_baseline_lifecycle(const ToolCallContext& ctx, guardian_ops::BaselineLifecycleAction action) {
    const bool deploy = action == guardian_ops::BaselineLifecycleAction::Deploy;
    const char* const operation = deploy ? "Push" : "Delete";
    const std::string tool = deploy ? "deploy_guardian_baseline" : "delete_guardian_baseline";
    Run run;

    if (!tier_admits(ctx, operation))
        return run;
    if (!ctx.perm_fn(ctx.req, ctx.res, "GuaranteedState", operation))
        return run; // loud: the gate wrote its own 403

    if (ctx.deps == nullptr || !ctx.deps->guardian_baseline_lifecycle_fn ||
        !ctx.deps->guardian_baseline_read_fn || !ctx.deps->session_fn ||
        !ctx.deps->audit_as_session_fn) {
        answer_unwired(ctx, "service unavailable", "guardian baseline provider unwired; nothing changed",
                       {},
                       tool + ": lifecycle, read, session or session-bound audit closure unwired - "
                              "misconfigured call site; failing closed, nothing changed");
        return run;
    }
    auto session = ctx.deps->session_fn(ctx.req);
    if (!session || session->username.empty()) {
        spdlog::error("{}: the caller's session could not be resolved - failing closed, nothing "
                      "changed",
                      tool);
        const bool audited = ctx.audit("failure", "caller identity unresolved; nothing changed");
        // retry-hint-exempt: the caller's credential no longer resolves; resending as sent fails
        // identically
        answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, audited));
        return run;
    }
    DomainRows rows(ctx, std::move(*session), lifecycle_domain_action(action));

    LifecycleArgs la;
    std::string why;
    const auto parsed = parse_lifecycle_args(ctx.args, la, why);
    if (parsed != LifecycleParse::Ok) {
        // The audit detail is a fixed literal: the parse text can echo a caller's value.
        const bool row_ok = rows.write("denied", la.baseline_id,
                                       parsed == LifecycleParse::IfMatchInvalid ? "invalid if_match"
                                                                                : "invalid request body");
        const bool audited = ctx.audit("denied", "invalid arguments") && row_ok;
        answer(ctx, ctx.a4_error(kInvalidParams, why,
                                 std::string(parsed == LifecycleParse::IfMatchInvalid
                                                 ? kIfMatchRemediation
                                                 : kBaselineIdRemediation),
                                 -1, {}, audited)); // retry-hint-exempt: caller-input rejection
        return run;
    }

    auto input = la.input;
    if (ctx.approval_ticket_consumed) {
        // A ticketed call is held to the version of the Baseline the gate read, so a Baseline
        // changed after approval is refused as stale. A caller-sent if_match was checked against
        // that same read by the gate and is kept as sent.
        if (!ctx.approval_baseline_updated_at) {
            spdlog::error("{}: no approved Baseline version reached the handler - failing closed, "
                          "nothing changed",
                          tool);
            const bool row_ok = rows.write("failure", la.baseline_id, "approved version missing");
            const bool audited =
                ctx.audit("failure", "approved version missing; nothing changed") && row_ok;
            // retry-hint-exempt: a call that bypassed the approval gate; resending as sent fails
            // identically
            answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, audited));
            return run;
        }
        if (!input.expected_updated_at)
            input.expected_updated_at = *ctx.approval_baseline_updated_at;
    }
    if (!deploy && !ctx.approval_ticket_consumed &&
        requires_approval_for_tool(ctx.tier, tool, "GuaranteedState", operation)) {
        // The tier needs a ticket for a delete, and none was consumed: the call reached the
        // handler without passing the approval gate. Fail closed rather than delete.
        spdlog::error("{}: no approval ticket reached the handler for a ticketed delete - failing "
                      "closed, nothing changed",
                      tool);
        const bool row_ok = rows.write("failure", la.baseline_id, "approval missing");
        const bool audited = ctx.audit("failure", "approval missing; nothing changed") && row_ok;
        // retry-hint-exempt: a call that bypassed the approval gate; resending as sent fails
        // identically
        answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, audited));
        return run;
    }
    if (deploy) {
        if (ctx.approval_effect_digest.empty()) {
            // Only a call that bypassed the approval gate reaches here with no digest: fail closed
            // rather than deploy members nobody saw.
            spdlog::error("{}: no approved member digest reached the handler - failing closed, "
                          "nothing changed",
                          tool);
            const bool row_ok = rows.write("failure", la.baseline_id, "member digest missing");
            const bool audited = ctx.audit("failure", "member digest missing; nothing changed") && row_ok;
            // retry-hint-exempt: a call that bypassed the approval gate; resending as sent fails
            // identically
            answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, audited));
            return run;
        }
        // A ticket covers exactly the members it was approved for; a waived call has no approval to
        // match and is held to the observe-only condition instead.
        if (ctx.approval_ticket_consumed)
            input.expected_member_digest = ctx.approval_effect_digest;
        input.require_observe_only = !ctx.approval_ticket_consumed;
    }

    // The ticket a call spent is named in its rows, so an auditor ties the write to the approval
    // that allowed it. The id is the caller's text, so it passes through `log_token`.
    std::string approval_label;
    if (ctx.approval_ticket_consumed) {
        const auto it = ctx.args.find("approval_id");
        approval_label = " approval=" + ::yuzu::log_token(
                                            it != ctx.args.end() && it->is_string()
                                                ? it->get<std::string>()
                                                : std::string("unknown"));
    } else if (deploy) {
        approval_label = " approval=waived_observe_only";
    }
    std::string summary = guardian_ops::baseline_lifecycle_request_summary(input);
    if (summary.empty())
        summary = "no preconditions";
    summary += approval_label;
    // Set by the attempt hook when it ends the request itself (authority lost after the row).
    bool authority_lost = false;
    const auto result = ctx.deps->guardian_baseline_lifecycle_fn(
        action, la.baseline_id, input, rows.username(),
        [&ctx, &rows, &la, &summary, &authority_lost, operation]() {
            if (!rows.write("attempted", la.baseline_id, summary))
                return false;
            authority_lost = !authority_still_held(ctx, rows, la.baseline_id, operation);
            return !authority_lost;
        });

    if (authority_lost)
        return run; // authority_still_held wrote the closing rows and the answer
    if (result.status == guardian_ops::BaselineOpStatus::AuditRefused) {
        run.phase = Run::Phase::AttemptRefused;
        run.audited = ctx.audit("failure", "attempted audit row refused; nothing changed");
        return run;
    }
    if (auto failure = guardian_ops::baseline_lifecycle_failure(guardian_ops::BaselineSurface::Mcp,
                                                                action, la.baseline_id, result)) {
        if (failure->kind == guardian_ops::BaselineFailureKind::StoreFault ||
            failure->kind == guardian_ops::BaselineFailureKind::OutcomeUnconfirmed)
            spdlog::warn("{}: {} ({})", tool, guardian_ops::baseline_op_status_name(result.status),
                         ::yuzu::log_key_token(result.error));
        const bool row_ok = rows.write(failure->audit_result, failure->audit_target,
                                       failure->audit_detail);
        const bool generic_ok = ctx.audit(failure->audit_result, failure->audit_detail);
        run.phase = Run::Phase::Failed;
        run.audited = row_ok && generic_ok;
        run.failure = std::move(failure);
        return run;
    }

    run.result = result;
    run.baseline_id = la.baseline_id;
    const auto closing = deploy ? guardian_ops::baseline_deploy_audit(result, /*with_member_digest=*/true)
                                : guardian_ops::baseline_delete_audit(result, /*with_member_digest=*/true);
    const bool row_ok = rows.write(closing.result, la.baseline_id, closing.detail);
    if (deploy) {
        // The answer is the Baseline as stored now, carrying the token the deploy itself produced.
        auto view = ctx.deps->guardian_baseline_read_fn(la.baseline_id);
        if (!view || !*view) {
            spdlog::warn("{}: read-back after the deploy failed", tool);
            run.phase = Run::Phase::ReadBackFailed;
            const bool generic_ok = ctx.audit("failure", "read-back after the change failed");
            run.audited = row_ok && generic_ok;
            return run;
        }
        run.view = std::move(**view);
        guardian_ops::stamp_write_token(*run.view, result);
    }
    run.phase = Run::Phase::Done;
    const bool generic_ok = ctx.audit(
        "success", "baseline_id=" + la.baseline_id +
                       approval_label);
    run.audited = row_ok && generic_ok;
    return run;
}

nlohmann::ordered_json fan_out_json(guardian_ops::BaselineLifecycleAction action, const Run& run) {
    const auto fan = guardian_ops::baseline_fan_out(action, run.result);
    nlohmann::ordered_json out;
    out["fan_out"] = std::string(fan.token);
    out["agents"] = fan.agents ? nlohmann::ordered_json(*fan.agents) : nlohmann::ordered_json(nullptr);
    return out;
}

constexpr std::string_view kLifecycleReadBackRemediation =
    "read the Baseline with get_guardian_baseline; the deploy is applied, and a repeat after that "
    "read is safe (it deploys the current members again), but a repeat that needs an approval "
    "needs a new one first, because any approval this call carried is spent. The fault that "
    "blocked the read may also have stopped the policy generation being raised: until it is "
    "raised, agents that were offline are not told. See When a deploy or delete does not finish "
    "in the Guaranteed State manual.";

// ── deploy_guardian_baseline ──────────────────────────────────────────────────────────────
void handle_deploy_guardian_baseline(const ToolCallContext& ctx) {
    using Phase = Run::Phase;
    if (deny_fleet_wide_service_scoped(ctx))
        return;
    const auto run = run_baseline_lifecycle(ctx, guardian_ops::BaselineLifecycleAction::Deploy);
    switch (run.phase) {
    case Phase::Answered:
        return;
    case Phase::AttemptRefused:
        answer(ctx, ctx.a4_error(kInternalError, kAttemptRefusedMessage, "retry shortly",
                                 /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs), {},
                                 run.audited));
        return;
    case Phase::ReadBackFailed:
        // retry-hint-exempt: the deploy is applied, so the caller reads the Baseline first
        answer(ctx, ctx.a4_error(kInternalError,
                                 "the Baseline was deployed (baseline_id " + run.baseline_id +
                                     ") but could not be read back",
                                 std::string(kLifecycleReadBackRemediation), -1, {}, run.audited));
        return;
    case Phase::Failed: {
        const auto& f = *run.failure;
        if (f.retryable) {
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs),
                                     {}, run.audited));
        } else if (lifecycle_failure_code(f) == kInternalError) {
            // retry-hint-exempt: the acting principal no longer resolves, a refused write or an
            // unconfirmed outcome (the write may have committed and a ticket is spent, so the
            // caller reads the Baseline first)
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     -1, {}, run.audited));
        } else {
            // retry-hint-exempt: no such Baseline, a missing acknowledgement, a stale if_match, or
            // members that changed since the approval; resending fails identically
            answer(ctx, ctx.a4_error(kInvalidParams, f.message, f.remediation, -1, {},
                                     run.audited));
        }
        return;
    }
    case Phase::Done: {
        auto out = guardian_ops::baseline_view_json(*run.view);
        nlohmann::ordered_json block = fan_out_json(guardian_ops::BaselineLifecycleAction::Deploy, run);
        block["was_deployed"] = run.result.was_deployed;
        block["member_count"] = run.result.member_count;
        block["generation_bump"] = run.result.generation_bump_failed ? "failed" : "applied";
        out["deploy"] = std::move(block);
        if (!run.audited)
            out["audit_persisted"] = false;
        answer(ctx, success_response(ctx.id, ctx.tool_result(dump_replace(out), kDeployOutputSchema)));
        return;
    }
    }
}

// ── delete_guardian_baseline ──────────────────────────────────────────────────────────────
void handle_delete_guardian_baseline(const ToolCallContext& ctx) {
    using Phase = Run::Phase;
    if (deny_fleet_wide_service_scoped(ctx))
        return;
    const auto run = run_baseline_lifecycle(ctx, guardian_ops::BaselineLifecycleAction::Delete);
    switch (run.phase) {
    case Phase::Answered:
        return;
    case Phase::AttemptRefused:
        answer(ctx, ctx.a4_error(kInternalError, kAttemptRefusedMessage, "retry shortly",
                                 /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs), {},
                                 run.audited));
        return;
    case Phase::ReadBackFailed: // a delete reads nothing back
        // retry-hint-exempt: unreachable for a delete
        answer(ctx, ctx.a4_error(kInternalError, "service unavailable", {}, -1, {}, run.audited));
        return;
    case Phase::Failed: {
        const auto& f = *run.failure;
        if (f.retryable) {
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     /*retry_after_ms=*/static_cast<long>(kMcpStoreFaultRetryMs),
                                     {}, run.audited));
        } else if (lifecycle_failure_code(f) == kInternalError) {
            // retry-hint-exempt: the acting principal no longer resolves, a refused write or an
            // unconfirmed outcome (the write may have committed and a ticket is spent, so the
            // caller reads the Baseline first)
            answer(ctx, ctx.a4_error(kInternalError, f.message, f.remediation,
                                     -1, {}, run.audited));
        } else {
            // retry-hint-exempt: no such Baseline, a missing acknowledgement or a stale if_match;
            // resending fails identically
            answer(ctx, ctx.a4_error(kInvalidParams, f.message, f.remediation, -1, {},
                                     run.audited));
        }
        return;
    }
    case Phase::Done: {
        nlohmann::ordered_json out;
        out["baseline_id"] = run.baseline_id;
        out["name"] = run.result.name;
        out["was_deployed"] = run.result.was_deployed;
        const auto fan = fan_out_json(guardian_ops::BaselineLifecycleAction::Delete, run);
        out["fan_out"] = fan["fan_out"];
        out["agents"] = fan["agents"];
        if (run.result.was_deployed)
            out["generation_bump"] = run.result.generation_bump_failed ? "failed" : "applied";
        if (!run.audited)
            out["audit_persisted"] = false;
        answer(ctx, success_response(ctx.id, ctx.tool_result(dump_replace(out), kDeleteOutputSchema)));
        return;
    }
    }
}

// Positional initialisation only (no designated initialisers): the lexical CI gates
// (check-api-parity.py, check-mcp-retry-hints.py) read this slice.
constexpr ToolRecord kToolRecords[] = {
    {"create_guardian_baseline",
     "Create a draft Guardian Baseline: a named set of Guards (rules) that can later be deployed "
     "to the whole fleet as one unit. Creating a Baseline changes nothing on any device: only a "
     "deploy makes agents enforce a Baseline (deploy_guardian_baseline). The answer is the Baseline as stored: baseline_id, name, description, "
     "lifecycle (draft), member_rule_ids, members_changed_since_deploy and redeploy_required "
     "(both false for a draft). name is required: leading and trailing spaces are removed and "
     "the trimmed name is the one stored, which must be 1 to 200 bytes of valid UTF-8 with no "
     "ASCII control character (a byte below 0x20 or 0x7f), not made only of spaces, and not used "
     "by another Baseline (two names that differ only in surrounding spaces are the same name). "
     "description is optional, at most 2048 bytes, with no NUL byte. "
     "member_rule_ids is optional, at most 500 rule ids of 1 to 256 characters from A-Z, a-z, "
     "0-9, '.', '_' and '-', each naming an existing Guard (create_guardian_rule makes Guards); "
     "duplicates collapse. Every length here is in bytes, not characters. NOT idempotent: each "
     "success mints a new baseline_id, and a repeat with the same name is refused as a name "
     "conflict, so after a lost response call list_guardian_baselines to see whether the "
     "Baseline exists before calling again. Fleet-wide configuration: requires GuaranteedState:"
     "Write held outright (a management-group-scoped grant alone does not pass) at the "
     "supervised MCP tier, and is denied outright to a service-scoped API token. "
     "Approval-gated: the first call returns an approval_id (-32006) and changes nothing; once an administrator approves it, repeat the identical call with that approval_id. "
     "REST's twin applies an MFA step-up check; MCP applies none. Errors: -32602 (not "
     "retryable) for an unknown argument, a value outside its bound, member rule ids that name no "
     "Guard (the message lists the first ten) or a name another Baseline uses; -32603 with "
     "retry_after_ms for an unavailable Baseline or Guard store and for an audit store that "
     "refused the attempted row (nothing was changed); -32603 without retry_after_ms for a "
     "create whose outcome is not confirmed (the message says so: list the Baselines with "
     "list_guardian_baselines and look for the name before repeating) and for a change that was "
     "applied but could not be read back (read it with get_guardian_baseline before changing it "
     "again). A create is one transaction: the Baseline and its members are stored together or "
     "not at all, except in the unconfirmed case. audit_persisted:false appears only when an audit "
     "row failed to "
     "persist: on a success the change stands and a row after it is missing; on an error answer "
     "the row recording that refusal was not stored. Audited as guaranteed_state.baseline.create "
     "(an attempted row first: if it cannot be written nothing is created), plus the generic "
     "mcp.create_guardian_baseline row. Mirrors POST /api/v1/guaranteed-state/baselines.",
     R"j({"type":"object","properties":{)j"
     R"j("approval_id":{"type":"string","maxLength":128,"description":"SUPERVISED tier: the approval ticket id from a prior approval_required (-32006) response, supplied after an admin approves it. Re-send exactly the same other arguments as the call that minted it."},)j"
     R"j("name":{"type":"string","minLength":1,"maxLength":200,"description":"Unique Baseline name. Leading and trailing spaces are removed and the trimmed name is stored; it is at most 200 bytes after trimming (not characters; a JSON Schema validator counts code points, the server counts bytes), valid UTF-8, no ASCII control characters, not only spaces. The value as sent, spaces included, is at most 200 characters"},)j"
     R"j("description":{"type":"string","maxLength":2048,"description":"Free text; at most 2048 bytes (not characters)"},)j"
     R"j("member_rule_ids":{"type":"array","maxItems":500,"items":{"type":"string","minLength":1,"maxLength":256,"pattern":"^[A-Za-z0-9._-]{1,256}$"},"description":"Rule ids of existing Guards (list_guardian_rules); duplicates collapse. Omitted means no members"})j"
     R"j(},"required":["name"],"additionalProperties":false})j",
     kOutputSchema, "GuaranteedState", "Write", ServiceScopeClass::denied, ToolEffect::Additive,
     false, "Create a Guardian Baseline", &handle_create_guardian_baseline},

    {"update_guardian_baseline",
     "Update a Guardian Baseline's name, description and members. At least one of name, "
     "description and member_rule_ids must be given besides baseline_id. This edits the stored "
     "Baseline only and never changes what agents enforce: a deployed Baseline keeps the "
     "membership snapshot taken at its last deploy until it is deployed again (deploy_guardian_baseline), and "
     "the answer's redeploy_required says when the live members have drifted from that snapshot. An ABSENT member_rule_ids leaves the members as "
     "they are; a PRESENT one replaces the whole member set (an empty array clears it), so send "
     "the full list you want. An absent name or description is kept. Each member rule id must name "
     "an existing Guard (unknown ids are refused; the message lists the first ten); duplicates "
     "collapse. A name has its leading and trailing spaces removed and the trimmed name is the one "
     "stored: it must be 1 to 200 bytes of valid UTF-8 with no ASCII control character (a byte "
     "below 0x20 or 0x7f), not made only of spaces, and not used by another Baseline; description "
     "is at most 2048 bytes with no NUL byte; member_rule_ids holds at most 500 ids of 1 to 256 characters from "
     "A-Z, a-z, "
     "0-9, '.', '_' and '-'. Every length here is in bytes, not characters. The answer is the "
     "Baseline as stored after the change: baseline_id, name, description, lifecycle, "
     "member_rule_ids, members_changed_since_deploy and redeploy_required. Destructive to the "
     "stored name, description and member set it replaces, and NOT idempotent: every "
     "successful call advances updated_at, so a repeat of the same call stores the same "
     "Baseline but moves the version token, and a repeat that carries the old if_match is "
     "refused as stale. Do not retry blindly after a lost answer: read the Baseline first. "
     "if_match is the updated_at that get_guardian_baseline or an earlier answer returned. It is "
     "REQUIRED whenever member_rule_ids is sent (an empty array too): without it the call is "
     "-32602 and nothing is changed, because replacing the whole member list must say which "
     "version of the Baseline it was built from. It is optional for an update of name or "
     "description only (then, when omitted, the update applies whatever the Baseline holds now: "
     "last write wins). When given, the update is applied only if the Baseline still carries it "
     "(checked atomically with the first write), otherwise -32602 and nothing is changed: read "
     "the Baseline again and repeat with its current updated_at. A repeat after a lost response "
     "reads as stale because the first call may have applied: read the Baseline first. "
     "Fleet-wide configuration: "
     "requires GuaranteedState:Write held outright (a management-group-scoped grant alone does "
     "not pass) at the supervised MCP tier, and is denied outright to a service-scoped API token."
     " Approval-gated: the first call returns an approval_id (-32006) and changes nothing; once an administrator approves it, repeat the identical call with that approval_id. REST's twin applies an MFA step-up check; MCP applies none. Errors: "
     "-32602 (not retryable) for a baseline_id that is not 12 lower-case hex characters, an "
     "unknown argument, nothing to update, a value outside its bound, a malformed, stale or "
     "missing if_match (missing matters only when member_rule_ids is sent), member rule ids that "
     "name no Guard, no such Baseline, or a name another Baseline "
     "uses; -32603 with retry_after_ms for "
     "an unavailable Baseline or Guard store and for an audit store that refused the attempted "
     "row (nothing was changed); -32603 without retry_after_ms for a change that was applied but "
     "could not be read back (read it with get_guardian_baseline before changing it again), and "
     "for an update whose outcome is not confirmed (the message says so: read the Baseline before "
     "repeating). An update is one transaction: it applies whole or not at all, except in that "
     "unconfirmed case. audit_persisted:false appears only when an audit "
     "row failed to persist: on a success the change stands and a row after it is missing; on an "
     "error answer the row recording that refusal was not stored. Audited as "
     "guaranteed_state.baseline.update (an attempted row first: if it cannot be written nothing "
     "is changed), plus the generic mcp.update_guardian_baseline row. Mirrors PUT "
     "/api/v1/guaranteed-state/baselines/{baseline_id}.",
     R"j({"type":"object","properties":{)j"
     R"j("approval_id":{"type":"string","maxLength":128,"description":"SUPERVISED tier: the approval ticket id from a prior approval_required (-32006) response, supplied after an admin approves it. Re-send exactly the same other arguments as the call that minted it."},)j"
     R"j("baseline_id":{"type":"string","pattern":"^[0-9a-f]{12}$","minLength":12,"maxLength":12,"description":"The Baseline to update (create_guardian_baseline or list_guardian_baselines returns it): 12 lower-case hex characters"},)j"
     R"j("if_match":{"type":"string","maxLength":24,"description":"The updated_at that get_guardian_baseline (or an earlier create or update answer) returned, as digits. Required when member_rule_ids is sent; optional otherwise. The update is applied only if the Baseline still carries it; a stale value is refused and nothing is changed. When omitted (a name or description update) the update applies whatever the Baseline holds now"},)j"
     R"j("name":{"type":"string","minLength":1,"maxLength":200,"description":"New unique name. Leading and trailing spaces are removed and the trimmed name is stored; it is at most 200 bytes after trimming (not characters; a JSON Schema validator counts code points, the server counts bytes), valid UTF-8, no ASCII control characters, not only spaces. The value as sent, spaces included, is at most 200 characters. Omit to keep the name"},)j"
     R"j("description":{"type":"string","maxLength":2048,"description":"New description; at most 2048 bytes (not characters). Omit to keep it"},)j"
     R"j("member_rule_ids":{"type":"array","maxItems":500,"items":{"type":"string","minLength":1,"maxLength":256,"pattern":"^[A-Za-z0-9._-]{1,256}$"},"description":"The FULL member set to store, replacing the current one (an empty array clears it); rule ids of existing Guards. Requires if_match. Omit to keep the members"})j"
     R"j(},"required":["baseline_id"],"additionalProperties":false})j",
     kOutputSchema, "GuaranteedState", "Write", ServiceScopeClass::denied, ToolEffect::Destructive,
     false, "Update a Guardian Baseline", &handle_update_guardian_baseline},

    {"deploy_guardian_baseline",
     "Deploy a Guardian Baseline to the whole fleet: snapshot its member Guards as the "
     "set every agent enforces (an agent arms the enabled ones), mark the Baseline deployed, raise the policy generation and push "
     "the set to every connected agent. Use it after create_guardian_baseline or "
     "update_guardian_baseline; read the Baseline and its members first (get_guardian_baseline, "
     "list_guardian_rules), because a deploy replaces what the fleet enforces from this Baseline. "
     "A deployed Baseline keeps the membership snapshot taken at its last deploy: editing the "
     "Baseline's members afterwards changes nothing on a device until it is deployed again, and the answer's "
     "lifecycle says deployed. To stop enforcing a Baseline use delete_guardian_baseline. "
     "baseline_id is required. if_match is optional: the updated_at that get_guardian_baseline or an "
     "earlier answer returned, as digits; when given the deploy is applied only if the Baseline "
     "still carries it, otherwise -32602 and nothing is deployed. When omitted the deploy compares "
     "the version of the Baseline it read itself, so a change made after that read is still "
     "refused. The version token covers the Baseline row (its name, description and member "
     "list); editing, enabling, disabling or deleting a Guard does not move it, and the approval "
     "below is what covers a Guard's mode and definition. acknowledge_empty_rule_set is required (true) when the Baseline has no "
     "enabled member an agent can arm, an empty member list included: the deploy then makes agents "
     "enforce nothing from this Baseline, and without the acknowledgement the call is -32602 and "
     "nothing is deployed. Approval: a deploy needs an approval ticket (approval_id) UNLESS it is "
     "observe-only: every member Guard, enabled or not, is in audit mode (a disabled Guard in "
     "another mode can be enabled later, so it needs approval) and, when the Baseline is already "
     "deployed, every member of the previously deployed snapshot that this deploy drops is in "
     "audit mode too (a Guard that no longer exists, or a snapshot that cannot be read, needs "
     "approval). This is decided per call from the members as they read now: a Baseline with no "
     "member is vacuously observe-only, so only the acknowledgement applies. Otherwise the first "
     "call answers approval required (-32006) with an approval_id; a second administrator "
     "approves it, then repeat the SAME call with approval_id. The ticket is bound to the "
     "Baseline, every member rule id (enabled or not) with its enabled flag, enforcement mode, "
     "version and definition (spec, source, scope expression and OS target), and for a redeploy "
     "the dropped previous members, as read when it was requested (shown to the approver as "
     "member_state_sha256 with the enforcing, observing and dropped_enforcing counts), so it covers "
     "exactly that member state and content: the approval is point-in-time. If a member was "
     "added, removed, enabled, disabled, moved between modes or had its definition edited since, "
     "or a dropped previous member changed, the repeated call no longer matches the ticket (the "
     "ticket is untouched: call without approval_id for a new one), and a deploy that finds the "
     "members changed between the check and the snapshot is refused -32602 and the ticket stays "
     "spent. A call the approval gate refuses for a missing acknowledgement, a stale if_match, "
     "no such Baseline or a degraded read mints and spends no ticket; a call that carried an "
     "approval_id and whose read in the operation then faults may have spent it, so its retry "
     "needs a new approval. The answer is the Baseline as stored "
     "after the deploy (baseline_id, name, description, lifecycle, updated_at, member_rule_ids, "
     "members_changed_since_deploy, redeploy_required) plus deploy: was_deployed (true for a "
     "redeploy), member_count, fan_out, the fleet push outcome, and generation_bump (applied or "
     "failed, whether the policy generation was raised): fan_out is dispatched (agents = how many "
     "agents it reached), not_dispatched (no push ran or it failed, or the generation was not "
     "raised: the Baseline is deployed, and agents converge only once the policy generation was "
     "raised; see Restoring the policy generation) or deferred (a store read degraded; agents "
     "converge only once the policy generation was raised; see Restoring the policy generation). "
     "A deploy whose push did not run is still a successful deploy. NOT idempotent: a "
     "repeat deploys the same members again, raises the policy generation again and pushes again, "
     "and moves updated_at, so after a lost answer read the Baseline (get_guardian_baseline) "
     "before calling again; a repeat that carries the old if_match is refused as stale. Fleet-wide "
     "configuration: requires GuaranteedState:Push held outright (a management-group-scoped grant "
     "alone does not pass) at the supervised MCP tier, and is denied outright to a service-scoped "
     "API token. REST's twin POST /api/v1/guaranteed-state/baselines/{baseline_id}/deploy takes no "
     "ticket, refuses an MCP-tier credential and applies an MFA step-up check; MCP applies none. "
     "Errors: -32602 (not retryable) for an unknown argument, a baseline_id that is not 12 "
     "lower-case hex characters, no such Baseline, a malformed or stale if_match, a missing "
     "acknowledgement, or members or member Guards that changed since the approval; -32006 approval required; "
     "-32603 with retry_after_ms for an audit store that refused the attempted row (nothing was "
     "deployed); -32603 with retry_after_ms for an unavailable Baseline or Guard store (nothing was "
     "changed); -32603 without retry_after_ms for a write whose outcome is not confirmed (read "
     "the Baseline with get_guardian_baseline before repeating; a ticketed call has spent its "
     "approval, so request a new one), and for a "
     "deploy that was applied but could not be read back (read it with get_guardian_baseline; a "
     "repeat after that read is safe). A deploy is one write: the snapshot, the lifecycle and the "
     "version token change together or not at all. audit_persisted:false appears only when an audit "
     "row failed to persist: on a success the deploy stands and a row after it is missing; on an "
     "error answer the row recording that refusal was not stored. Audited as "
     "guaranteed_state.baseline.deploy (an attempted row first: if it cannot be written nothing is "
     "deployed), plus the generic mcp.deploy_guardian_baseline row.",
     R"j({"type":"object","properties":{)j"
     R"j("baseline_id":{"type":"string","pattern":"^[0-9a-f]{12}$","minLength":12,"maxLength":12,"description":"The Baseline to deploy (create_guardian_baseline or list_guardian_baselines returns it): 12 lower-case hex characters"},)j"
     R"j("if_match":{"type":"string","maxLength":24,"description":"The updated_at that get_guardian_baseline (or an earlier answer) returned, as digits. Optional: the deploy is applied only if the Baseline still carries it; a stale value is refused and nothing is deployed. When omitted the deploy compares the version of the Baseline it read itself. A Guard edit does not move it"},)j"
     R"j("acknowledge_empty_rule_set":{"type":"boolean","description":"Set true to deploy a Baseline that has no enabled member an agent can arm (an empty member list included), which makes agents enforce nothing from it. Required in that case; ignored otherwise"},)j"
     R"j("approval_id":{"type":"string","maxLength":128,"description":"Approval ticket id from a prior approval-required answer; repeat the same call with it once a second administrator has approved. Not needed when every member Guard, enabled or not, is in audit mode and, for a redeploy, so is every previously deployed member the deploy drops"})j"
     R"j(},"required":["baseline_id"],"additionalProperties":false})j",
     kDeployOutputSchema, "GuaranteedState", "Push", ServiceScopeClass::denied,
     ToolEffect::Destructive, false, "Deploy a Guardian Baseline", &handle_deploy_guardian_baseline},

    {"delete_guardian_baseline",
     "Delete a Guardian Baseline. A draft is removed and nothing changes on any device. A DEPLOYED "
     "Baseline is removed, the policy generation is raised and a full push goes to every connected "
     "agent: Guards that only this Baseline delivered stop being enforced once the fleet converges "
     "(Guards themselves are not deleted, and other deployed Baselines keep delivering theirs). "
     "Irreversible: a deleted Baseline cannot be restored, only created again under a new "
     "baseline_id. Use update_guardian_baseline to change a Baseline instead; use "
     "get_guardian_baseline to see its lifecycle (draft or deployed) and updated_at first. "
     "baseline_id is required. acknowledge_empty_rule_set is required (true) when the Baseline is "
     "deployed, and is not needed for a draft: without it a delete of a deployed Baseline is "
     "-32602 and nothing is deleted (the field name is shared with deploy_guardian_baseline; here "
     "it acknowledges that the Guards this Baseline delivers stop being enforced). if_match is "
     "optional: the updated_at that get_guardian_baseline returned, as digits; when given the "
     "delete is applied only if the Baseline still carries it, otherwise -32602 and nothing is "
     "deleted; when omitted the delete compares the version of the Baseline it read itself, so a "
     "change made after that read is still refused. A Guard edit does not move the token. "
     "Approval: a delete needs an approval ticket (approval_id) at the supervised tier. The first "
     "call answers approval required (-32006) with an approval_id; a second administrator "
     "approves it, then repeat the SAME call with approval_id. The ticket is bound to the Baseline "
     "as read when it was requested: its id, name, lifecycle (draft or deployed), updated_at and a "
     "digest of its deployed snapshot, so an approval given for a draft does not delete the "
     "Baseline once it is deployed or edited (call without approval_id for a new one). A call "
     "refused by the approval gate for a missing acknowledgement, a stale if_match or no such "
     "Baseline mints and spends no ticket; a call that carried an approval_id and whose read in "
     "the operation then faults may have spent it, so its retry needs a new approval. The "
     "answer is baseline_id, name, was_deployed and fan_out, the fleet push outcome after a delete "
     "of a deployed Baseline: dispatched (agents = how many agents it reached), not_dispatched (no "
     "push ran or it failed, or the policy generation was not raised; the Baseline is deleted, and "
     "agents converge only once the policy generation was raised; see Restoring the policy "
     "generation), deferred (a store read degraded; agents converge only once the policy "
     "generation was raised; see Restoring the policy generation) or not_applicable (a draft: "
     "nothing to converge); a deployed Baseline's answer also carries generation_bump (applied or "
     "failed). Idempotent in effect but not in answer: after a successful delete a "
     "repeat answers -32602 no such Baseline, so after a lost answer call get_guardian_baseline or "
     "list_guardian_baselines to see whether it is gone. Fleet-wide configuration: requires "
     "GuaranteedState:Delete held outright (a management-group-scoped grant alone does not pass) at "
     "the supervised MCP tier, and is denied outright to a service-scoped API token. REST's twin "
     "DELETE /api/v1/guaranteed-state/baselines/{baseline_id} takes the acknowledgement as a query "
     "parameter, takes no ticket, refuses an MCP-tier credential and applies an MFA step-up check; "
     "MCP applies none. Errors: -32602 (not retryable) for an unknown argument, a baseline_id that "
     "is not 12 lower-case hex characters, no such Baseline, a malformed or stale if_match or a "
     "missing acknowledgement; -32006 approval required; -32603 with retry_after_ms for an "
     "audit store that refused the attempted row (nothing was deleted) and for an unavailable "
     "Baseline or Guard store (nothing was changed); -32603 without "
     "retry_after_ms for a write whose outcome is not "
     "confirmed (read the Baseline with get_guardian_baseline before repeating; a ticketed call has "
     "spent its approval, so request a new one). A delete is one write. audit_persisted:false appears only when an "
     "audit row failed to persist: on a success the delete stands and a row after it is missing; "
     "on an error answer the row recording that refusal was not stored. Audited as "
     "guaranteed_state.baseline.delete (an attempted row first: if it cannot be written nothing is "
     "deleted), plus the generic mcp.delete_guardian_baseline row.",
     R"j({"type":"object","properties":{)j"
     R"j("baseline_id":{"type":"string","pattern":"^[0-9a-f]{12}$","minLength":12,"maxLength":12,"description":"The Baseline to delete (list_guardian_baselines returns it): 12 lower-case hex characters"},)j"
     R"j("if_match":{"type":"string","maxLength":24,"description":"The updated_at that get_guardian_baseline returned, as digits. Optional: the delete is applied only if the Baseline still carries it; a stale value is refused and nothing is deleted. When omitted the delete compares the version of the Baseline it read itself. A Guard edit does not move it"},)j"
     R"j("acknowledge_empty_rule_set":{"type":"boolean","description":"Set true to delete a DEPLOYED Baseline, acknowledging that the Guards only this Baseline delivers stop being enforced once the fleet converges. Required for a deployed Baseline; ignored for a draft"},)j"
     R"j("approval_id":{"type":"string","maxLength":128,"description":"Approval ticket id from a prior approval-required answer; repeat the same call with it once a second administrator has approved"})j"
     R"j(},"required":["baseline_id"],"additionalProperties":false})j",
     kDeleteOutputSchema, "GuaranteedState", "Delete", ServiceScopeClass::denied,
     ToolEffect::Destructive, true, "Delete a Guardian Baseline", &handle_delete_guardian_baseline},
};

static_assert(records_well_formed(kToolRecords),
              "mcp_tools_guardian_baseline.cpp: a record is malformed (null field or handler, bad "
              "name, effect/operation mismatch) or two records share a name; see record_defect()");

} // namespace

BaselineGateVerdict evaluate_baseline_lifecycle_gate(std::string_view tool, const nlohmann::json& args,
                                                     const httplib::Request& req,
                                                     const ToolDeps& deps) {
    using Verdict = BaselineGateVerdict;
    Verdict v;
    if (!is_baseline_lifecycle_tool(tool))
        return v;
    const bool deploy = tool == "deploy_guardian_baseline";
    const auto action = deploy ? guardian_ops::BaselineLifecycleAction::Deploy
                               : guardian_ops::BaselineLifecycleAction::Delete;
    v.kind = Verdict::Kind::Passthrough;

    LifecycleArgs la;
    std::string why;
    const auto parsed = parse_lifecycle_args(args, la, why);
    if (parsed == LifecycleParse::Malformed)
        return v; // the schema check ahead of a ticket (or the handler) refuses it

    const auto refuse = [&v](int code, std::string message, std::string remediation, long retry_ms,
                             std::string audit_result, std::string audit_detail) {
        v.kind = Verdict::Kind::Refuse;
        v.code = code;
        v.message = std::move(message);
        v.remediation = std::move(remediation);
        v.retry_after_ms = retry_ms;
        v.audit_result = std::move(audit_result);
        v.audit_detail = std::move(audit_detail);
    };
    if (!deps.guardian_baseline_precheck_fn || !deps.session_fn || !deps.audit_as_session_fn) {
        spdlog::error("{}: precheck, session or session-bound audit closure unwired - misconfigured "
                      "call site; failing closed, nothing changed",
                      tool);
        refuse(kInternalError, "service unavailable", {}, -1, "failure",
               "guardian baseline provider unwired; nothing changed");
        return v;
    }
    auto session = deps.session_fn(req);
    if (!session || session->username.empty()) {
        spdlog::error("{}: the caller's session could not be resolved - failing closed, nothing "
                      "changed",
                      tool);
        refuse(kInternalError, "service unavailable", {}, -1, "failure",
               "caller identity unresolved; nothing changed");
        return v;
    }
    DomainRows rows(req, deps, std::move(*session), lifecycle_domain_action(action));

    if (parsed == LifecycleParse::IfMatchInvalid) {
        refuse(kInvalidParams, why, std::string(kIfMatchRemediation), -1, "denied", "invalid arguments");
        v.domain_row_persisted = rows.write("denied", la.baseline_id, "invalid if_match");
        return v;
    }

    const auto pre = deps.guardian_baseline_precheck_fn(action, la.baseline_id, la.input);
    if (!pre) {
        auto failure = guardian_ops::baseline_lifecycle_failure(guardian_ops::BaselineSurface::Mcp,
                                                                action, la.baseline_id, pre.error());
        if (!failure) {
            // Ok or AuditRefused from a precheck cannot happen; refuse rather than guess.
            refuse(kInternalError, "service unavailable", {}, -1, "failure",
                   "precheck returned no refusal text; nothing changed");
            return v;
        }
        if (failure->kind == guardian_ops::BaselineFailureKind::StoreFault ||
            failure->kind == guardian_ops::BaselineFailureKind::OutcomeUnconfirmed)
            spdlog::warn("{}: {} ({})", tool, guardian_ops::baseline_op_status_name(pre.error().status),
                         ::yuzu::log_key_token(pre.error().error));
        // The precheck runs before an approval is looked up or minted, so a read fault here spent
        // nothing: say so, where the shared text can only say an approval may have been spent.
        if (failure->kind == guardian_ops::BaselineFailureKind::StoreFault && failure->retryable) {
            failure->message =
                "Guardian Baseline store unavailable; nothing was changed and no approval was spent";
            failure->remediation = "retry shortly";
        }
        refuse(lifecycle_failure_code(*failure), failure->message, failure->remediation,
               failure->retryable ? static_cast<long>(kMcpStoreFaultRetryMs) : -1,
               failure->audit_result, failure->audit_detail);
        v.domain_row_persisted =
            rows.write(failure->audit_result, failure->audit_target, failure->audit_detail);
        return v;
    }

    v.kind = Verdict::Kind::Bind;
    v.updated_at = pre->updated_at;
    if (!deploy) {
        // A delete is ticketed by the generic Delete rule and carries no member digest, but its
        // ticket is bound to the Baseline it was approved for: the id, name, lifecycle, version
        // token and a digest of the deployed snapshot (that of the empty string for a draft), so
        // an approval for a draft is void once the Baseline is deployed or edited, and the
        // approver sees whether it is live. The caller's `if_match`, when sent, is bound by the
        // call's arguments that follow this prefix; `updated_at` here is the version the gate
        // read, and the two agree whenever the call passed the precheck.
        if (pre->deployed_snapshot_sha256.empty()) {
            refuse(kInternalError, "the Baseline's state could not be read; nothing was changed",
                   "retry shortly", static_cast<long>(kMcpStoreFaultRetryMs), "failure",
                   "baseline state digest unavailable");
            v.domain_row_persisted =
                rows.write("failure", la.baseline_id, "baseline state digest unavailable");
            return v;
        }
        // The name is stored text, so it comes last and passes through `log_token`: a space,
        // `=`, `,` or control byte in it becomes `_`, so no name can spell a field of this line.
        v.canon_prefix = "baseline=" + la.baseline_id +
                         " lifecycle=" + (pre->was_deployed ? "deployed" : "draft") +
                         " updated_at=" + std::to_string(pre->updated_at) +
                         " snapshot_sha256=" + pre->deployed_snapshot_sha256 +
                         " name=" + ::yuzu::log_token(pre->name) + "\n";
        return v;
    }
    const auto& probe = pre->probe;
    if (probe.member_state_sha256.empty()) {
        // No digest means an approval cannot be bound to the members and a waiver cannot be proven.
        refuse(kInternalError, "the Baseline's member state could not be read; nothing was changed",
               "retry shortly", static_cast<long>(kMcpStoreFaultRetryMs), "failure",
               "member digest unavailable");
        v.domain_row_persisted = rows.write("failure", la.baseline_id, "member digest unavailable");
        return v;
    }
    v.digest = probe.member_state_sha256;
    if (probe.observe_only) {
        v.kind = Verdict::Kind::Waive;
        return v;
    }
    v.canon_prefix = "baseline=" + la.baseline_id + " member_state_sha256=" + probe.member_state_sha256 +
                     " enforcing=" + std::to_string(probe.enforcing_members) +
                     " observing=" + std::to_string(probe.observing_members) +
                     " dropped_enforcing=" + std::to_string(probe.dropped_unaudited) +
                     (probe.previous_snapshot_unreadable ? " previous_snapshot=unreadable" : "") +
                     " binds=member_state_and_content\n";
    return v;
}

std::span<const ToolRecord> guardian_baseline_tool_records() {
    return kToolRecords;
}

} // namespace yuzu::server::mcp
