// Registry-resident Guardian Baseline write tools (see mcp_tool_registry.hpp): the MCP twins of
// POST /api/v1/guaranteed-state/baselines and PUT /api/v1/guaranteed-state/baselines/{baseline_id}.
// Two tools, `create_guardian_baseline` and `update_guardian_baseline`.
//
// ONE write path. Both tools call ToolDeps::guardian_baseline_write_fn, a pure forward of
// guardian::create_baseline / update_baseline (guardian_baseline_ops.hpp): the same functions the
// REST twin and the dashboard form call, so there is no second member-id check, no second
// uniqueness rule and no second store sequence. The refusal text, the closing audit rows and the
// view the tools answer with come from the same shared functions the REST twin uses
// (baseline_failure, baseline_success_detail, baseline_view_json, parse_baseline_write).
//
// Posture, which differs from REST in the places named here:
//   * Both tools are supervised-tier only: GuaranteedState:Write is not an operator-tier
//     operation (tier_allows). The record declares GuaranteedState:Write with
//     ServiceScopeClass::denied, so the central gate refuses a service-scoped token before the
//     handler runs; the handler repeats the tier check and then asks ctx.perm_fn (the loud pair
//     tier_allows + perm_fn, never probe_permission).
//   * Both tools take an approval ticket at the supervised tier (requires_approval: every
//     non-read pair off the closed exempt lists). The generic gate consumes `approval_id`; the
//     handler removes it before parse_baseline_write. Neither applies the MFA step-up the REST
//     routes apply.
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
#include "mcp_jsonrpc.hpp"           // kInvalidParams, kInternalError, kTierDenied, success_response
#include "mcp_policy.hpp"            // tier_allows
#include "mcp_retry.hpp"             // kMcpStoreFaultRetryMs
#include "mcp_tool_deps.hpp"         // ToolDeps (provider closures)
#include "mcp_tool_helpers.hpp"      // answer, answer_unwired, dump_replace
#include "rest_audit.hpp"            // detail::try_persist_audit (the shared audit kernel)

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp>   // log_key_token (store text is never logged raw)
#include <yuzu/server/auth.hpp> // auth::Session, effective_role, role_to_string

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
bool tier_admits(const ToolCallContext& ctx) {
    if (tier_allows(ctx.tier, "GuaranteedState", "Write"))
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
        : ctx_(ctx), session_(std::move(session)), role_(auth::role_to_string(auth::effective_role(session_))),
          action_(std::move(action)),
          bound_([this](const httplib::Request& request, const std::string& verb,
                        const std::string& outcome, const std::string& type_name,
                        const std::string& target_id, const std::string& text) {
              return ctx_.deps->audit_as_session_fn(request, session_, role_, verb, outcome,
                                                    type_name, target_id, text);
          }) {}
    DomainRows(const DomainRows&) = delete;
    DomainRows& operator=(const DomainRows&) = delete;

    /// Write one row. A throwing writer is caught by the shared kernel and counts as dropped.
    bool write(const std::string& result, const std::string& target, const std::string& detail) {
        const bool ok = yuzu::server::detail::try_persist_audit(
            bound_, ctx_.req, action_, result, std::string(kTargetType), target, detail);
        if (!ok)
            persisted_ = false;
        return ok;
    }
    [[nodiscard]] bool persisted() const noexcept { return persisted_; }
    [[nodiscard]] const std::string& username() const noexcept { return session_.username; }

private:
    const ToolCallContext& ctx_;
    auth::Session session_;
    std::string role_;
    std::string action_;
    bool persisted_{true};
    std::function<bool(const httplib::Request&, const std::string&, const std::string&,
                       const std::string&, const std::string&, const std::string&)>
        bound_;
};

/// The check that follows the `attempted` row, which can wait on the audit pool: the tier, the
/// caller's session (the same account) and GuaranteedState:Write are looked at again, so a token
/// revoked or a grant withdrawn in that window changes nothing. False = the request is over: one
/// closing `denied` row and the generic row are written and the answer is written (by perm_fn
/// for a missing permission).
bool authority_still_held(const ToolCallContext& ctx, DomainRows& rows, const std::string& target) {
    // Everything is judged on the session as it resolves now, not on the one the call started with.
    const auto fresh = ctx.deps->session_fn(ctx.req);
    if (!fresh || fresh->username != rows.username()) {
        const bool row_ok = rows.write("denied", target, "session no longer valid");
        const bool audited = ctx.audit("denied", "session no longer valid") && row_ok;
        answer(ctx, ctx.a4_error(kPermissionDenied, "the caller's session is no longer valid; nothing was changed",
                                 "authenticate again and repeat the call", -1, {}, audited)); // retry-hint-exempt: the credential no longer resolves; resending as sent fails identically
        return false;
    }
    if (!tier_allows(fresh->mcp_tier, "GuaranteedState", "Write")) {
        const bool row_ok = rows.write("denied", target, "tier no longer allows this operation");
        const bool audited = ctx.audit("denied", "tier does not allow this operation") && row_ok;
        answer(ctx, ctx.a4_error(kTierDenied, "MCP tier does not allow this operation",
                                 kTierRemediation, -1, {}, audited)); // retry-hint-exempt: the token's tier never changes
        return false;
    }
    if (!ctx.perm_fn(ctx.req, ctx.res, "GuaranteedState", "Write")) { // loud: writes its own 403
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

// Positional initialisation only (no designated initialisers): the lexical CI gates
// (check-api-parity.py, check-mcp-retry-hints.py) read this slice.
constexpr ToolRecord kToolRecords[] = {
    {"create_guardian_baseline",
     "Create a draft Guardian Baseline: a named set of Guards (rules) that can later be deployed "
     "to the whole fleet as one unit. Creating a Baseline changes nothing on any device: only a "
     "deploy makes agents enforce a Baseline, and a deploy is not available over MCP yet (use the "
     "Guardian dashboard). The answer is the Baseline as stored: baseline_id, name, description, "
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
     "Baseline only and never changes what agents enforce: a deployed Baseline keeps enforcing the "
     "snapshot taken at its last deploy until it is deployed again (a deploy is not available over "
     "MCP yet; use the Guardian dashboard), and the answer's redeploy_required says when the live "
     "members have drifted from that snapshot. An ABSENT member_rule_ids leaves the members as "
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
     "not pass) at the supervised MCP tier, and is denied outright to a service-scoped API token; "
     "Approval-gated: the first call returns an approval_id (-32006) and changes nothing; once an administrator approves it, repeat the identical call with that approval_id. REST's twin applies an MFA step-up check; MCP applies none. Errors: "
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
};

static_assert(records_well_formed(kToolRecords),
              "mcp_tools_guardian_baseline.cpp: a record is malformed (null field or handler, bad "
              "name, effect/operation mismatch) or two records share a name; see record_defect()");

} // namespace

std::span<const ToolRecord> guardian_baseline_tool_records() {
    return kToolRecords;
}

} // namespace yuzu::server::mcp
