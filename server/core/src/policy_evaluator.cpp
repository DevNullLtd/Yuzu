#include "policy_evaluator.hpp"

#include "agent_registry.hpp"
#include "audit_store.hpp"
#include "compliance_eval.hpp"
#include "custom_properties_store.hpp"
#include "instruction_store.hpp"
#include "management_group_store.hpp"
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log (CWE-117: exception text can embed agent bytes)
#include "mcp_jsonrpc.hpp" // json_exceeds_depth / kMcpMaxJsonDepth (#2437-class depth guard)
#include "policy_restricted_verdict.hpp" // #9402
#include "policy_store.hpp"
#include "response_store.hpp"
#include "response_tier_filter.hpp" // #4990
#include "result_envelope.hpp"
#include "scope_engine.hpp"
#include "tag_store.hpp"
#include "web_utils.hpp" // audit_token (er-2: fragment id in the refusal detail)

#include <yuzu/server/auth.hpp>

#include <yuzu/metrics.hpp>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <new>

#include <chrono>
#include <format>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace yuzu::server {

namespace {

// CommandResponse::Status enum values (proto/yuzu/agent/v1/agent.proto).
constexpr int kStatusRunning = 0;
constexpr int kStatusSuccess = 1;
constexpr int kStatusFailure = 2;
constexpr int kStatusTimeout = 3;
constexpr int kStatusRejected = 4;

bool is_terminal_failure(int status) {
    return status == kStatusFailure || status == kStatusTimeout || status == kStatusRejected;
}

/// Substitute every `{{inputs.NAME}}` placeholder in `s` with the matching
/// policy input value (empty if absent). This mirrors the fragment-parameter
/// templating convention used in the policy YAML (the store keeps the raw
/// `{{inputs.X}}` text; interpolation happens at dispatch time).
std::string interpolate_inputs(std::string s,
                               const std::unordered_map<std::string, std::string>& inmap) {
    const std::string pre = "{{inputs.";
    size_t pos = 0;
    while ((pos = s.find(pre, pos)) != std::string::npos) {
        auto end = s.find("}}", pos);
        if (end == std::string::npos)
            break;
        auto name = s.substr(pos + pre.size(), end - (pos + pre.size()));
        // trim surrounding whitespace in the name
        auto b = name.find_first_not_of(" \t");
        auto e = name.find_last_not_of(" \t");
        if (b != std::string::npos)
            name = name.substr(b, e - b + 1);
        auto it = inmap.find(name);
        std::string val = (it != inmap.end()) ? it->second : "";
        s.replace(pos, end + 2 - pos, val);
        pos += val.size();
    }
    return s;
}

/// Build a dispatch parameter map from a fragment's `*_parameters` JSON object
/// plus the policy inputs, interpolating `{{inputs.NAME}}` placeholders.
std::unordered_map<std::string, std::string>
build_params(const std::string& params_json, const std::vector<PolicyInput>& inputs) {
    std::unordered_map<std::string, std::string> inmap;
    for (const auto& i : inputs)
        inmap[i.key] = i.value;

    std::unordered_map<std::string, std::string> out;
    if (params_json.empty())
        return out;
    auto j = nlohmann::json::parse(params_json, nullptr, false);
    if (j.is_discarded() || !j.is_object())
        return out;
    for (const auto& [k, v] : j.items()) {
        std::string sval = v.is_string() ? v.get<std::string>() : v.dump();
        out[k] = interpolate_inputs(std::move(sval), inmap);
    }
    return out;
}

std::string map_to_json_obj(const std::unordered_map<std::string, std::string>& m) {
    nlohmann::json o = nlohmann::json::object();
    for (const auto& [k, v] : m)
        o[k] = v;
    return o.dump();
}

std::unordered_map<std::string, std::string> params_from_json_obj(const std::string& s) {
    std::unordered_map<std::string, std::string> out;
    if (s.empty())
        return out;
    auto j = nlohmann::json::parse(s, nullptr, false);
    if (j.is_discarded() || !j.is_object())
        return out;
    for (const auto& [k, v] : j.items())
        out[k] = v.is_string() ? v.get<std::string>() : v.dump();
    return out;
}

/// Pick, per agent, the most informative response for an execution: prefer a
/// terminal status over RUNNING, then non-empty output, then the later one.
std::unordered_map<std::string, StoredResponse>
latest_per_agent(const std::vector<StoredResponse>& rows) {
    auto score = [](const StoredResponse& r) {
        int s = 0;
        if (r.status != kStatusRunning)
            s += 2;
        if (!r.output.empty())
            s += 1;
        return s;
    };
    std::unordered_map<std::string, StoredResponse> best;
    for (const auto& r : rows) {
        auto it = best.find(r.agent_id);
        if (it == best.end()) {
            best.emplace(r.agent_id, r);
            continue;
        }
        if (score(r) > score(it->second) ||
            (score(r) == score(it->second) && r.timestamp >= it->second.timestamp))
            it->second = r;
    }
    return best;
}

/// Evaluate one agent's check response into a status string.
std::string verdict_for(const StoredResponse& r, const std::string& policy_id,
                        const std::string& instruction_id, const std::string& cel,
                        InstructionStore* istore, std::string* unevaluable_reason = nullptr) {
    if (is_terminal_failure(r.status))
        return "error"; // the check plugin itself failed/timed out/was rejected

    // Integrity guard (gov COMP-1 / UP-8): an empty compliance expression makes
    // evaluate_compliance() return `compliant` unconditionally (empty == always
    // true). A policy that checks nothing must NOT be reported as compliant —
    // that is false assurance. Treat a misconfigured (empty-CEL) check as an
    // error so it surfaces distinctly instead of inflating the posture number.
    if (cel.empty())
        return "error";

    // #2437-class guard: r.output is agent-reported plugin output with no
    // write-side type bound (unlike check_parameters, already confirmed
    // Bucket-E safe), so an agent can freely report a deeply-nested shape
    // here. parse_result's nlohmann::json::parse tolerates very deep input,
    // but the structured-result branch a few lines below calls val.dump() on
    // every non-string row value, which IS unboundedly recursive and SIGSEGVs
    // the whole process well under 1 MiB of nesting (see mcp_jsonrpc.hpp's
    // json_exceeds_depth doc comment, measured not assumed). Reject on the
    // RAW text before parse_result, or anything else, ever interprets it.
    //
    // This must fail CLOSED: this evaluator's whole job is a compliance
    // verdict that can trigger real remediation, so a poisoned response is
    // routed onto the SAME "error" outcome already used above for a failed
    // check or misconfigured policy, never silently falling through to CEL
    // evaluation over a partially-salvaged shape (which could coincidentally
    // read as compliant depending on the policy's own CEL expression), and
    // never "compliant". Never logs the payload itself, only identifiers.
    //
    // Accepted tradeoff: r.output is not guaranteed to BE JSON at all (see
    // parse_result's raw-text fallback below for genuinely non-JSON output),
    // and json_exceeds_depth is a raw-text bracket scanner, not a JSON
    // validator - plain-text output with 33+ net unclosed '['/'{' (rare;
    // balanced brackets cancel in the depth counter) now reads as "error"
    // instead of reaching parse_result's raw-text fallback and being
    // CEL-evaluated. This is a narrowing of what output this evaluator can
    // interpret, not a correctness or security defect: the direction is
    // still fail-closed (never "compliant"), so it cannot manufacture a
    // false-compliant verdict. Checking depth only after confirming valid
    // JSON would require a second, DOM-based depth check downstream of
    // parse_result - i.e. exactly the recursive traversal this guard exists
    // to avoid - so the guard deliberately stays a pre-parse text scan.
    if (yuzu::server::mcp::json_exceeds_depth(r.output, yuzu::server::mcp::kMcpMaxJsonDepth)) {
        spdlog::error("policy_evaluator: policy {} check {} response from agent {} has output "
                     "nested past the depth guard (max {}); treating as evaluation error, "
                     "cannot be safely parsed",
                     policy_id, instruction_id, onbehalf::sanitize_for_log(r.agent_id, 128),
                     yuzu::server::mcp::kMcpMaxJsonDepth);
        if (unevaluable_reason)
            *unevaluable_reason = "depth";
        return "error";
    }

    std::string schema;
    if (istore) {
        // ADR-0058: get_definition now returns std::expected<optional<...>, string>. A
        // not-found id leaves schema empty, matching pre-migration behaviour (parse_result
        // tolerates an empty schema) — the check already dispatched successfully against a
        // known instruction, so a since-deleted definition is a narrow edge case, not a
        // reason to error the verdict. A genuine DB error is NOT the same: proceeding with
        // an empty schema on a type-blind parse could silently produce a WRONG
        // compliant/non_compliant verdict instead of surfacing the infrastructure failure
        // (gov Gate 3 architect finding) — persisted straight into SOC2-relevant compliance
        // posture data via update_agent_status.
        auto def_result = istore->get_definition(instruction_id);
        if (!def_result)
            return "error";
        if (*def_result)
            schema = (*def_result)->result_schema;
    }
    InstructionResult ir = parse_result(r.output, schema);
    // CEL resolves `result.<field>` by stripping the `result.` prefix and
    // looking up the BARE field name (cel_eval.cpp resolve_variable), so the
    // fields map must use bare keys — NOT a `result.`-prefixed key.
    std::map<std::string, std::string> fields;
    if (!ir.rows.empty()) {
        for (const auto& [k, v] : ir.rows.front().values)
            fields[k] = v;
    }
    switch (evaluate_compliance(cel, fields)) {
    case ComplianceResult::compliant:
        return "compliant";
    case ComplianceResult::non_compliant:
        return "non_compliant";
    default:
        // The compliance expression itself failed to evaluate (division by zero, timeout, ...).
        if (unevaluable_reason)
            *unevaluable_reason = "expression";
        return "error";
    }
}

std::string make_check_result(const StoredResponse& r) {
    nlohmann::json j;
    j["status"] = r.status;
    // Agent-supplied bytes: cut on a UTF-8 boundary (never mid-sequence) and
    // dump with `replace` so invalid UTF-8 cannot throw type_error 316 (F6).
    std::size_t n = std::min<std::size_t>(r.output.size(), 1000);
    if (n < r.output.size()) {
        while (n > 0 && (static_cast<unsigned char>(r.output[n]) & 0xC0) == 0x80)
            --n;
    }
    j["output"] = r.output.substr(0, n);
    return j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
}

/// HA WS-3 3.4 (fold-in #3, PR #3939 review / #3424 / #3511): `.sent` is a
/// COUNT, never a set of ids — the DELIVERED subset of `claimed` can only be
/// recovered by walking `outcome`'s per-id fields, mirroring
/// deployment_engine.cpp's `settle_claimed_batch` residual accounting
/// exactly. PolicyEvaluator's dispatch always runs as
/// `DispatchCaller{.system = true}` (server.cpp's `command_dispatch_fn`),
/// i.e. `exec_visible = nullopt` (unfiltered) — unlike deployment_engine.cpp
/// there is therefore no exec_visible-excluded residual to compute here; a
/// caller-visibility narrowing simply cannot happen on this dispatch path.
std::vector<std::string>
compute_delivered(const std::vector<std::string>& claimed,
                  const yuzu::server::ConfinedDispatchOutcome& outcome) {
    if (outcome.containment_unreadable)
        // The gate itself failed closed: every id was withheld before its
        // `send_to`, so none appear in `not_sent`/denied and the per-id
        // accounting below cannot see them -- it would wrongly compute them as
        // DELIVERED (claimed minus an empty not-delivered set). Treat the whole
        // batch as not delivered.
        //
        // `route_unreadable` is DELIBERATELY NOT handled here (WS-4 4.2b Task
        // D's first cut lumped it in). A degraded GatewayRouteStore read does
        // NOT force `sent == 0` (see `ConfinedDispatchOutcome::route_unreadable`
        // -- the arm walk still ran; directory-only devices land in `not_sent`,
        // locally-connected ones were genuinely delivered). Returning `{}` here
        // would report those genuinely-delivered devices as not-delivered,
        // regressing the per-(policy,agent) delivered CAS and re-dispatching
        // them next tick. The per-id accounting below already excludes the
        // `not_sent` (directory-degraded) devices and reports the delivered
        // ones correctly, so let it run.
        return {};

    std::unordered_set<std::string> not_delivered;
    for (const auto& a : outcome.denied_quarantined)
        not_delivered.insert(a);
    for (const auto& a : outcome.unknown_plugin)
        not_delivered.insert(a);
    // #5294: withheld by a per-OS kill switch, not delivered -- so the
    // per-(policy,agent) CAS re-dispatches them once the switch is restored.
    for (const auto& a : outcome.kill_switched_os)
        not_delivered.insert(a);
    for (const auto& a : outcome.not_sent)
        not_delivered.insert(a);

    // Residual: nothing in `claimed` was individually identified (no named
    // permanent withhold, no not_sent) AND nothing was sent either — a
    // chokepoint denial before the per-id arm walk ever ran. Only reachable
    // when outcome.sent == 0; once anything was sent, denied, plugin-absent,
    // or not_sent, the count and the identified ids line up exactly and this
    // is empty by construction (matches settle_claimed_batch's own residual).
    if (outcome.sent == 0 && claimed.size() > not_delivered.size())
        for (const auto& a : claimed)
            not_delivered.insert(a);

    std::vector<std::string> delivered;
    delivered.reserve(claimed.size());
    for (const auto& a : claimed)
        if (!not_delivered.count(a))
            delivered.push_back(a);
    return delivered;
}

/// The text a log line may carry for an exception raised while evaluating a check. For a restricted
/// row the exception can embed the answer, so only a closed token is logged (#9402).
std::string exception_text_for_log(bool restricted, const std::exception& e) {
    return restricted ? std::string{"restricted_answer"} : onbehalf::sanitize_for_log(e.what(), 256);
}

} // namespace

PolicyEvaluator::PolicyEvaluator(Deps deps) : d_(std::move(deps)) {
    if (!d_.steady_now_fn) {
        d_.steady_now_fn = [] {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::steady_clock::now().time_since_epoch())
                .count();
        };
    }
    if (!d_.now_fn) {
        d_.now_fn = [] {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        };
    }

    // Closed-set `reason` label (observability-conventions: pre-seed so the family and HELP/TYPE
    // exist on a healthy server). Reasons: depth (output nested past the depth guard), exception
    // (evaluation threw) and expression (the compliance expression failed to evaluate).
    if (d_.metrics) {
        d_.metrics->describe("yuzu_server_policy_unevaluable_responses_total",
                             "Policy check responses that could not be evaluated and scored error",
                             "counter");
        for (const char* r : {"depth", "exception", "expression"})
            d_.metrics->counter("yuzu_server_policy_unevaluable_responses_total", {{"reason", r}});
        // Pre-seeded so increase() sees the first skip (a series born at 1 contributes no
        // increase) and the YuzuPolicyCollectSkipped alert can fire on it.
        for (const char* ph : {"collect_target", "collect_item"})
            d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", ph}});
        // The error-verdict writer's two failure classes, seeded for the same reason.
        for (const char* ph : {"error_verdict_write", "error_verdict_retry", "blocked_verdict_write",
                               "remediate_release", "remediate_after_send"})
            d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", ph}});
        // WP06 F4: the snapshot signals, one series per phase. `pair_mismatch` is a definition that
        // now resolves to another pair than the author was authorised for; `snapshot_missing` is a
        // fragment with no snapshot at all, kept apart so it never reads as a repointed
        // instruction; `instruction_missing` is a deleted instruction.
        d_.metrics->describe("yuzu_server_policy_instruction_pair_mismatch_total",
                             "Policy dispatches whose instruction definition resolves to a different "
                             "(plugin, action) than the pair the fragment's author was authorised "
                             "for. One increment per dispatch call (or per manual remediation that "
                             "four-eyes stopped first), counted even when the dispatch gate refuses "
                             "the pair first.",
                             "counter");
        d_.metrics->describe("yuzu_server_policy_snapshot_missing_total",
                             "Policy dispatches of a fragment that holds no authorised-pair snapshot "
                             "(no record of the actions its instructions were approved for). One "
                             "increment per dispatch call (or per manual remediation that four-eyes "
                             "stopped first).",
                             "counter");
        d_.metrics->describe("yuzu_server_policy_instruction_missing_total",
                             "Policy dispatches whose instruction does not exist (deleted after the "
                             "fragment was stored). One increment per dispatch call.",
                             "counter");
        for (const char* name : {"yuzu_server_policy_instruction_pair_mismatch_total",
                                 "yuzu_server_policy_snapshot_missing_total",
                                 "yuzu_server_policy_instruction_missing_total"})
            for (const char* ph : {"check", "fix", "verify"})
                d_.metrics->counter(name, {{"phase", ph}});
        // A state gauge with a true zero: seeded at 0 so a healthy server exports the family.
        d_.metrics->describe("yuzu_server_policy_error_verdict_unwritten_agents",
                             "Agents (per policy and agent) whose error or blocked verdict write was "
                             "lost and not yet rewritten for that agent. Zero means none.",
                             "gauge");
        d_.metrics->gauge("yuzu_server_policy_error_verdict_unwritten_agents").set(0.0);
    }

    // ADR-0056: the boot-time stranded-'fixing' reset that used to live here
    // is gone — under N replicas, resetting EVERY 'fixing' row on EVERY
    // process restart (a routine rolling-deploy event, not just a crash)
    // would stomp another replica's still-live remediation. Superseded by
    // PolicyStore::claim_due_policies' per-tick, age-gated staleness sweep
    // (last_fix_at older than Deps::fixing_stale_seconds), which runs
    // continuously rather than only at boot.

    // G01: describe and pre-seed the refusal counter at 0, one series per reason, so a rate()
    // over it exists before the first refusal. The twelve labels are the lowercase tokens the
    // `blocked` row, the audit detail and the log use too (`to_string`).
    if (d_.metrics) {
        d_.metrics->describe(
            "yuzu_server_policy_dispatch_denied_total",
            "Policy dispatches refused before anything was sent, labelled by reason. One increment "
            "per refused dispatch call (per policy and phase per attempt, not per target), "
            "whether or not an audit row is written. Reasons: unclassified, ambiguous, gated, "
            "destructive, reserved, unwired, dispatch_identifier_invalid, approval_required, "
            "instruction_pair_mismatch, snapshot_missing, fix_blocked_four_eyes, "
            "check_blocked_four_eyes.",
            "counter");
        for (const auto reason :
             {PolicyDispatchDenialReason::Unclassified, PolicyDispatchDenialReason::Ambiguous,
              PolicyDispatchDenialReason::Gated, PolicyDispatchDenialReason::Destructive,
              PolicyDispatchDenialReason::Reserved, PolicyDispatchDenialReason::Unwired,
              PolicyDispatchDenialReason::DispatchIdentifierInvalid,
              PolicyDispatchDenialReason::ApprovalRequired,
              PolicyDispatchDenialReason::InstructionPairMismatch,
              PolicyDispatchDenialReason::SnapshotMissing,
              PolicyDispatchDenialReason::FixBlockedFourEyes,
              PolicyDispatchDenialReason::CheckBlockedFourEyes}) {
            d_.metrics->counter("yuzu_server_policy_dispatch_denied_total",
                                {{"reason", std::string(to_string(reason))}});
        }
    }
}

int64_t PolicyEvaluator::now() const { return d_.now_fn(); }
int64_t PolicyEvaluator::steady_now() const { return d_.steady_now_fn(); }

void PolicyEvaluator::publish_unwritten_locked() {
    if (!d_.metrics)
        return;
    d_.metrics->gauge("yuzu_server_policy_error_verdict_unwritten_agents")
        .set(static_cast<double>(unwritten_total_));
}

void PolicyEvaluator::note_unwritten(const std::string& policy_id,
                                     const std::vector<std::string>& agent_ids) {
    if (agent_ids.empty())
        return;
    const auto t = now();
    std::lock_guard<std::mutex> lk(unwritten_mu_);
    auto& agents = unwritten_[policy_id];
    for (const auto& id : agent_ids)
        if (agents.insert_or_assign(id, t).second)
            ++unwritten_total_;
    publish_unwritten_locked();
}

void PolicyEvaluator::clear_unwritten(const std::string& policy_id,
                                      const std::vector<std::string>& agent_ids) {
    std::lock_guard<std::mutex> lk(unwritten_mu_);
    auto pol = unwritten_.find(policy_id);
    if (pol == unwritten_.end())
        return;
    std::size_t erased = 0;
    for (const auto& id : agent_ids)
        erased += pol->second.erase(id);
    if (pol->second.empty())
        unwritten_.erase(pol);
    if (erased > 0) {
        unwritten_total_ -= erased;
        publish_unwritten_locked();
    }
}

void PolicyEvaluator::prune_and_publish_unwritten() {
    // Which policies hold entries, read under the lock; whether each still exists and is enabled,
    // read from the store WITHOUT it (never a store call under unwritten_mu_).
    std::vector<std::string> policies;
    {
        std::lock_guard<std::mutex> lk(unwritten_mu_);
        if (unwritten_.empty())
            return;
        policies.reserve(unwritten_.size());
        for (const auto& [id, agents] : unwritten_)
            policies.push_back(id);
    }
    std::set<std::string> gone; // deleted or disabled: never writes again
    if (d_.policy_store) {
        for (const auto& id : policies) {
            auto p = d_.policy_store->get_policy(id);
            if (!p)
                continue; // unreadable: keep the entry (a degraded read never clears an alert)
            if (!p->has_value() || !(*p)->enabled)
                gone.insert(id);
        }
    }
    std::lock_guard<std::mutex> lk(unwritten_mu_);
    const auto cutoff = now() - kUnwrittenMaxAgeSeconds;
    for (auto pol = unwritten_.begin(); pol != unwritten_.end();) {
        if (gone.contains(pol->first)) {
            unwritten_total_ -= pol->second.size();
            pol = unwritten_.erase(pol);
            continue;
        }
        for (auto it = pol->second.begin(); it != pol->second.end();) {
            if (it->second < cutoff) {
                it = pol->second.erase(it);
                --unwritten_total_;
            } else {
                ++it;
            }
        }
        pol = pol->second.empty() ? unwritten_.erase(pol) : std::next(pol);
    }
    publish_unwritten_locked();
}

bool PolicyEvaluator::write_error_verdicts(const std::string& policy_id,
                                           const std::vector<std::string>& targets,
                                           const std::string& result_json,
                                           std::optional<int64_t> claim_gen) {
    if (!d_.policy_store)
        return false;
    if (targets.empty())
        return true;
    // One batched write for every target, not one round trip each. `should_stop` ends the call's
    // retries once shutdown begins, but every chunk still gets its first attempt while the call's
    // budget lasts: the claim already stamped the interval, so a skipped tail would keep a stale
    // verdict as current. Runs on policy_eval_thread_ and, for an operator's /evaluate or
    // /remediate, on an HTTP worker (see kErrorVerdictBudget in policy_store.cpp).
    auto r = d_.policy_store->set_agents_error_status(policy_id, targets, result_json, claim_gen,
                                                      d_.should_stop);
    const std::set<std::string> distinct(targets.begin(), targets.end());
    const std::vector<std::string> distinct_ids(distinct.begin(), distinct.end());
    if (!r) {
        // Nothing could be attempted (store closed, bad argument): every target is unwritten.
        spdlog::warn("policy_evaluator: error-verdict write not attempted for policy {} ({} "
                     "target(s)): {}",
                     policy_id, distinct.size(), r.error());
        if (d_.metrics)
            d_.metrics
                ->counter("yuzu_server_policy_eval_errors_total", {{"phase", "error_verdict_write"}})
                .increment();
        note_unwritten(policy_id, distinct_ids);
        return false;
    }
    if (d_.metrics) {
        if (r->retries > 0)
            d_.metrics
                ->counter("yuzu_server_policy_eval_errors_total", {{"phase", "error_verdict_retry"}})
                .increment(static_cast<double>(r->retries));
        // A fenced-out id is a sibling's reclaim, the same skip every fenced write counts.
        if (r->fenced_out > 0)
            d_.metrics->counter("yuzu_server_policy_remediation_fence_skip_total")
                .increment(static_cast<double>(r->fenced_out));
    }
    if (r->superseded > 0)
        spdlog::info("policy_evaluator: error-verdict write for policy {} left {} target(s) alone: "
                     "a newer verdict was written meanwhile",
                     policy_id, r->superseded);
    if (r->failed > 0) {
        spdlog::warn("policy_evaluator: error-verdict write failed for policy {}: {} of {} "
                     "target(s) not written",
                     policy_id, r->failed, r->requested);
        if (d_.metrics)
            d_.metrics
                ->counter("yuzu_server_policy_eval_errors_total", {{"phase", "error_verdict_write"}})
                .increment();
    }
    // Per agent: every target the write reached (or that a sibling now owns, fenced out) no longer
    // holds a lost verdict of ours; the ids of a failed chunk do.
    const std::set<std::string> failed(r->failed_ids.begin(), r->failed_ids.end());
    std::vector<std::string> reached;
    reached.reserve(distinct.size());
    for (const auto& id : distinct)
        if (!failed.contains(id))
            reached.push_back(id);
    clear_unwritten(policy_id, reached);
    note_unwritten(policy_id, r->failed_ids);
    return r->failed_ids.empty();
}

std::string PolicyEvaluator::gen_execution_id() {
    return "polchk-" + auth::AuthManager::bytes_to_hex(auth::AuthManager::random_bytes(8));
}

std::vector<std::string> PolicyEvaluator::resolve_targets(const Policy& p,
                                                          std::string* out_reason) const {
    std::vector<std::string> out;
    std::set<std::string> seen;
    if (!p.management_groups.empty() && d_.mgmt_group_store) {
        for (const auto& g : p.management_groups)
            for (const auto& m : d_.mgmt_group_store->get_members(g))
                if (seen.insert(m.agent_id).second)
                    out.push_back(m.agent_id);
    } else if (!p.scope_expression.empty() && d_.registry) {
        auto parsed = yuzu::scope::parse(p.scope_expression);
        if (parsed) {
            // No rs_store/principal passed. A from_result_set: atom in a
            // policy scope now ABORTS (H1, 2026-07-29) and value_or({})
            // collapses that to zero targets — evaluate nothing, the safe
            // direction. Unreachable today (create_policy rejects
            // fromResultSet:, PR-E2 pending) but the comment must not claim
            // "cannot degrade" on an authz-adjacent branch.
            //
            // #4981 PR-1 B6: this call site bypasses the dispatch ladder, so
            // it owns its OWN observability for a degraded evaluation — the
            // ladder's audit_scope_evaluation_aborted (server.cpp) never
            // fires for this path. Increment here, never inside
            // AgentRegistry::evaluate_scope itself (that would double-count
            // every ladder-routed caller, which already increments via the
            // audit path).
            auto result = d_.registry->evaluate_scope(*parsed, d_.tag_store,
                                                      d_.custom_properties_store);
            if (!result) {
                if (d_.metrics)
                    d_.metrics
                        ->counter("yuzu_scope_eval_degraded_total",
                                  {{"reason", to_string(result.error().kind)}})
                        .increment();
                if (out_reason)
                    *out_reason = to_string(result.error().kind);
            }
            auto matched = std::move(result).value_or(std::vector<std::string>{});
            for (const auto& a : matched)
                if (seen.insert(a).second)
                    out.push_back(a);
        }
    }
    return out;
}

namespace {

/// safe-1: owns a durable remediation claim from the moment it is won until it is either released
/// or handed over to the in-flight fix. Every way out of `remediate_impl` before the fix is sent
/// (an early return, or an exception from the operator's authorise callback or anything else)
/// releases the claimed ids unchanged, so a refused or failed remediation never leaves them
/// looking "in flight" until `fixing_stale_seconds`. An arm that must order the release against
/// another write calls `release()` itself; once the fix is sent the claim belongs to the FixWait
/// entry and the guard is `disarm()`ed. UP-g8-1: once the send may have started (`watch_send`'s
/// flag is set), the destructor never releases: an exception thrown during or after the send
/// leaves the claim to the stale sweep, so a second fix cannot be claimed and sent while the
/// first may be running. That path is counted (`phase="remediate_after_send"`, UP-g8b-1) and
/// marks every claimed device `fixing`, fenced on the claim's generation, so the attempt counts
/// against the retry cap as a fix that returned normally would (UP-g8b-2); a device the send did
/// not reach is counted too, the safe direction for a cap on a fix that may not be idempotent.
/// A release that fails is logged and counted
/// (`yuzu_server_policy_eval_errors_total{phase="remediate_release"}`, UP-8); the claim then ages
/// out through the stale sweep. The destructor never throws.
class RemediationClaimGuard {
public:
    RemediationClaimGuard(PolicyStore& store, yuzu::MetricsRegistry* metrics, std::string policy_id,
                          std::vector<std::string> ids, int64_t generation)
        : policy_store_(store), metrics_(metrics), policy_id_(std::move(policy_id)), ids_(std::move(ids)),
          generation_(generation) {}
    RemediationClaimGuard(const RemediationClaimGuard&) = delete;
    RemediationClaimGuard& operator=(const RemediationClaimGuard&) = delete;
    ~RemediationClaimGuard() {
        if (armed_ && send_started_ && *send_started_) {
            armed_ = false;
            keep_after_send();
            return;
        }
        release("before the fix was sent");
    }
    /// UP-g8-1: `flag` becomes true when the send may have started; it must outlive the guard.
    void watch_send(const bool* flag) noexcept { send_started_ = flag; }

    /// Release now (idempotent). `why` names the arm in the log line.
    void release(std::string_view why) noexcept {
        if (!armed_)
            return;
        armed_ = false;
        try {
            auto rel = policy_store_.release_remediation_claim(policy_id_, ids_, generation_);
            if (rel)
                return;
            spdlog::warn("policy_evaluator: remediate: failed to release claim for policy {} {}: {}",
                         policy_id_, why, rel.error());
        } catch (...) {
            spdlog::warn("policy_evaluator: remediate: releasing the claim for policy {} {} threw",
                         policy_id_, why);
        }
        try {
            if (metrics_)
                metrics_
                    ->counter("yuzu_server_policy_eval_errors_total",
                              {{"phase", "remediate_release"}})
                    .increment();
        } catch (...) {
        }
    }
    /// The fix was sent: the claim is the in-flight entry's now.
    void disarm() noexcept { armed_ = false; }

private:
    /// UP-g8b-1/2: the call failed once the send may have started. Count it, mark the claimed
    /// devices `fixing` (each write fenced on this claim's generation; it counts the attempt),
    /// and keep the claim for the stale sweep. Never throws.
    void keep_after_send() noexcept {
        try {
            if (metrics_)
                metrics_
                    ->counter("yuzu_server_policy_eval_errors_total",
                              {{"phase", "remediate_after_send"}})
                    .increment();
        } catch (...) {
        }
        std::size_t unmarked = 0;
        for (const auto& id : ids_) {
            try {
                auto r = policy_store_.update_agent_status(policy_id_, id, "fixing", "", generation_);
                if (!r)
                    ++unmarked;
            } catch (...) {
                ++unmarked;
            }
        }
        try {
            spdlog::warn("policy_evaluator: remediate: policy {} failed after the fix may have "
                         "been sent; {} device(s) marked fixing ({} not marked), and the claim is "
                         "left to expire after fixing_stale_seconds",
                         policy_id_, ids_.size() - unmarked, unmarked);
        } catch (...) {
        }
    }

    PolicyStore& policy_store_; // named for the receiver check in test_forensics_tier_wiring_lexical.py
    yuzu::MetricsRegistry* metrics_;
    std::string policy_id_;
    std::vector<std::string> ids_;
    int64_t generation_;
    bool armed_{true};
    const bool* send_started_{nullptr};
};

/// How a definition's current pair compares with the fragment's authorised-pair snapshot.
enum class SnapshotState { Match, Mismatch, Missing };

/// Counts a snapshot that is not a match, by phase. The ONE count both compare sites use
/// (dispatch_instruction and refuse_fix_for_four_eyes), so the two can never count differently.
void count_snapshot_state(yuzu::MetricsRegistry* metrics, SnapshotState state,
                          std::string_view phase) {
    if (metrics == nullptr || state == SnapshotState::Match)
        return;
    metrics
        ->counter(state == SnapshotState::Mismatch
                      ? "yuzu_server_policy_instruction_pair_mismatch_total"
                      : "yuzu_server_policy_snapshot_missing_total",
                  {{"phase", std::string(phase)}})
        .increment();
}

/// The snapshot is `{"<id>":{"plugin":"p","action":"a"}}`, two fields never a joined string (both
/// parts may contain '.', so "a.b"+"c" and "a"+"b.c" would collide). The compare is two string
/// equalities. No snapshot at all (empty, or not an object) is `Missing`; a snapshot that has no
/// usable entry for this id, or a different pair, is `Mismatch`. On a mismatch with an entry the
/// AUTHORISED pair is returned for the audit row.
SnapshotState compare_snapshot(const std::string& snapshot_json, const std::string& instruction_id,
                               const std::string& plugin, const std::string& action,
                               std::string* approved_plugin, std::string* approved_action) {
    if (snapshot_json.empty())
        return SnapshotState::Missing;
    const auto snap = nlohmann::json::parse(snapshot_json, nullptr, false);
    if (!snap.is_object())
        return SnapshotState::Missing;
    const auto it = snap.find(instruction_id);
    if (it == snap.end() || !it->is_object() || !it->contains("plugin") ||
        !it->at("plugin").is_string() || !it->contains("action") || !it->at("action").is_string())
        return SnapshotState::Mismatch;
    const auto& want_plugin = it->at("plugin").get_ref<const std::string&>();
    const auto& want_action = it->at("action").get_ref<const std::string&>();
    if (want_plugin == plugin && want_action == action)
        return SnapshotState::Match;
    if (approved_plugin)
        *approved_plugin = want_plugin;
    if (approved_action)
        *approved_action = want_action;
    return SnapshotState::Mismatch;
}

} // namespace

std::expected<PolicyEvaluator::DispatchInstructionResult, std::string>
PolicyEvaluator::dispatch_instruction(const std::string& instruction_id,
                                      const std::unordered_map<std::string, std::string>& parameters,
                                      const std::vector<std::string>& targets,
                                      std::string_view phase, const std::string& snapshot,
                                      const CallerAuthorizeFn* caller_authorize,
                                      bool* send_started) {
    if (targets.empty() || !d_.dispatch_fn)
        return DispatchInstructionResult{};
    // db_error, not a legitimate no-op (gov Gate 3 architect finding): a null
    // instruction_store is a genuine unavailability, not "no targets"/"unknown
    // instruction" — collapsing it into the same "" those return would silently
    // skip dispatch instead of surfacing degraded. Currently unreachable (this
    // Deps struct is only ever constructed with a live instruction_store — same
    // boot-latch shape as workflow_routes.cpp's uninstall_fn), kept correct as
    // defense-in-depth against that invariant changing.
    if (!d_.instruction_store)
        return std::unexpected(std::string(kInstructionStoreDbErrorPrefix) +
                               "instruction store unavailable");
    // ADR-0058: get_definition now returns std::expected<optional<...>, string>.
    // A genuine DB error must surface as `unexpected` — never collapse into the
    // same "" a not-found id legitimately returns (that fail-open is exactly
    // what ADR-0036 exists to close on an authorization/dispatch-adjacent
    // read). Every caller already propagates a std::expected error the same
    // way it propagates its own other degrade paths.
    auto def_result = d_.instruction_store->get_definition(instruction_id);
    if (!def_result) {
        spdlog::warn("policy_evaluator: instruction store unavailable resolving '{}': {}",
                     instruction_id, def_result.error());
        return std::unexpected(def_result.error());
    }
    if (!*def_result) {
        // WP06 F4 (D3): a deleted instruction is an ERROR the caller records against every target,
        // never a silent no-op that leaves the last verdict standing as current.
        spdlog::warn("policy_evaluator: unknown check/fix instruction '{}'",
                     onbehalf::sanitize_for_log(instruction_id, 128));
        if (d_.metrics)
            d_.metrics
                ->counter("yuzu_server_policy_instruction_missing_total",
                          {{"phase", std::string(phase)}})
                .increment();
        DispatchInstructionResult missing;
        missing.instruction_missing = true;
        return missing;
    }
    const auto& def = **def_result;

    // WP06 F4 (D2, D4): compare the definition's current pair with the pair the author was
    // authorised for. Counted HERE, before the gate, so a definition repointed at a pair the gate
    // refuses (a repoint to a gated or destructive pair) still reaches the mismatch signal.
    std::string approved_plugin;
    std::string approved_action;
    const auto snapshot_state = compare_snapshot(snapshot, instruction_id, def.plugin, def.action,
                                                 &approved_plugin, &approved_action);
    count_snapshot_state(d_.metrics, snapshot_state, phase);

    // G01: the action approval requirement is applied HERE, before anything is minted or
    // sent. This is the only place `dispatch_fn` is reached, so one refusal covers the check,
    // the fix and the post-fix verify, from every entry point. A refusal is a value, not an
    // error: the caller records it.
    {
        std::optional<PolicyDispatchDenial> denial;
        if (!d_.capability_registry) {
            denial = PolicyDispatchDenial{PolicyDispatchDenialReason::Unwired};
        } else if (auto allowed =
                       authorize_policy_dispatch(*d_.capability_registry, def.plugin, def.action,
                                         def.approval_mode);
                   !allowed) {
            denial = allowed.error();
        }
        if (denial) {
            DispatchInstructionResult refused;
            refused.denial = denial;
            refused.denied_plugin = def.plugin;
            refused.denied_action = def.action;
            // C-4: the approved pair is reported only when it differs from the current one.
            if (snapshot_state == SnapshotState::Mismatch) {
                refused.approved_plugin = approved_plugin;
                refused.approved_action = approved_action;
            }
            return refused;
        }
    }

    // WP06 F4 (F1): the operator, after the gate and before the snapshot. A refused operator
    // causes no status write (a four-eyes refusal of an authorised operator is the exception,
    // answered after the snapshot below): the snapshot refusal below is only ever written for a
    // caller who was already authorised. The pair handed over is the one about to be dispatched.
    // (These two results are NOT named `refused`: tests/test_policy_dispatch_wiring_lexical.py pins
    // that the first `return refused;` in this file is the gate's, ahead of dispatch_fn.)
    bool caller_four_eyes = false;
    if (caller_authorize) {
        DispatchInstructionResult caller_result;
        if (!*caller_authorize) {
            caller_result.caller_refusal =
                CallerRefusal{503, "operator authorization is not available",
                              false}; // unwired: fail closed, not retryable
            return caller_result;
        }
        if (auto refusal = (*caller_authorize)(instruction_id, def.plugin, def.action)) {
            // Four-eyes P2: the dry run reads the four-eyes state again, so it can answer
            // second_person_required for a fix refuse_fix_for_four_eyes admitted (the state
            // changed in between). The route has checked that the refusal names this pair. It is
            // answered below as the early refusal is, after the snapshot, which outranks it.
            if (refusal->denial_reason !=
                detail::to_string(detail::DispatchDenialReason::SecondPersonRequired)) {
                caller_result.caller_refusal = std::move(*refusal);
                return caller_result;
            }
            caller_four_eyes = true;
        }
    }

    if (snapshot_state != SnapshotState::Match) {
        DispatchInstructionResult snapshot_result;
        snapshot_result.denial =
            PolicyDispatchDenial{snapshot_state == SnapshotState::Mismatch
                                     ? PolicyDispatchDenialReason::InstructionPairMismatch
                                     : PolicyDispatchDenialReason::SnapshotMissing};
        snapshot_result.denied_plugin = def.plugin; // F3: the blocked row keeps the CURRENT pair
        snapshot_result.denied_action = def.action;
        snapshot_result.approved_plugin = approved_plugin;
        snapshot_result.approved_action = approved_action;
        return snapshot_result;
    }
    if (caller_four_eyes) {
        count_four_eyes_automation_refusal(d_.metrics, "policy_remediation",
                                           detail::DispatchDenialReason::SecondPersonRequired);
        DispatchInstructionResult four_eyes_result;
        four_eyes_result.denied_plugin = def.plugin;
        four_eyes_result.denied_action = def.action;
        four_eyes_result.denial =
            PolicyDispatchDenial{PolicyDispatchDenialReason::FixBlockedFourEyes};
        return four_eyes_result;
    }

    // Four-eyes P2 (CA-M1, owner ruling 2026-12-20): while four-eyes is enforcing, a check or
    // post-fix check whose action changes a device is refused HERE, after the snapshot (a tamper
    // refusal wins) and before anything is minted or sent. A check that only reads is never
    // refused (four_eyes_denial answers nullopt for it). The fix is not asked here: while
    // enforcing, refuse_fix_for_four_eyes refuses it before any claim is taken. A state that
    // could not be read holds the check: no status is written, and since the interval was
    // already stamped, the policy's next due check (or a retried /evaluate) asks again.
    if (phase == "check" || phase == "verify") {
        if (const auto four_eyes = ask_four_eyes(d_.four_eyes_refusal, def.plugin, def.action)) {
            count_four_eyes_automation_refusal(d_.metrics, "policy_check", *four_eyes);
            DispatchInstructionResult four_eyes_result;
            four_eyes_result.denied_plugin = def.plugin;
            four_eyes_result.denied_action = def.action;
            if (*four_eyes == detail::DispatchDenialReason::FourEyesStateUnknown)
                four_eyes_result.four_eyes_held = true;
            else
                four_eyes_result.denial =
                    PolicyDispatchDenial{PolicyDispatchDenialReason::CheckBlockedFourEyes};
            return four_eyes_result;
        }
    }

    auto execid = gen_execution_id();
    if (send_started)
        *send_started = true; // UP-g8-1: past this point the instruction may have been sent
    auto outcome = d_.dispatch_fn(def.plugin, def.action, targets, /*scope_expr=*/"", parameters,
                                  execid);
    // Four-eyes P2: the send gate reads the four-eyes state again, so it can refuse a pair the
    // early check above (or refuse_fix_for_four_eyes) admitted, when the state changed in
    // between. That refusal comes before any targeting (nothing was sent), and is answered
    // exactly as the early one: a check or post-fix check is held or blocked with
    // check_blocked_four_eyes, and a fix is blocked with fix_blocked_four_eyes or held.
    if (outcome.sent == 0 && outcome.denied &&
        (outcome.denied->reason == detail::DispatchDenialReason::SecondPersonRequired ||
         outcome.denied->reason == detail::DispatchDenialReason::FourEyesStateUnknown)) {
        if (send_started)
            *send_started = false;
        const auto reason = outcome.denied->reason;
        count_four_eyes_automation_refusal(
            d_.metrics, phase == "fix" ? "policy_remediation" : "policy_check", reason);
        DispatchInstructionResult four_eyes_result;
        four_eyes_result.denied_plugin = def.plugin;
        four_eyes_result.denied_action = def.action;
        if (reason == detail::DispatchDenialReason::FourEyesStateUnknown)
            four_eyes_result.four_eyes_held = true;
        else
            four_eyes_result.denial = PolicyDispatchDenial{
                phase == "fix" ? PolicyDispatchDenialReason::FixBlockedFourEyes
                               : PolicyDispatchDenialReason::CheckBlockedFourEyes};
        return four_eyes_result;
    }
    return DispatchInstructionResult{.execution_id = execid,
                                     .outcome = std::move(outcome),
                                     .denial = std::nullopt,
                                     .denied_plugin = {},
                                     .denied_action = {}};
}

PolicyEvaluator::DenialAudit
PolicyEvaluator::record_denial_status(const std::string& policy_id, std::string_view phase,
                                      const std::vector<std::string>& targets,
                                      const DispatchInstructionResult& r, DispatchOrigin origin,
                                      std::optional<int64_t> expected_gen,
                                      std::optional<int64_t> unclaimed_stale_seconds) {
    DenialAudit audit;
    if (!r.denial)
        return audit;
    const std::string token(to_string(r.denial->reason));
    // The pair is only ever shown when it is a well formed identifier (letters, digits, '_',
    // '.', '-'), so it carries nothing a log or audit reader could be misled by; otherwise
    // only its byte lengths are shown. The status row follows the same rule (mark_blocked).
    const bool well_formed = dispatch_pair_well_formed(r.denied_plugin, r.denied_action);

    if (d_.metrics)
        d_.metrics->counter("yuzu_server_policy_dispatch_denied_total", {{"reason", token}})
            .increment();
    // er-2: a snapshot refusal is fixed on the FRAGMENT (re-approve), so name it. One policy read,
    // only on these two reasons; an unreadable policy leaves it out rather than failing the record.
    std::string fragment_id;
    if (r.denial->reason == PolicyDispatchDenialReason::InstructionPairMismatch ||
        r.denial->reason == PolicyDispatchDenialReason::SnapshotMissing) {
        if (d_.policy_store) {
            if (auto pol = d_.policy_store->get_policy(policy_id); pol && *pol)
                fragment_id = (*pol)->fragment_id;
        }
    }
    const std::string fragment_part =
        fragment_id.empty() ? std::string{} : " fragment=" + audit_token(fragment_id);
    if (well_formed)
        spdlog::warn("policy_evaluator: dispatch refused: policy={} phase={} reason={}{} plugin={} "
                     "action={}",
                     policy_id, phase, token, fragment_part, r.denied_plugin, r.denied_action);
    else
        spdlog::warn("policy_evaluator: dispatch refused: policy={} phase={} reason={}{} "
                     "plugin_len={} action_len={}",
                     policy_id, phase, token, fragment_part, r.denied_plugin.size(),
                     r.denied_action.size());

    int64_t changed = 0;
    bool write_error = false;
    if (d_.policy_store && !targets.empty()) {
        PolicyStore::MarkBlockedProgress progress;
        auto marked = d_.policy_store->mark_blocked(policy_id, targets, phase, r.denied_plugin,
                                                    r.denied_action, token, expected_gen, &progress,
                                                    unclaimed_stale_seconds);
        if (marked) {
            if (marked->left_alone > 0)
                spdlog::info("policy_evaluator: policy={} phase={} reason={}: {} device(s) left "
                             "as they were (not non_compliant, a remediation in flight, or the "
                             "retry cap reached)",
                             policy_id, phase, token, marked->left_alone);
            // Every written target now carries this refusal (a fenced-out one belongs to a
            // sibling): an earlier lost write for these agents no longer stands. A target the
            // unclaimed-only guard left alone was not written, so its entry stays, as do other
            // agents' entries.
            const std::set<std::string> alone(marked->left_alone_ids.begin(),
                                              marked->left_alone_ids.end());
            std::vector<std::string> written;
            for (const auto& id : targets)
                if (!alone.contains(id))
                    written.push_back(id);
            clear_unwritten(policy_id, written);
            changed = marked->changed;
            if (d_.metrics) {
                // A target a sibling reclaimed is a real fence skip (the alert watches it); a
                // refusal recorded again unchanged is not.
                if (marked->fenced_out > 0)
                    d_.metrics->counter("yuzu_server_policy_remediation_fence_skip_total")
                        .increment(static_cast<double>(marked->fenced_out));
                if (changed > 0)
                    d_.metrics->counter("yuzu_server_policy_verdicts_total", {{"status", "blocked"}})
                        .increment(static_cast<double>(changed));
            }
        } else {
            // Never reverses the refusal (nothing was sent). The error text can carry store
            // detail, so only a generic line is logged and the audit row is written anyway.
            write_error = true;
            spdlog::warn("policy_evaluator: blocked status write failed for policy {} phase {}",
                         policy_id, phase);
            // A lost blocked write is counted like a lost error write (the critical alert's gauge
            // and this counter), never only logged.
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_server_policy_eval_errors_total",
                              {{"phase", "blocked_verdict_write"}})
                    .increment();
            // F4-gauge: the targets the write did not reach hold their previous verdict, which can
            // read compliant. Taken per agent from the store's partial progress: the ids it
            // reached are cleared, the rest noted. When the call failed before it counted (store
            // closed) none was reached.
            std::vector<std::string> unwritten = progress.unwritten_ids;
            if (progress.distinct == 0) {
                const std::set<std::string> all(targets.begin(), targets.end());
                unwritten.assign(all.begin(), all.end());
            }
            std::set<std::string> missed(unwritten.begin(), unwritten.end());
            // A target an earlier chunk left alone was reached but not written: keep its entry.
            const std::set<std::string> alone(progress.left_alone_ids.begin(),
                                              progress.left_alone_ids.end());
            std::vector<std::string> reached;
            for (const auto& id : std::set<std::string>(targets.begin(), targets.end()))
                if (!missed.contains(id) && !alone.contains(id))
                    reached.push_back(id);
            clear_unwritten(policy_id, reached);
            note_unwritten(policy_id, unwritten);
        }
    }

    // Audit (rulings F and 4a): an operator-triggered refusal is always evidence of the
    // attempt; on the tick and verify paths a row is written only when something changed or
    // the status write failed, so a refusal that repeats every interval stays silent.
    if (d_.audit_store && (origin == DispatchOrigin::Operator || changed > 0 || write_error)) {
        std::string detail = "phase=" + std::string(phase);
        if (well_formed)
            detail += " plugin=" + r.denied_plugin + " action=" + r.denied_action;
        else
            detail += " plugin_len=" + std::to_string(r.denied_plugin.size()) +
                      " action_len=" + std::to_string(r.denied_action.size());
        detail += " reason=" + token;
        detail += fragment_part;
        // F3: the pair the author was authorised for goes in the AUDIT row only, under the same
        // charset rule as the current pair. The `blocked` row keeps the current pair.
        if (!r.approved_plugin.empty() || !r.approved_action.empty()) {
            if (dispatch_pair_well_formed(r.approved_plugin, r.approved_action))
                detail += " approved_plugin=" + r.approved_plugin +
                          " approved_action=" + r.approved_action;
            else
                detail += " approved_plugin_len=" + std::to_string(r.approved_plugin.size()) +
                          " approved_action_len=" + std::to_string(r.approved_action.size());
        }
        detail += origin == DispatchOrigin::Operator ? " origin=operator" : " origin=tick";
        if (write_error)
            detail += " status_write=error";
        audit.due = true;
        audit.policy_id = policy_id;
        audit.phase = std::string(phase);
        audit.reason = token;
        audit.detail = std::move(detail);
    }
    return audit;
}

void PolicyEvaluator::emit_denial_audit(const DenialAudit& a) {
    if (!a.due || !d_.audit_store)
        return;
    AuditEvent ev;
    ev.timestamp = now();
    ev.principal = "system";
    ev.action = "policy.dispatch";
    ev.target_type = "policy";
    ev.target_id = a.policy_id;
    ev.result = "denied";
    ev.detail = a.detail;
    // Synchronous and fail-hard: AuditStore::log returns false on a closed store, a pool
    // timeout or an INSERT error, and the row is then lost (the store counts every such
    // failure in its emit_failed_ metric, and logs its own error on a pool timeout or an
    // INSERT error, not on a closed store). Observed here, never reversed: the refusal
    // already happened and nothing was sent. One warning names the policy, phase and reason,
    // and carries no store text. The row is not retried: a repeated tick refusal changes
    // nothing, so it writes no row, and a post-fix-check refusal is not dispatched a second
    // time. The operator's own row is the route's.
    if (!d_.audit_store->log(ev))
        spdlog::warn("policy_evaluator: policy.dispatch audit row not written: policy={} "
                     "phase={} reason={}",
                     a.policy_id, a.phase, a.reason);
}

void PolicyEvaluator::record_denial(const std::string& policy_id, std::string_view phase,
                                    const std::vector<std::string>& targets,
                                    const DispatchInstructionResult& r, DispatchOrigin origin,
                                    std::optional<int64_t> expected_gen,
                                    std::optional<int64_t> unclaimed_stale_seconds) {
    emit_denial_audit(record_denial_status(policy_id, phase, targets, r, origin, expected_gen,
                                           unclaimed_stale_seconds));
}

std::expected<PolicyEvaluator::KickoffOutcome, std::string>
PolicyEvaluator::kickoff_check(const Policy& p, DispatchOrigin origin) {
    if (!d_.policy_store)
        return std::unexpected("policy store not wired");
    auto frag_res = d_.policy_store->get_fragment(p.fragment_id);
    if (!frag_res) {
        // ADR-0036: a degraded read must not be treated as "no fragment" —
        // and must not collapse into the same "" a legitimate no-op returns
        // either (adversarial review / governance, 2026-08-24): a bare ""
        // here was indistinguishable from "no check instruction" / "no
        // targets" / "check already in flight" one level up, so evaluate_now()
        // surfaced this as a false REST 409 instead of a 503.
        spdlog::warn("policy_evaluator: kickoff_check: degraded fragment read for policy {}",
                     p.id);
        return std::unexpected("degraded fragment read for policy " + p.id);
    }
    if (!*frag_res || (*frag_res)->check_instruction.empty())
        return KickoffOutcome{};
    const PolicyFragment& frag = **frag_res;
    // #4981 PR-1 adversarial-review MEDIUM fix: distinguish "the policy's
    // scope genuinely matched nobody" from "the scope evaluation itself
    // degraded/aborted" (the same distinction `remediate()`'s
    // `degrade_reason` already makes below) — without this, a
    // PresenceDegraded/StoreDegraded abort collapsed to an empty target
    // list here, and evaluate_now() surfaced it as a false REST 409
    // "matches no agents" instead of the 503 every other degraded read on
    // this path already gets (see the ADR-0036 comment on the fragment-read
    // degrade a few lines above, which this exact defect class exists to
    // close).
    std::string degrade_reason;
    auto targets = resolve_targets(p, &degrade_reason);
    if (!degrade_reason.empty())
        return std::unexpected("scope evaluation degraded: " + degrade_reason);
    if (targets.empty())
        return KickoffOutcome{};

    // Dedupe (gov UP-5 / UP-13): if a Check for this policy is already in flight,
    // do not dispatch another — otherwise rapid /evaluate calls or a tick landing
    // on a still-maturing check pile up duplicate in-flights (unbounded growth)
    // and a stale collect can overwrite a fresher verdict.
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (const auto& f : in_flight_)
            if (f.phase == Phase::Check && f.policy_id == p.id)
                return KickoffOutcome{};
    }

    auto params = build_params(frag.check_parameters, p.inputs);
    // dispatch_instruction invokes the blocking dispatch_fn — call it WITHOUT mu_.
    // ADR-0058: a genuine InstructionStore error propagates as `unexpected` here
    // too, the same way the degraded-fragment-read path above does.
    auto dispatch_result = dispatch_instruction(frag.check_instruction, params, targets,
                                                "check", frag.instruction_pairs);
    if (!dispatch_result)
        // gov Gate 8 (#4981 PR-1 fix-round re-review, security-guardian HIGH):
        // dispatch_result.error() can carry a raw PQerrorMessage() (via
        // InstructionStore::get_definition's kInstructionStoreDbErrorPrefix
        // path) on a genuine backend failure — genericize at the source, the
        // same way remediate()'s own dispatch_instruction call already does
        // (this file, ~line 770, Gate 3 ARCH-1). This route's callers
        // (evaluate_now -> policy_admin_routes.cpp's /evaluate) now echo this
        // string verbatim into the REST response body AND the audit row as of
        // this same fix round, which is what turned the prior latent leak
        // into a live one.
        return std::unexpected(
            yuzu::server::genericize_db_error("PolicyEvaluator::kickoff_check dispatch",
                                              dispatch_result.error()));
    if (dispatch_result->instruction_missing) {
        // WP06 F4 (D3): a deleted check instruction must not leave the last verdict standing as
        // current. Every target gets an explicit `error` with a named reason (unfenced: a check
        // holds no claim), and the caller is told it was not the benign "nothing to dispatch".
        // UP-4: at most one such write per policy at a time, and none again within
        // kMissingRewriteSeconds of one that reached every target.
        bool write_now = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = missing_written_at_.find(p.id);
            if (it == missing_written_at_.end() ||
                (it->second != kMissingWriteInProgress &&
                 steady_now() - it->second >= kMissingRewriteSeconds)) {
                missing_written_at_[p.id] = kMissingWriteInProgress;
                write_now = true;
            }
        }
        if (write_now) {
            bool complete = false;
            // Whatever happens in the write (an exception included), the in-progress mark goes:
            // a completed write is timestamped, anything else lets the next kickoff write again.
            struct MarkGuard {
                PolicyEvaluator& ev;
                const std::string& id;
                const bool& complete;
                // Never throws (safe-g8-1): it can run while an exception from the write is
                // unwinding. If recording the time fails the mark is dropped, so the next
                // kickoff writes again (never a suppression that outlives a failed write).
                ~MarkGuard() {
                    try {
                        std::lock_guard<std::mutex> lk(ev.mu_);
                        if (complete)
                            ev.missing_written_at_[id] = ev.steady_now();
                        else
                            ev.missing_written_at_.erase(id);
                    } catch (...) {
                        try {
                            std::lock_guard<std::mutex> lk(ev.mu_);
                            ev.missing_written_at_.erase(id);
                        } catch (...) {
                        }
                    }
                }
            } mark{*this, p.id, complete};
            complete = write_error_verdicts(
                p.id, targets, R"({"phase":"check","result":"instruction_missing"})", std::nullopt);
        }
        return KickoffOutcome{.execution_id = {},
                              .denial = std::nullopt,
                              .instruction_missing = true,
                              .four_eyes_held = false};
    }
    if (dispatch_result->denial) {
        // Refused (G01): nothing was sent and no execution id exists, so there is no in-flight
        // entry to keep. Record it for every resolved target, then report it to the caller.
        record_denial(p.id, "check", targets, *dispatch_result, origin, std::nullopt);
        return KickoffOutcome{.execution_id = {},
                              .denial = dispatch_result->denial,
                              .instruction_missing = false,
                              .four_eyes_held = false};
    }
    if (dispatch_result->four_eyes_held) {
        // Four-eyes P2 (CA-M1): the four-eyes state could not be read for a check that changes a
        // device. Nothing was sent and no status is written; the policy's next due check (or a
        // retried /evaluate) asks again.
        spdlog::warn("policy_evaluator: check for policy {} held: the four-eyes state could not "
                     "be read, so nothing was sent",
                     p.id);
        return KickoffOutcome{.execution_id = {},
                              .denial = std::nullopt,
                              .instruction_missing = false,
                              .four_eyes_held = true};
    }
    if (dispatch_result->execution_id.empty())
        return KickoffOutcome{};
    const std::string& execid = dispatch_result->execution_id;

    {
        std::lock_guard<std::mutex> lk(mu_);
        missing_written_at_.erase(p.id); // the check instruction resolves again
        in_flight_.push_back(InFlight{.phase = Phase::Check,
                                      .policy_id = p.id,
                                      .execution_id = execid,
                                      .instruction_id = frag.check_instruction,
                                      .compliance_expr = frag.check_compliance,
                                      .targets = std::move(targets),
                                      .dispatched_at = now(),
                                      .claim_gen = 0, // a scheduled check holds no claim
                                      .verify_instruction = "",
                                      .verify_compliance = "",
                                      .verify_parameters_json = "",
                                      .verify_snapshot = ""});
    }
    return KickoffOutcome{.execution_id = execid,
                          .denial = std::nullopt,
                          .instruction_missing = false,
                          .four_eyes_held = false};
}

void PolicyEvaluator::dispatch_due() {
    if (!d_.policy_store)
        return;
    // ADR-0056: due-ness is now a durable, fleet-wide single-sweeper claim —
    // exactly one replica claims (and sweeps stranded 'fixing' rows) per
    // tick. Lock-not-acquired returns an empty, non-error result (another
    // replica claimed this tick); a genuine DB error is `unexpected` and
    // MUST be treated as "skip this tick", never silently as "nothing due".
    // This durable claim also structurally closes the ABA hazard the earlier
    // in-memory last_eval_/EvalClaim generation-counter CAS (gov Gate 8) was
    // patching — that mechanism no longer exists here; see ADR-0058's
    // Consequences.
    auto claimed =
        d_.policy_store->claim_due_policies(now(), d_.default_interval_seconds,
                                            d_.fixing_stale_seconds);
    if (!claimed) {
        // sre (governance, 2026-08-24): this is the ADR's own stated worst
        // case for this store — a persistently failing claim means
        // compliance checks silently stop running fleet-wide. A warn-only
        // log with no counter left that failure mode with no alerting
        // surface at all.
        spdlog::error("policy_evaluator: claim_due_policies degraded, skipping tick: {}",
                     claimed.error());
        if (d_.metrics)
            d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", "claim"}})
                .increment();
        return;
    }
    // #3495 (governance Gate 4 unhappy-path, 2026-08-30, UP-1/UP-2):
    // Deps::should_stop is DELIBERATELY NOT checked in this loop, unlike its
    // siblings in collect_ready() (above) and every other engine's tick
    // loop. claim_due_policies just durably stamped `last_dispatched_at` for
    // EVERY policy in `claimed`, in ONE transaction, unconditionally — a
    // should_stop break here would leave the un-processed tail claimed but
    // never actually checked. An earlier version of this comment claimed
    // that was "recovered by the staleness sweep (fixing_stale_seconds)" —
    // that claim was FALSE: the sweep only resets `status='fixing'` rows
    // (mid-remediation), never `policy_dispatch_state.last_dispatched_at`.
    // The real consequence of breaking here is every claimed-but-skipped
    // policy silently reading as "already checked this interval" and not
    // being reconsidered until `default_interval_seconds` (3600s default)
    // elapses — a fleet-wide, counter-less, log-less compliance-check gap on
    // the single most common shutdown trigger (a rolling deploy), not a
    // bounded one-tick defer. DO NOT reintroduce a should_stop check here
    // without first giving claim_due_policies a way to release an unclaimed
    // tail back to "due" (a new PolicyStore method — out of scope for a
    // should_stop check). The primary #3495 fix (agent_server_->
    // Shutdown(deadline) now running before policy_eval_thread_'s join)
    // still bounds this loop's total wall time on its own: only the FIRST
    // kickoff_check() call can genuinely block on a stalled stream write —
    // once Shutdown's deadline elapses and forcibly cancels it, every
    // dispatch_fn call attempted afterward against the now-shut-down gRPC
    // server fails fast, so an un-gated loop over N claimed policies does
    // not multiply the shutdown-time cost by N.
    for (const auto& p : *claimed) {
        auto k = kickoff_check(p, DispatchOrigin::Tick); // does its own brief locking; dispatch runs without mu_
        if (!k) {
            // Governance UP-2 (2026-08-24): this policy's durable dispatch
            // claim already committed as part of `claimed`'s single
            // transaction — a degraded kickoff_check here leaves it claimed
            // but never actually dispatched, silently skipping this policy
            // for the rest of its interval. Same consequence class as the
            // claim-failure counter above; give it the same visibility. This
            // also covers a genuine InstructionStore error (ADR-0058) —
            // kickoff_check propagates it as `unexpected` the same way it
            // propagates a degraded fragment read.
            spdlog::warn("policy_evaluator: dispatch_due: kickoff_check degraded for policy {}: {}",
                        p.id, k.error());
            if (d_.metrics)
                d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", "dispatch"}})
                    .increment();
        }
    }
}

std::expected<PolicyEvaluator::KickoffOutcome, std::string>
PolicyEvaluator::evaluate_now(const std::string& policy_id) {
    if (!d_.policy_store)
        return std::unexpected("policy store not wired");
    auto p_res = d_.policy_store->get_policy(policy_id);
    if (!p_res) {
        spdlog::warn("policy_evaluator: evaluate_now: degraded policy read for {}", policy_id);
        return std::unexpected("degraded policy read for " + policy_id);
    }
    if (!*p_res)
        return KickoffOutcome{};
    // Manual, operator-triggered — bypasses the interval claim entirely (an
    // explicit "check now" request), matching the pre-ADR-0056 behavior.
    // Runs on whichever replica received the REST call; if that replica
    // dies before its own collect_ready() matures this check, it strands —
    // an accepted, narrow residual (ADR-0056 Follow-ups): the operator has
    // a natural retry action.
    //
    // Stamp the durable claim record BEFORE dispatch (claim-before-dispatch,
    // matching claim_due_policies' own claim-then-dispatch order and the
    // pre-ADR-0056 last_eval_ ordering) — kickoff_check's dispatch_fn is
    // blocking gRPC/gateway I/O; stamping after it leaves a real window
    // where a concurrent tick (this replica's background thread, or a
    // sibling replica) sees no row yet and re-dispatches before this
    // manual check's network call even returns. Stamping unconditionally,
    // even if dispatch below ends up failing, matches the original in
    // WHO consumes the interval slot: a failed manual check still consumed
    // it. It does NOT match the original in BLAST RADIUS (governance UP-1,
    // 2026-08-24): the old last_eval_ was per-replica in-memory, so a
    // failed dispatch only cost that one replica's view of the interval —
    // a sibling replica's own last_eval_ was untouched. This stamp is
    // durable and fleet-wide, so the same failure now costs every replica
    // the interval, not just one. Self-heals after one interval; tracked,
    // not fixed, in ADR-0056's Follow-ups (same class as UP-2's
    // dispatch_due() equivalent, just above).
    // If the stamp itself fails, do NOT dispatch (adversarial review,
    // 2026-08-24): the correction above only closed "dispatch succeeded but
    // the stamp was never attempted" — a failed record_dispatch call is the
    // same durable-claim-blind outcome by a different path (the operator's
    // check would still run, still return 202, and the very next automatic
    // tick would see no row and re-claim/re-dispatch it immediately). This
    // is a plain runtime store error on an authoritative write (ADR-0012
    // §1) — surface it as "did not dispatch," never as silent success.
    auto r = d_.policy_store->record_dispatch(policy_id, now());
    if (!r) {
        spdlog::warn("policy_evaluator: evaluate_now: record_dispatch failed for {}: {} — "
                    "not dispatching (would leave the durable claim blind)",
                    policy_id, r.error());
        return std::unexpected("dispatch claim failed for " + policy_id + ": " + r.error());
    }
    auto k = kickoff_check(**p_res, DispatchOrigin::Operator); // dispatch runs without mu_ held
    if (!k)
        return std::unexpected("kickoff_check degraded for " + policy_id + ": " + k.error());
    return *k;
}

PolicyEvaluator::InstructionCheck
PolicyEvaluator::authorize_instruction(const std::string& instruction_id) const {
    // No registry or no instruction store is an unavailable answer, not a verdict: an
    // unwired evaluator reads as degraded (503) here, the same fail-closed posture the
    // dispatch seam takes (`unwired`), never as an accept.
    if (!d_.instruction_store || !d_.capability_registry) {
        // A wiring defect a retry will not clear; logged so an operator can see it without
        // reading source (the 503 carries no store text).
        spdlog::error("policy_evaluator: authorize_instruction: evaluator is not wired (no "
                      "instruction store or no capability registry)");
        return {InstructionCheck::Kind::Degraded, std::nullopt, /*transient=*/false};
    }
    auto def = d_.instruction_store->get_definition(instruction_id);
    if (!def) {
        spdlog::warn("policy_evaluator: authorize_instruction: instruction store unavailable");
        return {InstructionCheck::Kind::Degraded, std::nullopt, /*transient=*/true};
    }
    if (!*def)
        return {InstructionCheck::Kind::Allowed, std::nullopt};
    auto allowed =
        authorize_policy_dispatch(*d_.capability_registry, (*def)->plugin, (*def)->action,
                                 (*def)->approval_mode);
    if (!allowed)
        return {InstructionCheck::Kind::Refused, allowed.error()};
    return {InstructionCheck::Kind::Allowed, std::nullopt};
}

PolicyEvaluator::RemediateResult
PolicyEvaluator::remediate(const std::string& policy_id,
                           const std::vector<std::string>& agent_ids) {
    // The system caller: unfiltered, nothing to authorise.
    return remediate_impl(policy_id, agent_ids, nullptr);
}

PolicyEvaluator::RemediateResult
PolicyEvaluator::remediate(const std::string& policy_id, const std::vector<std::string>& agent_ids,
                           const RemediateCaller& caller) {
    return remediate_impl(policy_id, agent_ids, &caller);
}

namespace {
/// The phase a four-eyes refusal of a fix is recorded under (see refuse_fix_for_four_eyes).
constexpr std::string_view kFourEyesFixPhase = "fix";
} // namespace

std::optional<PolicyEvaluator::RemediateResult> PolicyEvaluator::refuse_fix_for_four_eyes(
    const std::string& policy_id, const std::string& fix_instruction,
    const std::vector<std::string>& targets, const RemediateCaller* caller,
    const std::string& snapshot) {
    if (!d_.four_eyes_refusal || !d_.instruction_store)
        return std::nullopt;
    // A failed read or a deleted instruction is left to the dispatch path, which reports both
    // with its own answer (degraded, or `instruction_missing`); four-eyes plays no part in it.
    auto def_result = d_.instruction_store->get_definition(fix_instruction);
    if (!def_result || !*def_result)
        return std::nullopt;
    const auto& def = **def_result;
    // The G01 dispatch seam first: a fix it refuses (gated, destructive, reserved, an approval
    // mode other than auto, ...) is refused by the dispatch path under that reason, whether or
    // not four-eyes enforces. Four-eyes would not lift it, so reporting it as fix_blocked_four_eyes
    // would say it returns once four-eyes allows it, which is false. An unwired registry is that
    // path's too.
    if (!d_.capability_registry || !authorize_policy_dispatch(*d_.capability_registry, def.plugin,
                                                              def.action, def.approval_mode))
        return std::nullopt;
    const auto four_eyes = d_.four_eyes_refusal(def.plugin, def.action);
    if (!four_eyes)
        return std::nullopt;
    // WP06 F4: the authorised-pair snapshot is compared and COUNTED here, before every return
    // below, as dispatch_instruction counts it before the gate and the operator: every exit of
    // this function returns, so the dispatch seam's own count is never reached for the same
    // request, and a repointed fix is counted once whether four-eyes is enforcing or not.
    std::string approved_plugin;
    std::string approved_action;
    const auto snapshot_state = compare_snapshot(snapshot, fix_instruction, def.plugin, def.action,
                                                 &approved_plugin, &approved_action);
    count_snapshot_state(d_.metrics, snapshot_state, kFourEyesFixPhase);

    RemediateResult out;
    out.four_eyes = *four_eyes;
    // The operator first, then the snapshot, then an unreadable four-eyes state (PR #10923
    // review): a caller the fix is forbidden to, or a repointed fix, gets its own final answer
    // even while the state cannot be read, and only a fix that would otherwise run is held
    // with the retryable answer. The operator first: a refusal for any other reason keeps its own
    // answer, and an operator who may not run the fix causes no status write. While four-eyes is
    // enforcing the dry run itself answers `second_person_required` for an operator who holds the
    // grant, unless the kill switch was read as off for the fix on every OS (then it answers
    // `kill_switched`). An operator caller with no authoriser wired fails closed (503, not
    // retryable), as dispatch_instruction does.
    if (caller && !caller->authorize) {
        out.four_eyes.reset();
        out.caller_refusal = CallerRefusal{503, "operator authorization is not available", false};
        out.error = "operator not authorized for the fix instruction";
        return out;
    }
    if (caller) {
        if (auto refusal = caller->authorize(fix_instruction, def.plugin, def.action);
            refusal &&
            refusal->denial_reason !=
                detail::to_string(detail::DispatchDenialReason::SecondPersonRequired) &&
            refusal->denial_reason !=
                detail::to_string(detail::DispatchDenialReason::FourEyesStateUnknown)) {
            out.four_eyes.reset();
            out.caller_refusal = std::move(*refusal);
            out.error = "operator not authorized for the fix instruction";
            return out;
        }
    }
    // WP06 F4: the authorised-pair snapshot outranks four-eyes (owner ruling 2026-12-20). A fix
    // whose definition no longer matches the pair the author was authorised for (or whose
    // fragment has no snapshot) would not run once four-eyes allows it either, so it is refused
    // under the snapshot reason (counted above) and its audit row names the approved pair,
    // exactly as dispatch_instruction does.
    if (snapshot_state == SnapshotState::Match &&
        *four_eyes == detail::DispatchDenialReason::FourEyesStateUnknown) {
        // A failed read of the four-eyes state, not a verdict on the fix: nothing is written.
        count_four_eyes_automation_refusal(d_.metrics, "policy_remediation", *four_eyes);
        out.degraded = true;
        out.error = "the four-eyes state could not be read, so the fix was not sent; try again";
        return out;
    }
    DispatchInstructionResult r;
    r.denied_plugin = def.plugin;
    r.denied_action = def.action;
    if (snapshot_state != SnapshotState::Match) {
        r.denial = PolicyDispatchDenial{snapshot_state == SnapshotState::Mismatch
                                            ? PolicyDispatchDenialReason::InstructionPairMismatch
                                            : PolicyDispatchDenialReason::SnapshotMissing};
        r.approved_plugin = approved_plugin;
        r.approved_action = approved_action;
        out.four_eyes.reset();
    } else {
        count_four_eyes_automation_refusal(d_.metrics, "policy_remediation", *four_eyes);
        r.denial = PolicyDispatchDenial{PolicyDispatchDenialReason::FixBlockedFourEyes};
    }

    // No claim is taken, so the `blocked` write is mark_blocked's UNCLAIMED-ONLY mode: it writes
    // only a row that is `non_compliant` or already `blocked` (a compliant, unknown, error or
    // unchecked device named in `agent_ids` keeps its status: nothing was sent), and its own
    // statement leaves alone a row whose remediation claim is live
    // (claim_remediation sets only the claim columns, never the status, so a row another
    // remediation has just claimed is not yet `fixing`), or whose retry cap is reached (four-eyes
    // allowing the fix would not make it run again). Such a row keeps the answer of the
    // remediation that owns it. The guard is in the write, so a claim taken after this point is
    // never overwritten either.
    // record_denial writes the status rows and then the policy.dispatch audit row; no claim is
    // held here, so there is nothing to release in between. The phase is the named constant so
    // that the G01 gate's own fix refusal (below, in remediate_impl) stays the one literal site
    // tests/test_policy_dispatch_wiring_lexical.py pins; this site is pinned by the [four_eyes]
    // cases in test_policy_evaluator.cpp.
    record_denial(policy_id, kFourEyesFixPhase, targets, r, DispatchOrigin::Operator,
                  std::nullopt, d_.fixing_stale_seconds);
    out.denial = r.denial;
    out.error = "policy dispatch refused";
    return out;
}

PolicyEvaluator::RemediateResult
PolicyEvaluator::remediate_impl(const std::string& policy_id,
                                const std::vector<std::string>& agent_ids,
                                const RemediateCaller* caller) {
    RemediateResult out;
    if (!d_.policy_store) {
        out.error = "policy store unavailable";
        out.degraded = true;
        return out;
    }
    auto p_res = d_.policy_store->get_policy(policy_id);
    if (!p_res) {
        out.error = "policy store degraded — try again";
        out.degraded = true;
        return out;
    }
    if (!*p_res) {
        out.error = "policy not found";
        return out;
    }
    const Policy& p_ref = **p_res;
    auto frag_res = d_.policy_store->get_fragment(p_ref.fragment_id);
    if (!frag_res) {
        out.error = "policy store degraded — try again";
        out.degraded = true;
        return out;
    }
    if (!*frag_res || (*frag_res)->fix_instruction.empty()) {
        out.error = "policy has no remediation pathway (fragment defines no fix_instruction)";
        return out;
    }
    const PolicyFragment& frag_ref = **frag_res;
    // p/frag below keep the original body's pointer-like access working
    // (arrow syntax) without renaming every subsequent use.
    const Policy* p = &p_ref;
    const PolicyFragment* frag = &frag_ref;

    std::vector<std::string> targets;
    if (agent_ids.empty()) {
        auto statuses = d_.policy_store->get_policy_agent_statuses(policy_id);
        if (!statuses) {
            // ADR-0036: a degraded read must not resolve to "0 non-compliant
            // agents" — that would silently remediate nobody when the
            // operator asked to fix everyone non-compliant.
            out.error = "policy store degraded — could not determine remediation targets";
            out.degraded = true;
            return out;
        }
        for (const auto& s : *statuses)
            if (s.status == "non_compliant")
                targets.push_back(s.agent_id);
    } else {
        // Confused-deputy guard (gov sec-MEDIUM): a caller-supplied agent list
        // must be intersected with the policy's own scope. Otherwise a
        // Policy:Execute holder could dispatch the fragment's fix instruction to
        // arbitrary fleet agents the policy never targets.
        //
        // #4981 PR-1 B6: `degrade_reason` distinguishes "the policy's scope
        // genuinely matched nobody" from "the scope evaluation itself could
        // not be trusted" (a presence/store degradation) — without this, an
        // operator sees the same generic refusal for both, and the latter
        // reads as a much less actionable message than it should.
        std::string degrade_reason;
        auto scoped = resolve_targets(*p, &degrade_reason);
        std::set<std::string> allowed(scoped.begin(), scoped.end());
        for (const auto& a : agent_ids)
            if (allowed.count(a))
                targets.push_back(a);
        if (targets.empty()) {
            out.error = degrade_reason.empty()
                          ? "no in-scope agents to remediate (requested agents are outside the "
                            "policy's scope)"
                          : "could not determine the policy's scope (" + degrade_reason +
                                ") — remediation target resolution aborted, not evaluated as "
                                "empty";
            // #4981 PR-1 adversarial-review MEDIUM fix: a degraded scope
            // evaluation is an infrastructure fault, not an operator denial —
            // route this the same way every other degraded read in this
            // function already does (out.degraded = true -> 503/"error",
            // not 400/"denied"). Without this, the message above correctly
            // NAMED the degradation but the REST route still answered
            // 400 audited as "denied", exactly the false-classification
            // class ADR-0036 exists to close.
            if (!degrade_reason.empty())
                out.degraded = true;
            return out;
        }
    }
    // WP06 F4 (F1): the fix reaches only the devices the operator may execute on. Decided BEFORE
    // any claim is taken, so a device the operator cannot see is never claimed, and never marked.
    // present-empty is none; only a null `visible` is unfiltered.
    if (caller && caller->visible.has_value()) {
        targets = authz::filter_to_scope(targets, caller->visible);
        if (targets.empty()) {
            out.error = "no in-scope agents to remediate (outside your visible device scope)";
            return out;
        }
    }
    if (targets.empty()) {
        out.error = "no non_compliant agents to remediate";
        return out;
    }

    // Four-eyes P2 (ADR-1009, owner ruling D2 A): while four-eyes is enforcing, a fix that changes
    // a device is refused HERE, before `claim_remediation`, so no claim is taken and nothing is
    // sent. The chokepoint would refuse the send anyway; this keeps the claim untouched and writes
    // the typed `fix_blocked_four_eyes` status. A check or post-fix check that changes a device is
    // refused at the dispatch seam instead (`check_blocked_four_eyes`); one that only reads runs.
    if (auto refused = refuse_fix_for_four_eyes(policy_id, frag->fix_instruction, targets, caller,
                                                frag->instruction_pairs))
        return std::move(*refused);

    // HA WS-3 3.4: claim BEFORE dispatch via a durable per-(policy,agent) CAS
    // in PolicyStore, replacing the old process-local `remediating_`/
    // `ReservationGuard` reservation (ADR-2002 §6 finding 6a) — that guard
    // only ever covered same-process concurrency (two REST calls landing on
    // THIS replica); a sibling replica's independent remediate() call for
    // the same policy had no shared state to see and would dispatch a
    // second, genuinely duplicate fix, double-incrementing
    // update_agent_status's fix_attempt_count on a fix instruction that may
    // not be idempotent. The durable claim closes that gap: it is visible to
    // every replica immediately, per agent (finer-grained than the old
    // per-policy guard), and the SAME `fixing_stale_seconds` window
    // claim_due_policies' own stranded-fixing sweep uses ages it out if the
    // claiming replica dies mid-flight (see collect_ready()'s FixWait
    // maturation and the sweep itself for the two release paths).
    auto claim_result =
        d_.policy_store->claim_remediation(policy_id, targets, d_.fixing_stale_seconds);
    if (!claim_result) {
        out.error = "policy store degraded — could not claim remediation targets";
        out.degraded = true;
        if (d_.metrics)
            // Distinct from dispatch_due's "claim" phase (line ~415, the leader-driven
            // claim_due_policies degrade): this is the operator-synchronous remediation
            // claim, a different failure site — keep them separately countable.
            d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", "remediate_claim"}})
                .increment();
        return out;
    }
    const std::vector<std::string>& claimed = claim_result->ids;
    const int64_t claim_gen = claim_result->generation;
    if (claimed.empty()) {
        // Every requested target is either already mid-remediation (a live
        // claim — this replica or another) or has already exhausted its
        // retry cap — claim_remediation's WHERE guard cannot distinguish the
        // two without a second query (out of scope for this slice; tracked
        // as a follow-up), so this message states BOTH possible causes
        // honestly (agentic-first A4) rather than the misleading "already in
        // flight" alone, which would tell a capped, no-longer-in-flight
        // caller to retry forever. MUST keep the exact substring "already in
        // flight" — compliance_routes.cpp's handler classifies it to a 409,
        // and that contract must not change underneath it.
        out.error = "remediation already in flight or retry cap reached for this policy";
        return out;
    }

    // safe-1: from here until the fix is sent, the guard releases the claim on every way out,
    // except once the send may have started (UP-g8-1): `send_started` is declared first so it
    // outlives the guard that reads it.
    bool send_started = false;
    RemediationClaimGuard claim_guard(*d_.policy_store, d_.metrics, policy_id, claimed, claim_gen);
    claim_guard.watch_send(&send_started);

    auto fix_params = build_params(frag->fix_parameters, p->inputs);
    std::string verify_instr = !frag->post_check_instruction.empty() ? frag->post_check_instruction
                                                                     : frag->check_instruction;
    std::string verify_cel =
        !frag->post_check_compliance.empty() ? frag->post_check_compliance : frag->check_compliance;
    auto verify_params = build_params(
        !frag->post_check_parameters.empty() ? frag->post_check_parameters : frag->check_parameters,
        p->inputs);

    // Dispatch the fix to the CLAIMED subset only (never the full `targets`
    // — a target the claim above did not win must never be dispatched to).
    // dispatch_instruction must run without mu_ held.
    auto dispatch_result =
        dispatch_instruction(frag->fix_instruction, fix_params, claimed, "fix",
                             frag->instruction_pairs,
                             caller ? &caller->authorize : nullptr, &send_started);
    if (!dispatch_result) {
        // Dispatch never happened — release every claim so it does not sit
        // orphaned until the stale window expires.
        claim_guard.release("after a dispatch error");
        out.degraded = true;
        // Gate 3 ARCH-1: dispatch_result.error() carries raw PQerrorMessage() text on a
        // genuine DB failure — genericized here at the source so both consumers
        // (compliance_routes.cpp's audit row AND its POST /api/policies/:id/remediate
        // response body, both of which echo `out.error` verbatim) get the fix for free.
        out.error = yuzu::server::genericize_db_error("PolicyEvaluator::remediate dispatch",
                                                       dispatch_result.error());
        return out;
    }
    if (dispatch_result->caller_refusal) {
        // WP06 F1: the operator may not run the fix. NOTHING is written to any agent's row (their
        // status says nothing about this attempt), and the claims are released unchanged so an
        // authorised caller is not told the targets are in flight.
        claim_guard.release("after a refused caller");
        out.caller_refusal = std::move(dispatch_result->caller_refusal);
        out.error = "operator not authorized for the fix instruction";
        return out;
    }
    if (dispatch_result->instruction_missing) {
        // WP06 F4 (D3): the fix instruction was deleted. Write the `error` FIRST, fenced on this
        // claim's generation while the claim is still held (the same order as a refusal), then
        // release. The route answers with its own 409 (reason instruction_missing), decided on
        // `instruction_missing`, never on the text below.
        write_error_verdicts(policy_id, claimed,
                             R"({"phase":"fix","result":"instruction_missing"})", claim_gen);
        claim_guard.release("after a missing fix instruction");
        out.instruction_missing = true;
        out.error = "fix dispatch failed (unknown instruction or no agents)";
        return out;
    }
    if (dispatch_result->four_eyes_held) {
        // Four-eyes P2: the send gate could not read the four-eyes state. Nothing was sent or
        // written; the claims are released unchanged, as refuse_fix_for_four_eyes answers it.
        claim_guard.release("after a four-eyes state that could not be read");
        out.four_eyes = detail::DispatchDenialReason::FourEyesStateUnknown;
        out.degraded = true;
        out.error = "the four-eyes state could not be read, so the fix was not sent; try again";
        return out;
    }
    if (dispatch_result->denial) {
        // Refused (G01), or by four-eyes at the send (fix_blocked_four_eyes). Write `blocked`
        // FIRST, fenced on this claim's generation while the claim is still held, then release:
        // releasing first would leave a window in which a sibling replica or an operator reclaims
        // the row and an unfenced write overwrites their `fixing`. Fenced, the write matches no row
        // after a reclaim. The audit row is written after the release: AuditStore::log is
        // synchronous and can wait on the pool, and the claim must not be held across it.
        const auto pending = record_denial_status(policy_id, "fix", claimed, *dispatch_result,
                                                  DispatchOrigin::Operator, claim_gen);
        claim_guard.release("after a refused dispatch");
        emit_denial_audit(pending);
        // Not a store failure: `degraded` stays false. The message is neutral; the route
        // answers on `denial`.
        out.denial = dispatch_result->denial;
        if (dispatch_result->denial->reason == PolicyDispatchDenialReason::FixBlockedFourEyes)
            out.four_eyes = detail::DispatchDenialReason::SecondPersonRequired;
        out.error = "policy dispatch refused";
        return out;
    }
    if (dispatch_result->execution_id.empty()) {
        claim_guard.release("after an empty dispatch");
        out.error = "fix dispatch failed (unknown instruction or no agents)";
        return out;
    }
    // The fix was sent: the delivered ids' claims now belong to the FixWait entry below, and the
    // undelivered ones are released by id. Nothing may release the whole claim after this point.
    claim_guard.disarm();
    const auto& execid = dispatch_result->execution_id;

    // fold-in #3 (PR #3939 review, #3424/#3511): `.sent` is a COUNT, not a
    // set — recompute the DELIVERED subset from the outcome's per-id fields.
    std::vector<std::string> delivered = compute_delivered(claimed, dispatch_result->outcome);
    std::vector<std::string> not_delivered;
    {
        std::unordered_set<std::string> delivered_set(delivered.begin(), delivered.end());
        for (const auto& a : claimed)
            if (!delivered_set.count(a))
                not_delivered.push_back(a);
    }
    if (!not_delivered.empty()) {
        // Release WITHOUT touching fix_attempt_count (ADR-2002 §6 finding
        // 6a(ii)): a failed DELIVERY must never burn a capped retry attempt.
        auto rel = d_.policy_store->release_remediation_claim(policy_id, not_delivered, claim_gen);
        if (!rel) {
            spdlog::warn("policy_evaluator: remediate: failed to release claim for {} "
                        "not-delivered target(s) of policy {}: {}",
                        not_delivered.size(), policy_id, rel.error());
            if (d_.metrics)
                d_.metrics
                    ->counter("yuzu_server_policy_eval_errors_total",
                              {{"phase", "remediate_release"}})
                    .increment();
        }
    }

    // Now mark fixing (increments the attempt counter; >3 auto-transitions to
    // error) — DELIVERED targets only.
    for (const auto& tgt : delivered) {
        auto r = d_.policy_store->update_agent_status(policy_id, tgt, "fixing", "", claim_gen);
        if (!r)
            spdlog::warn("policy_evaluator: remediate: failed to mark {} fixing for policy {}: {}",
                        onbehalf::sanitize_for_log(tgt, 128), policy_id, r.error());
        else if (!*r && d_.metrics)
            // fenced no-op — a sibling reclaimed this row between our claim and
            // this write (see PolicyStore::update_agent_status); visible so a
            // mis-threaded gen does not silently vanish every remediation.
            d_.metrics->counter("yuzu_server_policy_remediation_fence_skip_total").increment();
    }

    if (!delivered.empty()) {
        std::lock_guard<std::mutex> lk(mu_);
        in_flight_.push_back(InFlight{.phase = Phase::FixWait,
                                      .policy_id = policy_id,
                                      .execution_id = execid,
                                      .instruction_id = frag->fix_instruction,
                                      .compliance_expr = "",
                                      .targets = delivered,
                                      .dispatched_at = now(),
                                      .claim_gen = claim_gen,
                                      .verify_instruction = std::move(verify_instr),
                                      .verify_compliance = std::move(verify_cel),
                                      .verify_parameters_json = map_to_json_obj(verify_params),
                                      .verify_snapshot = frag->instruction_pairs});
    }
    out.ok = true;
    out.execution_id = execid;
    // Honest count (agentic-first A4): a claimed-but-not-delivered target
    // (offline/not_sent, released above without burning a retry attempt) was
    // NOT remediated by this call — counting it here would overstate the
    // result to the caller.
    out.agents = static_cast<int>(delivered.size());
    return out;
}

void PolicyEvaluator::collect_ready() {
    int64_t t = now();
    std::vector<InFlight> ready;
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<InFlight> keep;
        for (auto& f : in_flight_) {
            if (t - f.dispatched_at >= d_.grace_seconds)
                ready.push_back(std::move(f));
            else
                keep.push_back(std::move(f));
        }
        in_flight_.swap(keep);
    }

    for (auto& f : ready) {
        // #3495: bounds how many MORE ready items this call processes once
        // shutdown begins — an item already being processed below still
        // finishes cleanly. Unlike dispatch_due()'s loop (below — see its
        // comment for why THAT one does NOT get a should_stop check), this
        // is safe to defer: `ready` is already per-replica, in-memory-only
        // state (see this file's header doc), with no durable claim behind
        // it. Governance Gate 4 unhappy-path (2026-08-30, UP-3) sharpened
        // the consequence: this is a REAL loss on the routine graceful-
        // shutdown path (not merely a restatement of ordinary restart loss —
        // a graceful shutdown happens far more often than a crash), but it
        // is a BOUNDED one: a dropped Check-phase item's stale verdict is
        // superseded the next time this same policy comes due (at most
        // `default_interval_seconds`); a dropped FixWait-phase item's
        // verify-dispatch is skipped, leaving `status='fixing'` until the
        // `fixing_stale_seconds` sweep resets it, then the next interval's
        // Check re-establishes the true state. Neither case silently
        // fleet-wide-skips checking the way an equivalent break in
        // dispatch_due() would.
        if (d_.should_stop && d_.should_stop()) {
            spdlog::info("policy_evaluator: collect_ready stopping early on shutdown - "
                         "remaining ready item(s) deferred");
            break;
        }
        // Item-level failure domain: `f` was moved out of in_flight_ above, so an escape would
        // also abort every later ready item. Log + count + move on (the item is NOT retried;
        // its policy re-evaluates at its next interval). Fail-closed: nothing is recorded as
        // compliant here.
        bool item_restricted = false;
        try {
        if (d_.before_item_hook)
            d_.before_item_hook(f.policy_id);
        // Degrade → empty (ADR-0039 deny-or-benign): a transient read failure
        // reads as "no terminal response yet", the same as a genuinely slow
        // agent — verdict_for() below already treats an unmatched target as
        // "unknown", never a fabricated compliant/drifted verdict.
        // #4990, #9402: the verdict and the first bytes of a check's output (`make_check_result`)
        // are served by the compliance routes and MCP to readers below the Forensics tier.
        // The Check phase reads the answer through `policy_verdict_read` and reduces a
        // Forensics-tier row to its verdict: `policy_status.check_result` holds the fixed
        // `kRestrictedCheckResult`, never the output, and no log line, audit row or metric label
        // carries any of it (`policy_restricted_verdict.hpp`). That is the ONE call of the factory
        // (tests/test_response_store_read_tripwire.py, CHECK 2c). A check of a plugin on the
        // Forensics securable is not dispatched at all: every such action carries an execute gate,
        // so `dispatch_instruction` refuses it and the targets show `blocked`; the same holds for
        // `certificates.scan`, `certificates.walk` and `certificates.delete`. A check of an
        // ungated Forensics-tier action (the `certificates` read actions `list`, `details`,
        // `discover` and `protocols`, `imprint.status`, and `interaction.survey_result`) is dispatched and scored;
        // `interaction.survey_cancel` is refused as destructive. The FixWait phase reads no
        // verdict from an answer: its read excludes the Forensics plugins outright.
        const auto tier = f.phase == Phase::Check
                              ? ResponseTierFilter::policy_verdict_read(d_.forensics_plugins)
                          : d_.forensics_plugins
                              ? ResponseTierFilter::exclude(*d_.forensics_plugins, authz::deny_all())
                              : ResponseTierFilter::refuse_unwired();
        auto rows = d_.response_store
                        ? d_.response_store->query_by_execution(f.execution_id, tier)
                              .value_or(std::vector<StoredResponse>{})
                        : std::vector<StoredResponse>{};
        item_restricted = std::ranges::any_of(rows, [&](const StoredResponse& r) {
            return stored_row_is_restricted(d_.forensics_plugins, r.plugin);
        });
        auto best = latest_per_agent(rows);

        if (f.phase == Phase::Check) {
            for (const auto& tgt : f.targets) {
                // F6: `f` was already moved out of in_flight_, so an exception escaping this
                // body would silently drop every LATER target (their verdict never recorded,
                // never retried). Each target is therefore its own failure domain: whatever
                // throws (a hostile response, a throwing store write) skips THAT target only.
                bool restricted = item_restricted;
                try {
                    auto it = best.find(tgt);
                    restricted = it != best.end() &&
                                 stored_row_is_restricted(d_.forensics_plugins, it->second.plugin);
                    std::string status, cr;
                    if (it == best.end() || it->second.status == kStatusRunning) {
                        status = "unknown"; // no terminal response within the grace window
                    } else {
                        // The response is agent-supplied. A response that cannot be evaluated
                        // degrades THIS target to the existing fail-closed "error" verdict and
                        // is counted by reason. std::bad_alloc is NOT an evaluation verdict
                        // (a transient resource fault would overwrite a good verdict with
                        // `error`): it propagates to the per-target handler below, which logs
                        // and skips the target so its previous status stands.
                        std::string why;
                        try {
                            if (d_.before_evaluate_hook)
                                d_.before_evaluate_hook(tgt);
                            status = verdict_for(it->second, f.policy_id, f.instruction_id,
                                                 f.compliance_expr, d_.instruction_store, &why);
                            cr = restricted ? std::string(kRestrictedCheckResult)
                                            : make_check_result(it->second);
                        } catch (const std::bad_alloc&) {
                            throw;
                        } catch (const std::exception& e) {
                            spdlog::warn("policy_evaluator: policy {} check {} response from "
                                         "agent {} could not be evaluated ({}); verdict=error",
                                         f.policy_id, f.instruction_id, onbehalf::sanitize_for_log(tgt, 128),
                                         exception_text_for_log(restricted, e));
                            status = "error";
                            // Evidence for the operator, without echoing the response that
                            // could not be evaluated.
                            cr = restricted ? std::string(kRestrictedCheckResult)
                                            : std::string(R"({"reason":"unevaluable_response"})");
                            why = "exception";
                        }
                        if (!why.empty() && d_.metrics)
                            d_.metrics
                                ->counter("yuzu_server_policy_unevaluable_responses_total",
                                          {{"reason", why}})
                                .increment();
                    }
                    if (d_.policy_store) {
                        // Shared Check-phase write: a REMEDIATION verify entry
                        // carries claim_gen != 0 and its verdict is fenced on it
                        // (a sibling may have reclaimed while the verify was in
                        // flight); an ordinary DETECTION entry carries 0 and writes
                        // unconditionally.
                        std::optional<int64_t> gen =
                            f.claim_gen != 0 ? std::optional<int64_t>(f.claim_gen) : std::nullopt;
                        auto r = d_.policy_store->update_agent_status(f.policy_id, tgt, status, cr,
                                                                      gen);
                        if (!r)
                            spdlog::warn("policy_evaluator: update_agent_status failed: {}",
                                         r.error());
                        else {
                            // The policy is writing real verdicts again: an earlier lost
                            // error-verdict write no longer stands.
                            clear_unwritten(f.policy_id, {tgt});
                            if (!*r && d_.metrics)
                                d_.metrics->counter("yuzu_server_policy_remediation_fence_skip_total")
                                    .increment();
                        }
                    }
                    if (d_.metrics)
                        d_.metrics
                            ->counter("yuzu_server_policy_verdicts_total", {{"status", status}})
                            .increment();
                } catch (const std::exception& e) {
                    spdlog::error("policy_evaluator: policy {} target {} skipped, check-phase "
                                  "evaluation threw: {}",
                                  f.policy_id, onbehalf::sanitize_for_log(tgt, 128),
                                  exception_text_for_log(restricted, e));
                    if (d_.metrics)
                        d_.metrics
                            ->counter("yuzu_server_policy_eval_errors_total",
                                      {{"phase", "collect_target"}})
                            .increment();
                } catch (...) {
                    spdlog::error("policy_evaluator: policy {} target {} skipped, check-phase "
                                  "evaluation threw a non-std exception",
                                  f.policy_id, onbehalf::sanitize_for_log(tgt, 128));
                    if (d_.metrics)
                        d_.metrics
                            ->counter("yuzu_server_policy_eval_errors_total",
                                      {{"phase", "collect_target"}})
                            .increment();
                }
            }
        } else { // Phase::FixWait — fix dispatched; failures error out, the rest go to verify.
            // HA WS-3 3.4: this FixWait entry maturing is the normal,
            // replica-local release path for the durable claim
            // remediate() took on these targets — the dispatching replica
            // is the only holder of this in-memory entry, so this stays
            // per-replica with nothing to coordinate (same reasoning as
            // update_agent_status's own per-replica FixWait writes below).
            // Released unconditionally, BEFORE the verify dispatch and
            // regardless of the fix's own outcome: whether a target's fix
            // failed (-> 'error' below) or succeeds (-> verify), its
            // remediation attempt is over either way, and a later
            // legitimate remediate() call for the same agent must not be
            // refused as "already in flight" by a claim this evaluator no
            // longer needs.
            if (d_.policy_store) {
                auto rel =
                    d_.policy_store->release_remediation_claim(f.policy_id, f.targets, f.claim_gen);
                if (!rel)
                    spdlog::warn("policy_evaluator: collect_ready: failed to release remediation "
                                "claim for policy {}: {}",
                                f.policy_id, rel.error());
            }
            // The claim generation this entry owns (0 = none), the fence of every write below.
            const std::optional<int64_t> gen =
                f.claim_gen != 0 ? std::optional<int64_t>(f.claim_gen) : std::nullopt;
            std::vector<std::string> verify_targets;
            std::vector<std::string> fix_failed;
            for (const auto& tgt : f.targets) {
                auto it = best.find(tgt);
                if (it != best.end() && is_terminal_failure(it->second.status)) {
                    fix_failed.push_back(tgt);
                    if (d_.metrics)
                        d_.metrics
                            ->counter("yuzu_server_policy_eval_errors_total", {{"phase", "fix"}})
                            .increment();
                } else {
                    verify_targets.push_back(tgt);
                }
            }
            // One batched write, fenced: a sibling that reclaimed after our release above keeps
            // its fresh 'fixing' (counted as a fence skip).
            write_error_verdicts(f.policy_id, fix_failed, R"({"phase":"fix","result":"failed"})",
                                 gen);
            if (!verify_targets.empty()) {
                auto vparams = params_from_json_obj(f.verify_parameters_json);
                auto result = dispatch_instruction(f.verify_instruction, vparams, verify_targets,
                                                   "verify", f.verify_snapshot);
                if (result && result->denial) {
                    // Refused (G01). The fix already ran and is not undone: the targets leave
                    // `fixing` and become `blocked` (phase verify). The claim was released
                    // above with its generation unchanged, so the write is fenced on it. This
                    // must not take the error arm below and is not counted in
                    // `yuzu_server_policy_eval_errors_total{phase="verify"}`: a refusal is not
                    // a failed dispatch.
                    record_denial(f.policy_id, "verify", verify_targets, *result,
                                  DispatchOrigin::Tick,
                                  f.claim_gen != 0 ? std::optional<int64_t>(f.claim_gen)
                                                   : std::nullopt);
                } else if (result && result->four_eyes_held) {
                    // Four-eyes P2 (CA-M1): the post-fix check changes a device and the four-eyes
                    // state could not be read. Nothing is sent and nothing is written: the fix
                    // ran and its claim was released above, so the targets stay `fixing` until
                    // the stranded-fixing sweep returns them to `unknown` (fixing_stale_seconds)
                    // and the next check scores them. Counted in the automation refusal counter.
                    spdlog::warn("policy_evaluator: post-fix check for policy {} held: the "
                                 "four-eyes state could not be read, so nothing was sent",
                                 f.policy_id);
                } else if (result && result->instruction_missing) {
                    // WP06 F4 (D3): the post-fix check's instruction was deleted. Named as such
                    // (not folded into dispatch_failed), batched and fenced on the claim.
                    write_error_verdicts(f.policy_id, verify_targets,
                                         R"({"phase":"verify","result":"instruction_missing"})", gen);
                    if (d_.metrics)
                        for (std::size_t i = 0; i < verify_targets.size(); ++i)
                            d_.metrics
                                ->counter("yuzu_server_policy_eval_errors_total",
                                          {{"phase", "verify"}})
                                .increment();
                } else if (result && !result->execution_id.empty()) {
                    std::lock_guard<std::mutex> lk(mu_);
                    in_flight_.push_back(InFlight{.phase = Phase::Check,
                                                  .policy_id = f.policy_id,
                                                  .execution_id = result->execution_id,
                                                  .instruction_id = f.verify_instruction,
                                                  .compliance_expr = f.verify_compliance,
                                                  .targets = verify_targets,
                                                  .dispatched_at = now(),
                                                  // propagate the claim gen so the
                                                  // verify verdict write (:790) stays
                                                  // fenced on it.
                                                  .claim_gen = f.claim_gen,
                                                  .verify_instruction = "",
                                                  .verify_compliance = "",
                                                  .verify_parameters_json = "",
                                                  .verify_snapshot = ""});
                } else if (d_.policy_store) {
                    // A store-unavailable verify dispatch is a transient infra failure, not
                    // a genuine post-fix verification failure — the result JSON records which
                    // it was rather than collapsing both into the same "dispatch_failed".
                    const char* result_tag = !result ? "store_unavailable" : "dispatch_failed";
                    write_error_verdicts(f.policy_id, verify_targets,
                                         std::format(R"({{"phase":"verify","result":"{}"}})",
                                                     result_tag),
                                         gen);
                    if (d_.metrics)
                        for (std::size_t i = 0; i < verify_targets.size(); ++i)
                            d_.metrics
                                ->counter("yuzu_server_policy_eval_errors_total",
                                          {{"phase", "verify"}})
                                .increment();
                }
            }
        }
        } catch (const std::exception& e) {
            spdlog::error("policy_evaluator: collect_ready item for policy {} skipped: {}",
                          f.policy_id, exception_text_for_log(item_restricted, e));
            if (d_.metrics)
                d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_item"}})
                    .increment();
        } catch (...) {
            spdlog::error("policy_evaluator: collect_ready item for policy {} skipped: "
                          "non-std exception",
                          f.policy_id);
            if (d_.metrics)
                d_.metrics->counter("yuzu_server_policy_eval_errors_total", {{"phase", "collect_item"}})
                    .increment();
        }
    }
}

void PolicyEvaluator::tick(bool dispatch_due_allowed) {
    // collect_ready() ALWAYS runs on its owning replica (WS-3 3.2, PR #4134 review):
    // it is the ONLY production path that matures an in-flight Check/FixWait record —
    // created by the operator-synchronous evaluate_now()/remediate() REST handlers,
    // which run on whichever replica received the call — to a terminal verdict. It is
    // replica-local + in-memory and takes no durable claim needing fencing, so gating
    // it would strand an accepted operator remediation as `fixing` forever on any
    // non-leader (the two-dispatch-planes rule: never fence an operator-synchronous
    // path). Only dispatch_due() — the leader-owned durable due-policy scheduling
    // (ADR-0056 claim_due_policies) — is fenced, via `dispatch_due_allowed`.
    collect_ready();
    if (dispatch_due_allowed)
        dispatch_due();
    prune_and_publish_unwritten(); // an entry for a policy that never writes again ages out
    sweep_missing_marks();
}

void PolicyEvaluator::sweep_missing_marks() {
    // cpp-g8-3: a mark past its window suppresses nothing, and a deleted policy's mark is never
    // cleared by a later dispatch, so the tick drops every mark past the window. A write in
    // progress keeps its mark.
    const auto t = steady_now();
    std::lock_guard<std::mutex> lk(mu_);
    std::erase_if(missing_written_at_, [t](const auto& kv) {
        return kv.second != kMissingWriteInProgress && t - kv.second >= kMissingRewriteSeconds;
    });
}

} // namespace yuzu::server
