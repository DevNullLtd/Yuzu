#include "guardian_push_builder.hpp"

#include "guardian_push_intent.hpp" // mint_push_id / push_targets_digest (defined at the end)

#include "guardian_rule_spec.hpp" // dangerous_enforce_in_spec (H1 push backstop)
#include "mcp_jsonrpc.hpp"        // json_exceeds_depth / kMcpMaxJsonDepth (depth guard)
#include "sha256_hex.hpp"        // the checked SHA-256 (nullopt on a provider failure)
#include "yuzu/metrics.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <exception>
#include <mutex>
#include <optional>
#include <utility>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <yuzu/log_token.hpp> // log_id_token / log_key_token
#include <yuzu/server/auth.hpp> // AuthManager::random_bytes / bytes_to_hex (the push id)

namespace yuzu::server::guardian {

namespace {

// One process-wide RuleExclusionSampler instance, shared by every push call
// site in this process (same posture as the pre-#4497 shared sampler it
// replaces). See RuleExclusionSampler's doc comment in guardian_push_builder.hpp
// for the full behavior contract, the recorded design decision, and its
// accepted eviction/burst limitation - this comment intentionally does not
// restate it.
RuleExclusionSampler g_exclusion_sampler;

std::string to_lower(std::string_view s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

// Canonical OS token for matching. The agent reports kAgentOs
// ("windows" | "linux" | "darwin"); rule authors write os_target "macos". Map
// darwin->macos so a macOS rule matches a Darwin agent, and lower-case so the
// match is case-insensitive. Compared for EXACT equality (not substring) so a
// short/ambiguous target like "win" cannot spuriously match "darwin" (#1209).
std::string normalize_os(std::string_view s) {
    std::string v = to_lower(s);
    if (v == "darwin")
        return "macos";
    return v;
}

// Marshal one spec block (spark / assertion / remediation) from the canonical
// spec_json into the proto. Mirrors the server's authoritative spec_json shape:
// non-string param values are dumped to their JSON text so the agent receives a
// stable string map. See docs/guardian-mvp-contract.md decisions 1-2.
void fill_block(::yuzu::guardian::v1::GuardianSpecBlock* blk, const nlohmann::json& j) {
    if (!j.is_object())
        return;
    // is_string guard, not json::value(): value() throws type_error.302 on a
    // PRESENT non-string "type", and this runs on stored spec_json at the push
    // chokepoint with no guard above it. derive_rule_spec type-checks spark.type
    // and assertion.type before persistence but NOT remediation.type, so a rule
    // authored with a non-string remediation.type (REST create, GuaranteedState:
    // Write) persists and would otherwise throw here on every fan-out — a
    // fleet-wide push DoS. A non-string type is inert (agent G11-errors an unknown
    // type), same posture as the malformed/empty-spec header-only rows (#1946).
    blk->set_type(j.contains("type") && j["type"].is_string() ? j["type"].get<std::string>()
                                                              : std::string{});
    if (j.contains("params") && j["params"].is_object()) {
        const auto& params = j["params"];
        // Iterator form, not structured bindings: MSVC C3493s on a structured
        // binding referenced inside a lambda body, and this mirrors the idiom the
        // original push lambda used.
        for (auto it = params.begin(); it != params.end(); ++it)
            (*blk->mutable_params())[it.key()] =
                it.value().is_string() ? it.value().get<std::string>() : it.value().dump();
    }
}

} // namespace

void RuleExclusionSampler::set_clock_for_test(ClockFn fn) {
    std::lock_guard<std::mutex> lock(mu_);
    clock_ = fn ? std::move(fn) : ClockFn{[] { return std::chrono::steady_clock::now(); }};
}

bool RuleExclusionSampler::should_log(const std::string& rule_id) {
    std::lock_guard<std::mutex> lock(mu_);
    const auto now = clock_();
    const auto found = index_.find(rule_id);
    if (found == index_.end()) {
        // Absent from the cache: logs immediately, then enters the cache.
        lru_.emplace_front(rule_id, now);
        index_.emplace(rule_id, lru_.begin());
        if (lru_.size() > kCapacity) {
            // Evict the least-recently-OBSERVED entry (back of the list) to
            // stay within kCapacity. A rule_id evicted here is a fresh
            // first-observation the next time it is encountered - the
            // documented eviction exception (see the class doc comment).
            index_.erase(lru_.back().first);
            lru_.pop_back();
        }
        return true;
    }

    auto entry = found->second;
    // Every exclusion refreshes LRU recency, whether or not it is permitted
    // to log - an entry only survives eviction by continuing to be OBSERVED,
    // not by continuing to be LOGGED.
    if (entry != lru_.begin())
        lru_.splice(lru_.begin(), lru_, entry);
    const bool due = (now - entry->second) >= kRepeatInterval;
    if (due)
        // Only a PERMITTED log advances the deadline - measuring time since
        // the last exclusion instead would let continuous traffic on this
        // rule_id suppress its own reminders indefinitely.
        entry->second = now;
    return due;
}

std::size_t RuleExclusionSampler::tracked_count_for_test() const {
    std::lock_guard<std::mutex> lock(mu_);
    return lru_.size();
}

std::vector<GuaranteedStateRuleRow>
filter_deployed_members(const std::vector<GuaranteedStateRuleRow>& rules,
                        const std::unordered_set<std::string>& deployed_rule_ids) {
    std::vector<GuaranteedStateRuleRow> out;
    out.reserve(rules.size());
    for (const auto& r : rules)
        if (deployed_rule_ids.contains(r.rule_id))
            out.push_back(r);
    return out;
}

std::expected<Bundle, BundleLoadError> load_reconcile_bundle(const RuleRowsSource& list_rules,
                                                             const DeployedIdsSource& deployed_ids) {
    if (!list_rules || !deployed_ids)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::other, "bundle sources not configured"});
    auto rules_result = list_rules();
    if (!rules_result)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::rules, std::move(rules_result.error())});
    auto deployed_result = deployed_ids();
    if (!deployed_result)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::deployed, std::move(deployed_result.error())});
    // Sequenced on its own line: as two arguments of one call, `std::move(*deployed_result)`
    // may be evaluated before the filter reads the set (unspecified order; GCC and MSVC move
    // first), which emptied the bundle's rules.
    auto filtered = filter_deployed_members(*rules_result, *deployed_result);
    return make_bundle(std::move(filtered), std::move(*deployed_result));
}

std::expected<PushEffectiveSet, BundleLoadError>
read_push_effective_set(const RuleRowsSource& list_rules, const DeployedIdsSource& deployed_ids) {
    if (!list_rules || !deployed_ids)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::other, "push sources not configured"});
    auto rules_result = list_rules();
    if (!rules_result)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::rules, std::move(rules_result.error())});
    auto deployed_result = deployed_ids();
    if (!deployed_result)
        return std::unexpected(
            BundleLoadError{BundleLoadError::Source::deployed, std::move(deployed_result.error())});
    const auto filtered = filter_deployed_members(*rules_result, *deployed_result);
    PushEffectiveSet set;
    set.rules = rules_result->size();
    // Count with the builder's own row-global decision (enabled, a valid rule_id, a spec_json
    // within the depth cap), so a member the builder would drop is not counted, and then only
    // those that carry a structured spec an agent can arm: a header-only member is sent but
    // enforces nothing. The per-agent OS-target and scope filters are deliberately not applied.
    // `members` is counted before the armable-spec test so the denied detail can tell "nothing
    // deployable is deployed" from "deployed rules that arm nothing".
    for (const auto& row : filtered) {
        if (!push_row_is_deliverable(row))
            continue;
        ++set.members;
        if (push_row_has_armable_spec(row))
            ++set.effective_rules;
    }
    return set;
}

bool push_row_is_deliverable(const GuaranteedStateRuleRow& row) {
    if (!row.enabled)
        return false;
    if (!is_valid_rule_id(row.rule_id))
        return false;
    return row.spec_json.empty() ||
           !yuzu::server::mcp::json_exceeds_depth(row.spec_json,
                                                  yuzu::server::mcp::kMcpMaxJsonDepth);
}

bool push_row_has_armable_spec(const GuaranteedStateRuleRow& row) {
    if (row.spec_json.empty())
        return false;
    // Safe on its own: bound the parse with the same depth check `push_row_is_deliverable` makes
    // (a nesting past the cap is a row the builder drops, so it is never armable here either).
    if (yuzu::server::mcp::json_exceeds_depth(row.spec_json, yuzu::server::mcp::kMcpMaxJsonDepth))
        return false;
    // No exceptions: a malformed spec_json is a header-only row (the builder does the same).
    const auto spec = nlohmann::json::parse(row.spec_json, nullptr, /*allow_exceptions=*/false);
    if (!spec.is_object())
        return false;
    // Both types must be ones the server publishes AND form a pair the agent arms together
    // (kKnownGuardPairs, exact match: a typo, a different case or a mismatched pair arms nothing).
    // Authoring refuses an unknown type or a mismatched pair (SG-5), but a row stored before that
    // change can still hold one, so this is where a stored one is caught before a push.
    const auto typed_block = [&spec](const char* key) -> const std::string* {
        const auto it = spec.find(key);
        if (it == spec.end() || !it->is_object())
            return nullptr;
        const auto type = it->find("type");
        if (type == it->end() || !type->is_string())
            return nullptr;
        const auto& str = type->get_ref<const std::string&>();
        return str.empty() ? nullptr : &str;
    };
    const std::string* spark_type = typed_block("spark");
    if (spark_type == nullptr)
        return false;
    const std::string* assertion_type = typed_block("assertion");
    return assertion_type != nullptr && guard_spark_assertion_fit(*spark_type, *assertion_type);
}

bool os_target_matches(std::string_view target, std::string_view agent_os) {
    if (target.empty())
        return true;  // rule applies to every OS
    if (agent_os.empty())
        return true;  // unknown agent OS → fail OPEN: send the rule and let the
                      // agent decide (it marks an inapplicable guard errored, G11).
                      // Failing closed here would silently drop every OS-targeted
                      // guard for an agent whose session has no os (disconnect race,
                      // partial registration) — worse than the pre-M4 send-all.
    return normalize_os(target) == normalize_os(agent_os);
}

bool guardian_guard_supported_on_platform(std::string_view agent_os, std::string_view spark_type) {
    if (agent_os.empty())
        return true;  // unknown OS — never mislabel it "not implemented"
    // normalize_os only lower-cases and maps darwin->macos — it does NOT parse
    // a verbose free-text string like "Windows 11 Pro" down to "windows".
    // agent_os is always the raw kAgentOs token, never free text, so this is a
    // non-issue in practice; a prior version of this comment claimed
    // normalize_os handled the verbose case, which was false (#4252).
    const std::string os = normalize_os(agent_os);
    if (spark_type == "service-status-change")
        // SystemdServiceGuard (guard_systemd.cpp's make_service_guard(),
        // :157-163) arms on Linux too — observe-only, enforce deliberately
        // deferred, but NOT a no-op like Registry/File are on Linux. Windows
        // ServiceGuard enforces; macOS falls to the no-op ServiceGuard stub.
        // docs/os-capability-matrix.md's "Guardian — service run-state guard"
        // row and docs/user-manual/guaranteed-state.md's Service section.
        return os == "windows" || os == "linux";
    // registry-change / file-change: RegistryGuard::start() / FileGuard::
    // start() are compiled no-ops on macOS and Linux — Windows only. Any
    // spark_type this function doesn't recognise (empty/malformed/future)
    // falls back to the same Windows-only rule, so it can never silently
    // regress Registry/File support.
    return os == "windows";
}

std::string platform_display_name(std::string_view agent_os) {
    const std::string v = normalize_os(agent_os);  // darwin->macos, lower-cased
    if (v == "windows")
        return "Windows";
    if (v == "macos")
        return "macOS";
    if (v == "linux")
        return "Linux";
    return agent_os.empty() ? std::string{"unknown"} : std::string{agent_os};
}

// One push is one gRPC message, and the agent receives under the 4 MiB default (it sets no larger
// limit). Each rule is bounded (64 KiB of structured spec), but nothing bounded their SUM, so about
// sixty maximal rules in one scope made a push the agent could not take, and every agent in that
// scope then received nothing from this push (SG-5 governance, G8-ch-1). The rules that do not fit
// in the budget are left out, in order, from the END of the list, counted and logged, rather than
// sending a push that is refused whole. The agent's own reaction to an over-limit message was
// not measured.
namespace {
void enforce_push_byte_budget(::yuzu::guardian::v1::GuaranteedStatePush& push,
                              ::yuzu::MetricsRegistry* metrics) {
    if (push.ByteSizeLong() <= kGuardianPushByteBudget)
        return;
    std::vector<::yuzu::guardian::v1::GuaranteedStateRule> rules(push.rules().begin(),
                                                                 push.rules().end());
    push.clear_rules();
    std::size_t used = push.ByteSizeLong();
    std::size_t kept = 0;
    for (const auto& r : rules) {
        // A repeated message field costs its length plus a one-byte tag and a length varint of at
        // most five bytes.
        const std::size_t cost = r.ByteSizeLong() + 6;
        if (used + cost > kGuardianPushByteBudget)
            break;
        used += cost;
        *push.add_rules() = r;
        ++kept;
    }
    const std::size_t dropped = rules.size() - kept;
    if (metrics)
        metrics->counter("yuzu_guardian_push_rule_excluded_total", {{"reason", "push_too_large"}})
            .increment(static_cast<double>(dropped));
    spdlog::error("Guardian push: {} of {} rules left out of this push because it would exceed the "
                  "{}-byte budget; delete or shorten rules in this scope to restore delivery",
                  dropped, rules.size(), kGuardianPushByteBudget);
}
} // namespace

::yuzu::guardian::v1::GuaranteedStatePush
build_agent_push(const std::vector<GuaranteedStateRuleRow>& rules, std::string_view agent_os,
                 const std::function<bool(const std::string& scope_expr)>& in_scope,
                 bool full_sync, std::uint64_t generation, ::yuzu::MetricsRegistry* metrics) {
    ::yuzu::guardian::v1::GuaranteedStatePush push;
    push.set_full_sync(full_sync);
    push.set_policy_generation(generation);
    for (const auto& row : rules) {
        if (!row.enabled)
            continue;
        if (!os_target_matches(row.os_target, agent_os))
            continue;
        if (!row.scope_expr.empty() && in_scope && !in_scope(row.scope_expr))
            continue;

        // The row-global exclusions (a rule_id that fails the charset check, a spec_json nested past the
        // depth cap) are decided by push_row_is_deliverable, the same function the operator-push guard
        // counts with (read_push_effective_set), so the guard cannot count a row this loop then drops
        // for either reason. The row is enabled here, so a false answer means one of the two; the
        // branches below only choose which counter and log line to emit.
        if (!push_row_is_deliverable(row)) {
            // Charset/length guard on rule_id itself (#4665 Phase-3 governance:
            // architect + security-guardian + sre + compliance-officer + enterprise-
            // readiness + unhappy-path all independently found this gap). Validation
            // at REST/MCP create time (is_valid_rule_id, ded560d30/f83e95528) is
            // create-only and NOT retroactive — a rule_id accepted before #4665
            // shipped, when creation enforced no charset/length bound at all, can
            // still sit in the store. GuardianEngine::apply_rules() on the AGENT
            // now pre-validates every rule_id in an incoming push and rejects the
            // push IN ITS ENTIRETY if any one fails — so without this filter, one
            // such legacy row silently wedges ALL Guardian policy delivery to
            // every agent in its scope, indefinitely, with the agent's own
            // rejection reply dropped fire-and-forget by the server's Subscribe
            // loop (agent_service_impl.cpp) and the heartbeat reconcile path
            // logging the push as "success" regardless (it observes only that the
            // push was SENT, never what the agent did with it). Same exclusion
            // shape as the depth guard just below: skip the row entirely (no
            // header, no spark/assertion/remediation content) rather than sending
            // a push the agent is guaranteed to reject outright.
            if (!is_valid_rule_id(row.rule_id)) {
                if (metrics)
                    metrics
                        ->counter("yuzu_guardian_push_rule_excluded_total",
                                 {{"reason", "invalid_rule_id"}})
                        .increment();
                if (g_exclusion_sampler.should_log(row.rule_id))
                    spdlog::error(
                        "Guardian push: rule {} ('{}') has a rule_id that fails the "
                        "[A-Za-z0-9._-]+/256-byte charset check (#4665) — excluding it "
                        "from this push; delete and recreate it via MCP delete_guardian_rule "
                        "then a conforming create_guardian_rule to restore delivery",
                        log_id_token(row.rule_id), log_key_token(row.name));
            } else {
                // Depth guard on the raw stored text, before anything below interprets it
                // (including dangerous_enforce_in_spec's own parse just below, and the
                // nlohmann::json::parse further down): spec_json is stored,
                // caller-influenced text that this read path re-parses and re-dumps on
                // EVERY push/reconcile call, for EVERY rule, on ordinary fleet traffic -
                // the heartbeat reconcile call site has no operator action in the loop at
                // all. fill_block()'s params dump() is unboundedly recursive and SIGSEGVs
                // the whole process well under 1 MiB of nesting; because the poisoned row
                // persists in the store, an unguarded crash here is a crash-loop on
                // restart, not a one-time failure. Mirrors json_exceeds_depth's own
                // "never construct the deep tree" rationale (mcp_jsonrpc.hpp): this rule
                // is excluded from this agent's push in its entirety (nothing is added
                // for it, including the header) rather than partially marshalled, so a
                // single poisoned spec_json cannot block or corrupt the rest of the
                // batch. This is a structural "too deep to safely parse" rejection only -
                // it makes no judgment about the (unparsed) content, and it does not
                // change what dangerous_enforce_in_spec itself considers dangerous.
                if (metrics)
                    metrics
                        ->counter("yuzu_guardian_push_rule_excluded_total",
                                 {{"reason", "depth_exceeded"}})
                        .increment();
                if (g_exclusion_sampler.should_log(row.rule_id))
                    spdlog::error(
                        "Guardian push: rule {} ('{}') has spec_json nested past the depth "
                        "guard (max {}); excluding it from this push, cannot be safely parsed",
                        log_id_token(row.rule_id), log_key_token(row.name),
                        yuzu::server::mcp::kMcpMaxJsonDepth);
            }
            continue;
        }

        auto* r = push.add_rules();
        r->set_rule_id(row.rule_id);
        r->set_name(row.name);
        r->set_version(static_cast<std::uint64_t>(row.version));
        r->set_enabled(row.enabled);
        // An enabled rule in this push that no agent can arm (legacy yaml-only, an unknown type or a
        // mismatched pair, usually stored before authoring refused them) is delivered as a header
        // and does nothing. Counted so an operator can find the rules that look enforced and are
        // not (SG-5 governance, G8-up-3); the rule itself is unchanged.
        if (metrics && !push_row_has_armable_spec(row))
            metrics
                ->counter("yuzu_guardian_push_rule_unarmable_total",
                          {{"reason", row.spec_json.empty() ? "no_structured_spec" : "unarmable_spec"}})
                .increment();

        // Enforce-write denylist backstop (H1): a rule can reach enforce mode via
        // create, the REST metadata-only update, OR the dashboard mode toggle — the
        // create-time validator only covers the first. This is the ONE chokepoint
        // every push funnels through, so neutralise a denylisted enforce-write here
        // regardless of how it got into the store: downgrade to audit so the guard
        // still DETECTS drift but never writes to the protected key. Authoring-time
        // rejects give the operator a clear 400; this catches legacy rows and any
        // future authoring path. See docs/guardian-mvp-contract.md §6.
        std::string mode = row.enforcement_mode;
        if (mode == "enforce") {
            if (std::string why = dangerous_enforce_in_spec(row.spec_json); !why.empty()) {
                spdlog::warn("Guardian push: rule {} ('{}') requests enforce on {} — downgrading to "
                             "audit (enforce-safety denylist, contract §6/H1)",
                             log_id_token(row.rule_id), log_key_token(row.name), why);
                mode = "audit";
            }
        }
        r->set_enforcement_mode(mode);

        if (row.spec_json.empty())
            continue;  // legacy yaml_source-only rule — header only, not enforceable
        auto spec = nlohmann::json::parse(row.spec_json, nullptr, /*allow_exceptions=*/false);
        if (!spec.is_object())
            continue;
        if (spec.contains("spark"))
            fill_block(r->mutable_spark(), spec["spark"]);
        if (spec.contains("assertion"))
            fill_block(r->mutable_assertion(), spec["assertion"]);
        if (spec.contains("remediation"))
            fill_block(r->mutable_remediation(), spec["remediation"]);
    }
    enforce_push_byte_budget(push, metrics);
    return push;
}

::yuzu::guardian::v1::GuaranteedStatePush
build_operator_push(const std::vector<GuaranteedStateRuleRow>& rules, std::string_view agent_os,
                    const std::function<bool(const std::string& scope_expr)>& in_scope,
                    bool full_sync, std::uint64_t generation, bool emit_verdicts,
                    ::yuzu::MetricsRegistry* metrics) {
    auto push = build_agent_push(rules, agent_os, in_scope, full_sync, generation, metrics);
    push.set_emit_verdicts(emit_verdicts);
    return push;
}

namespace {
// The fault flags behind ScopedPushIntentFaultForTest (guardian_push_intent.hpp). Relaxed loads:
// the flags carry no data, and a test sets them before it issues the request.
std::atomic<bool> g_fail_mint_for_test{false};
std::atomic<bool> g_fail_digest_for_test{false};
} // namespace

ScopedPushIntentFaultForTest::ScopedPushIntentFaultForTest(bool fail_mint, bool fail_digest)
    : prev_mint_(g_fail_mint_for_test.exchange(fail_mint)),
      prev_digest_(g_fail_digest_for_test.exchange(fail_digest)) {}

ScopedPushIntentFaultForTest::~ScopedPushIntentFaultForTest() {
    g_fail_mint_for_test.store(prev_mint_);
    g_fail_digest_for_test.store(prev_digest_);
}

std::optional<std::string> mint_push_id() {
    if (g_fail_mint_for_test.load(std::memory_order_relaxed))
        return std::nullopt;
    try {
        // The same CSPRNG helper that mints the per-agent `__guard__-push-` command id suffix in
        // server.cpp; random_bytes throws when the RNG fails, which is a refusal here, never a
        // fallback to a clock or a counter.
        return "push-" + auth::AuthManager::bytes_to_hex(auth::AuthManager::random_bytes(16));
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

std::optional<std::string> push_targets_digest(std::vector<std::string> ids) {
    if (g_fail_digest_for_test.load(std::memory_order_relaxed))
        return std::nullopt;
    // std::string's operator< is char_traits<char>::compare, an unsigned bytewise comparison.
    std::sort(ids.begin(), ids.end());
    std::string canonical;
    std::size_t bytes = 0;
    for (const auto& id : ids)
        bytes += id.size() + 1;
    canonical.reserve(bytes);
    for (const auto& id : ids) {
        canonical += id;
        canonical += '\n';
    }
    return sha256_hex(canonical);
}

} // namespace yuzu::server::guardian
