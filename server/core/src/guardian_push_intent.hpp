#pragma once

// The operator Guardian push's INTENT record (#5718, the G8-CO-B residual of UP-12): what the
// `attempted` audit row of POST /api/v1/guaranteed-state/push and the MCP tool
// push_guardian_rules carries so that a server which stops partway through the send loop still
// leaves a correlatable trace.
//
// What it is, and what it is not:
//   - `push_id` is an opaque, URL-safe id minted once per operator push. The attempted row, the
//     success or denied outcome row and the 202 body / MCP payload all carry the same value.
//   - `targets` is the number of agents the push RESOLVED to, and `targets_sha256` is a digest of
//     that set, both computed ONCE from the list the send loop iterates (never from a second scope
//     resolution), before the first send. The digest lets an operator who holds a candidate id
//     list prove it is exactly the set the push resolved. It does not name agents and it is not a
//     delivery receipt.
//   - The attempted row therefore records INTENT. An attempted row with no outcome row for the
//     same push_id means the server stopped before the outcome row was written: every agent in the
//     intended set may have been reached, and the push can be sent again. An agent that already
//     holds the pushed rule set is left in the same state by a second send, but an
//     `emit_verdicts` push re-sends a verdict burst on every send, so the push as a whole is not
//     idempotent.
//
// The callback type and the sentinel live here, in a header with no protobuf include, because
// rest_api_v1.hpp and mcp_server.hpp both spell the GuardianPushFn type.

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::server::guardian {

/// Called by the fan-out ONCE, after the target set and every read the push depends on have
/// resolved and BEFORE the first send, with the resolved target list. The caller writes the
/// `attempted` audit row from it. Returning false means the row, the push id or the target digest
/// could not be produced or stored (the caller has already written its own 503 answer): the fan-out then sends nothing and returns
/// `kPushAuditRefused`. An empty function means "no intent row wanted" (a Baseline deploy or
/// delete, a test), and is skipped.
using PushIntentFn = std::function<bool(const std::vector<std::string>& targets)>;

/// The fan-out's return when the PushIntentFn refused: nothing was sent. Distinct from -1
/// (unparseable scope) and -2 (a degraded store the push reads), and never produced when the
/// fan-out is called without a PushIntentFn.
inline constexpr int kPushAuditRefused = -3;

/// The fan-out's return when an audit-only admission (guardian_audit_only.hpp) is in force on the
/// calling thread and the set the fan-out resolved to send holds a rule that is not an audit rule
/// on an allow-listed target: nothing was sent. Only a supervised token's audit-only call can see
/// it, because only those handlers build the scope; every other caller never gets -4.
inline constexpr int kPushAuditOnlyRefused = -4;

// ---------------------------------------------------------------------------
// Two argument-level refusals of the operator push, decided before the push id is minted and before
// the fan-out, one copy for REST and MCP (#5718, UP-103 and UP-10). Both are client-input refusals
// (REST 400, MCP -32602) that write one `denied` row and send nothing; neither writes an `attempted`
// row. The texts are fixed and name no request value, and the audit details carry numbers only.
// ---------------------------------------------------------------------------

/// `emit_verdicts` true with an empty or absent scope asks EVERY agent for a verdict burst (an empty
/// scope is fleet-wide), so the caller must say so with `acknowledge_fleet_wide: true` or name a scope.
inline constexpr const char* kPushFleetWideVerdictsRefusal =
    "emit_verdicts with no scope asks every agent in the fleet for a verdict burst; name a scope, "
    "or resend with acknowledge_fleet_wide: true if the whole fleet is intended";
inline constexpr const char* kPushFleetWideVerdictsDeniedDetail =
    "fleet-wide emit_verdicts not acknowledged";

/// The scope the fan-out treats as the whole fleet: an empty or absent one (`server.cpp` resolves
/// every registered agent for it). The one test both guards and the fan-out use. A scope that names
/// everything by an expression (a tautology) is NOT empty and is not caught: the guard stops the
/// accident of omitting the scope, not a caller who writes a fleet-wide expression.
[[nodiscard]] inline bool push_scope_is_fleet_wide(const std::string& scope) {
    return scope.empty();
}

/// A `full_sync` push converges every agent in scope to exactly the rules it sends, so when no
/// ENABLED rule is a member of a deployed Baseline it converges them to ZERO guards (a full sync
/// with nothing to send is a teardown). The caller must say so with
/// `acknowledge_empty_rule_set: true`. The decision is
/// `push_effective_set_is_empty(read_push_effective_set(...))` (guardian_push_builder.hpp), built
/// on the same `filter_deployed_members` the fan-out uses and counts with the builder's own row-global
/// decision (`push_row_is_deliverable`: enabled, a valid rule_id, a spec_json within the depth cap)
/// and keeps only rows with a structured spec an agent can arm (`push_row_has_armable_spec`: a
/// recognised spark type and assertion type that fit together): a header-only member, or one whose
/// types are unrecognised or do not fit, is sent but enforces nothing.
/// It reads the rule rows and the deployed member ids; it does not look at the per-agent OS-target
/// and scope filters, and it is a separate read from the fan-out's. The policy-generation
/// raise route still uses the row-count predicate `raise_target_set_is_empty`
/// (guardian_generation_raise.hpp), which is narrower.
inline constexpr const char* kPushEmptyRuleSetRefusal =
    "no enabled rule with a structured spec is a member of a deployed Baseline, so a full_sync "
    "push would converge every agent in scope to zero guards; restore or re-deploy the rules, or "
    "resend with acknowledge_empty_rule_set: true if that is intended";

/// Audit detail for that refusal. Every field is a number. `rules` is every row in the store,
/// `effective_rules` the members a push would send that an agent can arm, and `members` the
/// enabled members of deployed Baselines the builder would send (`push_row_is_deliverable`),
/// counted before the armable-spec test: `members > 0` with `effective_rules == 0` means the
/// deployed rules carry no structured spec, an unrecognised spark or assertion type, or a spark and
/// assertion that do not fit. `members=` is appended
/// last so a parser of the earlier fields keeps working.
[[nodiscard]] inline std::string push_empty_rule_set_denied_detail(std::size_t rules,
                                                                   std::size_t effective_rules,
                                                                   std::size_t members) {
    return "empty rule set not acknowledged; rules=" + std::to_string(rules) +
           "; effective_rules=" + std::to_string(effective_rules) +
           "; members=" + std::to_string(members);
}

/// Audit detail when the rule rows or the deployed member ids the guard needs cannot be read (the
/// push is refused, never treated as an empty set and never let through unchecked).
inline constexpr const char* kPushEmptyRuleSetCountsUnreadableDetail =
    "store degraded: rule or deployed Baseline read unreadable";

/// Tokens the `attempted` row carries when an acknowledgement was DECISIVE, that is, when the push
/// would have been refused without it. Each is a fixed token with no caller text, placed after
/// ` emit_verdicts=<bool>` and before the push id keys, fleet-wide first.
inline constexpr const char* kPushAckFleetWideToken = " ack_fleet_wide=true";
inline constexpr const char* kPushAckEmptyRuleSetToken = " ack_empty_rule_set=true";

/// A fresh push id: `push-` followed by 32 lowercase hex characters from the CSPRNG. nullopt
/// when the CSPRNG failed; the caller refuses the push (503) rather than send one with no id.
[[nodiscard]] std::optional<std::string> mint_push_id();

/// Lowercase hex SHA-256 over the ids sorted ascending (bytewise), each followed by a single
/// '\n'. An empty list digests the empty string. Takes the list by value so the caller's order
/// (which is the send order) is untouched; O(N log N), no lock held. nullopt when the digest
/// provider failed (never a digest of zeros); the caller refuses the push (503).
[[nodiscard]] std::optional<std::string> push_targets_digest(std::vector<std::string> ids);

/// TEST SEAM (#5718). While an instance is alive, `mint_push_id` and/or `push_targets_digest`
/// answer nullopt exactly as they do when the CSPRNG or the digest provider fails, so the two
/// refusal paths (503 on REST, an internal error on MCP, nothing sent) can be driven on both
/// transports. The flags are process-wide atomics, restored to their previous values on
/// destruction; a test that holds one must not run a concurrent push it expects to succeed.
/// Production code never constructs one.
class ScopedPushIntentFaultForTest {
public:
    ScopedPushIntentFaultForTest(bool fail_mint, bool fail_digest);
    ~ScopedPushIntentFaultForTest();
    ScopedPushIntentFaultForTest(const ScopedPushIntentFaultForTest&) = delete;
    ScopedPushIntentFaultForTest& operator=(const ScopedPushIntentFaultForTest&) = delete;

private:
    bool prev_mint_;
    bool prev_digest_;
};

} // namespace yuzu::server::guardian
