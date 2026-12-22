#pragma once

// The audit-only Guardian admission for the supervised MCP tier.
//
// The supervised tier tickets every non-read pair (mcp_policy.hpp). ONE conditional exemption
// stands beside the two closed exemption lists there: a supervised token may create, edit, deploy
// and push Guardian rules WITHOUT a ticket when EVERYTHING the call creates, stores or sends is an
// `audit` rule whose target is on the allow-list below. Audit mode writes nothing to a managed
// target, but an audit rule still READS and reports (a registry rule returns the live value of
// the key it names), so the mode alone is not enough: the target is bounded too, and the bound is
// an ALLOW-list, because a deny-list of credential material can never be complete.
//
// What this header owns, and why it is one place:
//   1. `judge_audit_only` / `rules_are_audit_only`: the ONE predicate. It FAILS CLOSED: a malformed
//      spec, a non-string member, an unknown assertion type, anything it does not recognise is a
//      refusal. (dangerous_enforce_in_spec in guardian_rule_spec.cpp does the opposite, because it
//      guards a different failure.) The allow-list is DATA in guardian_audit_only.cpp; extending it
//      is a security decision (owner decision 2026-12-21, security-guardian proposal).
//   2. The closed route table and `rest_audit_only_admits`, the ONE decision both mirror sites in
//      AuthRoutes call (require_tier_policy and require_scoped_permission_outcome).
//   3. `AuditOnlyAdmissionScope`, the request-scoped fact: computed by the handler BEFORE its gate
//      runs, default "ticket required", absent means "ticket required".
//
// The scope is constructed ONLY by the five handlers named in the route table, pinned by
// tests/test_audit_only_scope_lexical.py (a best-effort lexical backstop). EXTEND these, never
// fork a second predicate or a second admission path. Branch order in the mirror is unchanged:
// this sits inside the existing `requires_approval` call site, so the `mcp_tier` branch of
// require_permission still never returns true by itself.

#include "guardian_types.hpp"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>
#include <vector>

namespace yuzu::server::guardian {

/// Why a rule is not admitted without a ticket. `kNone` is the only admitted value.
enum class AuditOnlyRefusal {
    kNone,
    kNotAuditMode,          ///< enforcement_mode is not exactly the string "audit"
    kMalformedSpec,         ///< the structured spec is absent, unparseable, or a member has the wrong type
    kUnsupportedAssertion,  ///< an assertion type this predicate does not recognise
    kRegistryTarget,        ///< the registry key (or value) is not on the allow-list
    kFileHashAssertion,     ///< file-hash-equals is never admitted: it hashes any readable path
    kFileTarget,            ///< a file-exists path of a shape the predicate refuses, or not on the list
    kServiceTarget,         ///< a service rule whose (assertion type, service name) is not on the list
};

struct AuditOnlyVerdict {
    AuditOnlyRefusal why{AuditOnlyRefusal::kMalformedSpec};
    [[nodiscard]] bool admitted() const noexcept { return why == AuditOnlyRefusal::kNone; }
};

/// The predicate for one rule: `enforcement_mode` is the stored or about-to-be-stored mode and
/// `spec_json` the canonical structured spec (assertion block). Total over arbitrary bytes.
[[nodiscard]] AuditOnlyVerdict judge_audit_only(std::string_view enforcement_mode,
                                                std::string_view spec_json);

/// The detail token a ticket-free admission writes into its `attempted` audit row, so an auditor
/// can list "supervised calls that changed Guardian policy without an approval" from the audit
/// trail alone (the row otherwise carries no tier).
inline constexpr std::string_view kAdmissionMarker = "tier=supervised admission=audit_only_no_ticket";

/// True when EVERY rule is admitted. Vacuously true for an empty set, so a caller that admits a
/// SEND or a STORE must use `audit_set_admitted` below.
[[nodiscard]] bool rules_are_audit_only(std::span<const GuaranteedStateRuleRow> rules);

/// The push fan-out's own check, on the rows it is about to send. Engaged when an admission on
/// this thread requires every sent rule to be an audit rule (the push and deploy handlers) and
/// the set is not admitted; it holds the first refused rule's id (empty for an empty set).
/// Disengaged otherwise, including for every caller of the fan-out that has no scope.
[[nodiscard]] std::optional<std::string>
push_set_refused_by_admission(std::span<const GuaranteedStateRuleRow> rules);

/// The admission decision for a set of rules a ticket-free call would store or send: every rule
/// must be admitted, and at least one must be enabled, deliverable and armable (an empty,
/// all-dangling, all-disabled or unarmable set converges agents to no guards, which withdraws
/// protection and so keeps its ticket). One definition for the
/// rule-create, baseline create/edit/deploy and push sites, so they cannot disagree.
[[nodiscard]] bool audit_set_admitted(std::span<const GuaranteedStateRuleRow> rules);

/// Is this registry target on the allow-list? `hive`, `key` and `value_name` are the raw
/// assertion params. Exposed so the tests can pin the normaliser.
[[nodiscard]] bool registry_target_admitted(std::string_view hive, std::string_view key,
                                            std::string_view value_name);

/// The shape half of the check below, exposed so the tests can pin it apart from the list.
[[nodiscard]] bool file_path_shape_ok(std::string_view path);

/// Is this `file-exists` path acceptable? Two conditions, both required. The shape must be one the
/// agent can safely touch (no UNC, device or stream syntax, no traversal, for drive and
/// '/'-rooted paths alike, no control or non-ASCII bytes), because a LocalSystem agent that
/// touches a UNC path sends machine-account NTLM authentication. And the path must be on the exact
/// list (`kFileAllow`, compared without regard to case): a rule reports whether a file exists on
/// every device in scope, which is a fleet-wide question, so each path is a reviewed entry.
[[nodiscard]] bool file_exists_path_admitted(std::string_view path);

/// Is this (assertion type, service name) pair on the exact list (`kServiceAllow`)? `type` is
/// `service-running` or `service-stopped`; the name is compared without regard to case. A service
/// rule reports a run state on every device in scope, so each pair is a reviewed entry.
[[nodiscard]] bool service_target_admitted(std::string_view type, std::string_view service_name);

/// The fact for POST /api/v1/guaranteed-state/rules, computed from the RAW body before the gate:
/// true only when the body is a well-formed structured rule that states `enforcement_mode` as the
/// string "audit" EXPLICITLY (an omitted mode defaults to enforce and is refused), derives a
/// structured spec, and that spec is admitted. A body the create handler would reject for any
/// reason is false (the handler then answers its own error after the ticket denial).
[[nodiscard]] bool rule_create_body_is_audit_only(std::string_view raw_body);

/// What a handler found out before its gate. `kUnreadable` is a store read that failed: nothing
/// is admitted, and the refusal says "retry" (503) instead of "this needs a ticket".
enum class AuditFact { kAuditOnly, kNeedsTicket, kUnreadable };

/// True when a rule-create body names a `rule_id` that a deployed Baseline still lists: creating
/// that id would put the new rule straight into the enforced set, so it keeps its ticket.
[[nodiscard]] bool rule_create_reuses_deployed_id(std::string_view raw_body,
                                                  const std::unordered_set<std::string>& deployed);

/// True when the scope on this thread could not read what it needed to judge.
[[nodiscard]] bool admission_unreadable() noexcept;

// ── the request-scoped admission fact ──────────────────────────────────────────────────────────

/// The closed route table. Each row is a (method, route shape, pair): adding a row is a security
/// decision recorded here and in the routed MCP row.
enum class AuditOnlyRoute {
    kRuleCreate,      ///< POST /api/v1/guaranteed-state/rules                     GuaranteedState:Write
    kBaselineCreate,  ///< POST /fragments/guardian/baselines                      GuaranteedState:Write
    kBaselineEdit,    ///< POST /fragments/guardian/baseline/{id}                  GuaranteedState:Write
    kBaselineDeploy,  ///< POST /fragments/guardian/baseline/{id}/deploy           GuaranteedState:Push
    kPush,            ///< POST /api/v1/guaranteed-state/push                      GuaranteedState:Push
};

/// The route a (method, path) names, if it is one of the five; segment-boundary matching, never a
/// bare prefix test.
[[nodiscard]] std::optional<AuditOnlyRoute> audit_only_route_for(std::string_view method,
                                                                 std::string_view path);

/// RAII, thread-local, never copied or moved: a handler builds one after it has resolved the
/// session (the three /fragments handlers also after their service-scope and cross-site
/// denials; the REST rule-create and push handlers right after `auth_fn`, with the service-scope
/// and cross-site refusals running inside and after the gate), with the verdict it computed from
/// the request and the stores BEFORE calling its gate. `audit_only` false (or no scope at all) means "ticket
/// required". `require_all_audit` makes the push fan-out refuse, on the set it is about to send,
/// anything that is not admitted: the fan-out check is the authority, the pre-gate fact is only
/// the fast first look.
class AuditOnlyAdmissionScope {
public:
    AuditOnlyAdmissionScope(AuditOnlyRoute route, AuditFact fact, bool require_all_audit = false);
    AuditOnlyAdmissionScope(AuditOnlyRoute route, bool audit_only, bool require_all_audit = false)
        : AuditOnlyAdmissionScope(route, audit_only ? AuditFact::kAuditOnly : AuditFact::kNeedsTicket,
                                  require_all_audit) {}
    ~AuditOnlyAdmissionScope();
    AuditOnlyAdmissionScope(const AuditOnlyAdmissionScope&) = delete;
    AuditOnlyAdmissionScope& operator=(const AuditOnlyAdmissionScope&) = delete;

    [[nodiscard]] AuditOnlyRoute route() const noexcept { return route_; }
    [[nodiscard]] bool audit_only() const noexcept { return fact_ == AuditFact::kAuditOnly; }
    [[nodiscard]] bool unreadable() const noexcept { return fact_ == AuditFact::kUnreadable; }
    [[nodiscard]] bool require_all_audit() const noexcept { return require_all_audit_; }

    /// The innermost scope on this thread, or nullptr.
    [[nodiscard]] static const AuditOnlyAdmissionScope* current() noexcept;

private:
    AuditOnlyRoute route_;
    AuditFact fact_;
    bool require_all_audit_;
    const AuditOnlyAdmissionScope* prev_;
};

static_assert(!std::is_copy_constructible_v<AuditOnlyAdmissionScope> &&
                  !std::is_move_constructible_v<AuditOnlyAdmissionScope>,
              "the admission scope is a stack-linked chain: it must never be copied or moved");


/// True when the request on this thread is being admitted WITHOUT a ticket on an audit-only fact
/// (a scope is in force and its fact is true). A handler that is about to change anything under
/// that admission writes an `attempted` row carrying `kAdmissionMarker` first and refuses the
/// change when the row cannot be stored: the ticket it did not need would have left a record.
[[nodiscard]] bool admitted_without_ticket() noexcept;

/// The ONE admission decision both mirror sites call, evaluated only where `requires_approval`
/// already said "ticket". True only for a supervised token on a (method, path, pair) of the route
/// table with a scope present for THAT route whose fact is audit-only.
[[nodiscard]] bool rest_audit_only_admits(std::string_view mcp_tier, std::string_view securable_type,
                                          std::string_view operation, std::string_view method,
                                          std::string_view path);

/// True when (method, path) names a route of the table, whatever the verdict: the 403 text for a
/// refused call on one of them says plainly that audit-mode rules on ordinary targets need no
/// ticket and that this call held something else.
[[nodiscard]] bool is_audit_only_route(std::string_view method, std::string_view path);

} // namespace yuzu::server::guardian
