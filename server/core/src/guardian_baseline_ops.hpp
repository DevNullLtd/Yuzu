#pragma once

/// @file guardian_baseline_ops.hpp
/// The store sequences of the four Guardian Baseline write actions (create, update, deploy,
/// delete), shared by every surface that performs them. Core only: no httplib, no MCP.
///
/// What stays in each surface: its gates (authentication, permission, step-up, same-site), its
/// audit emission and its rendering. What lives here: the order of the reads and writes against
/// `BaselineStore` and `GuaranteedStateStore`, and the status each step maps to. The dashboard
/// fragment (`guardian_routes.cpp`) calls these today; the REST and MCP twins call the same
/// functions.
///
/// Hooks (all optional members of `BaselineOpsDeps`, built per request by the caller):
///   - `actor_fn` is called lazily, once, at the point just before the first write, after every
///     read and validation. An empty result is `ActorUnavailable` and nothing is written. The
///     dashboard's closure runs its authentication function there, so a session that has gone
///     away is noticed at the same moment as before. Delete never calls it. An empty `actor_fn`
///     on create, update or deploy is `ActorUnavailable` too.
///   - `attempt_fn` is called after `actor_fn` and before the first write. Returning false is
///     `AuditRefused` and nothing is written. The dashboard leaves it empty; a twin passes the
///     writer of its `attempted` audit row.
///   - `resolve_members` supplies the member set for a create or an update, in place of
///     `BaselineWriteInput::member_rule_ids`. It is called after the store and name checks. The
///     dashboard uses it because its form posts Guard names that it resolves to rule ids itself;
///     an `unexpected` text becomes `Invalid` with that text. When it is set, the input's own
///     member list is ignored and the existence check below is skipped (the resolver already read
///     the Guard list). When it is empty and the input has member ids, each id must name a Guard
///     in `guards` or the operation is `Invalid` with `unknown_rule_ids` set.

#include "guardian_baseline_ops_types.hpp"
#include "guardian_types.hpp" // GuaranteedStateRuleRow

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {
class BaselineStore;
class GuaranteedStateStore;
} // namespace yuzu::server

namespace yuzu::server::guardian {

struct BaselineOpsDeps {
    /// Required. A null or closed store is `StoreUnavailable`.
    BaselineStore* baselines{nullptr};
    /// Used to check twin-supplied member ids and to bump the policy generation on a deploy or a
    /// delete of a deployed Baseline. Null skips the bump, as the dashboard does today.
    GuaranteedStateStore* guards{nullptr};
    /// The fleet push (scope, full_sync) -> agent count, or negative on failure. Empty means "not
    /// wired": a deploy or a delete of a deployed Baseline reports push_result -1.
    std::function<int(const std::string& scope, bool full_sync)> push_fn;
    std::function<std::optional<std::string>()> actor_fn;
    std::function<bool()> attempt_fn;
    std::function<std::expected<std::vector<std::string>, std::string>()> resolve_members;
    /// An update whose input replaces the member set must carry `expected_updated_at`; without it
    /// the update is `PreconditionRequired` and nothing is written. The REST and MCP twins set it
    /// (a caller that replaces the whole member list says which version of the Baseline it read).
    /// The dashboard leaves it false: its form carries the token itself when it has one. Ignored
    /// by a create.
    bool members_need_precondition{false};
};

/// Create a draft Baseline. The name is required; it is trimmed and checked by
/// `normalise_baseline_name`, and the trimmed name is what is stored and reported. The row and its
/// members are stored in ONE transaction (`BaselineStore::create_baseline_atomic`): a refused or
/// failed create stores nothing. A transaction that ends without reporting completion is
/// `OutcomeUnconfirmed`: the Baseline may exist.
BaselineOpResult create_baseline(const BaselineOpsDeps& deps, const BaselineWriteInput& input);

/// Update a Baseline's name, description and members. Writes only the columns of the update
/// (`BaselineStore::update_baseline_atomic`), so a deployed Baseline keeps its snapshot,
/// lifecycle and deploy stamps; changed members reach agents only after a deploy. An absent name
/// keeps the stored name, an absent description keeps the stored description and an absent member
/// list keeps the members: none of them is written. Input with no name, description or member
/// list (and no resolver) is `Invalid`. When `input.expected_updated_at` is set the update is
/// applied only if the Baseline still carries that `updated_at`: a stale token is
/// `PreconditionFailed` and nothing is written. The write is ONE transaction (fields, compare and
/// member replace together), so the compare also catches a change that lands after the read and
/// covers the member replace; a failure whose cause is known rolls the whole update back. A
/// transaction that ends without reporting completion is `OutcomeUnconfirmed`: the Baseline may
/// carry the change. A name in the input is trimmed and checked by `normalise_baseline_name` like a
/// create's. With `deps.members_need_precondition` an input that replaces the members without
/// `expected_updated_at` is `PreconditionRequired`.
BaselineOpResult update_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id,
                                 const BaselineWriteInput& input);

/// True when an agent can arm the member this Guard row represents: the full-sync push would send
/// it (`push_row_is_deliverable`: enabled, a valid rule id, a spec within the depth cap) and it
/// carries a structured spec with a recognised spark and assertion that fit together
/// (`push_row_has_armable_spec`). The ONE test behind `BaselineDeployProbe::effective_rules` and the
/// dashboard's wording of its deploy confirmation.
[[nodiscard]] bool baseline_member_is_armable(const GuaranteedStateRuleRow& row);

/// What a deploy reads about the Baseline's members before it writes, computed in ONE place
/// (`probe_baseline_deploy`, and inside `deploy_baseline` from the same reads), so the deploy, the
/// approval gate of a twin and the refusals all see the same figures.
struct BaselineDeployProbe {
    std::string name;
    bool was_deployed{false};
    /// The Baseline row's `updated_at` as read.
    std::int64_t updated_at{0};
    std::size_t member_count{0};
    /// The Guard rows the store holds.
    std::size_t rules_total{0};
    /// Members an agent can arm: enabled, a valid rule id, a spec within the depth cap and a
    /// structured spec with a recognised spark and assertion that fit together (the full-sync
    /// push's own test, `push_row_is_deliverable` plus `push_row_has_armable_spec`). Zero is an
    /// empty rule set.
    std::size_t effective_rules{0};
    /// Enabled members that name no Guard, or whose enforcement mode is not `audit`; and enabled
    /// members in `audit` mode. A disabled member counts in neither.
    std::size_t enforcing_members{0};
    std::size_t observing_members{0};
    /// True when every enabled member resolves to a Guard in `audit` mode (vacuously true with no
    /// enabled member). Anything else, a member that names no Guard included, is not observe-only.
    bool observe_only{false};
    /// Lower-case SHA-256 hex over the members' `rule_id TAB enabled TAB enforcement_mode` lines
    /// (`enabled` is `1` or `0`; a member that names no Guard reads `rule_id TAB ? TAB ?`), sorted
    /// by rule id and joined by LF. It changes when a member is added or removed, enabled or
    /// disabled, or moves between modes. Empty when the digest provider failed (then no digest
    /// check can pass and an approval cannot be bound).
    std::string member_state_sha256;
};

/// What `precheck_baseline_lifecycle` found: the figures a gate or a handler needs about a deploy
/// or a delete before any write. `probe` is filled for a deploy only.
struct BaselineLifecyclePrecheck {
    std::string name;
    bool was_deployed{false};
    std::int64_t updated_at{0};
    BaselineDeployProbe probe;
};

/// The reads of a deploy, no write: the Baseline, its members (degrade-distinguishable) and the Guard
/// rows those members resolve against. A refusal carries `StoreUnavailable`, `ReadDegraded`,
/// `NotFound` or `MemberReadDegraded` exactly as `deploy_baseline` would. With members to resolve
/// and no open Guard store the status is `StoreUnavailable` ("Guard store unavailable."); with no
/// member nothing is read from it.
std::expected<BaselineDeployProbe, BaselineOpResult>
probe_baseline_deploy(const BaselineOpsDeps& deps, const std::string& baseline_id);

/// Every refusal `deploy_baseline` or `delete_baseline` gives BEFORE its hooks and its first write
/// (the reads, the version token, the digest and observe-only checks, and the empty-rule-set
/// interlock), run without writing anything. Returns the figures when the action would pass them
/// and the refusal otherwise. A twin's approval gate calls it to refuse before it mints or spends
/// a ticket, and the two operations run the same checks, so the answers cannot differ. A pass here
/// is no promise the write succeeds: the operation repeats every check against fresh reads.
std::expected<BaselineLifecyclePrecheck, BaselineOpResult>
precheck_baseline_lifecycle(const BaselineOpsDeps& deps, BaselineLifecycleAction action,
                            const std::string& baseline_id, const BaselineLifecycleInput& input);

/// Deploy a Baseline fleet-wide: snapshot the live members as the enforced set, mark it
/// deployed, bump the policy generation and run a full-sync push. The push result is in
/// `push_result`; a deploy whose push did not run or failed is still `Ok`. Every caller is held to
/// the same interlock: a Baseline with no enabled member an agent can arm (`effective_rules` 0, an
/// empty member set included) is `EmptyRuleSetNotAcknowledged` unless
/// `input.acknowledge_empty_rule_set`. The checks run in this order, all before the hooks and the
/// first write: the reads, the version token (`PreconditionFailed`), the digest
/// (`MemberSetChanged`) and observe-only (`ApprovalNowRequired`) conditions, then the interlock.
/// The write always carries the version compare inside its own statement: the caller's
/// `input.expected_updated_at` when it sent one, otherwise the `updated_at` of the row the operation
/// read, so a Baseline that changed after that read is `PreconditionFailed` (a removed row is a
/// `StoreFailure` starting `kBaselineRowGonePrefix`). The result carries the `updated_at` the write
/// produced.
BaselineOpResult deploy_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id,
                                 const BaselineLifecycleInput& input = {});

/// Delete a Baseline. When it was deployed, also bump the policy generation and run a full-sync
/// push (`was_deployed`, `push_result`). A DEPLOYED Baseline is `EmptyRuleSetNotAcknowledged`
/// unless `input.acknowledge_empty_rule_set` (Guards only this Baseline delivers stop being
/// enforced once the fleet converges); a draft needs no acknowledgement. `expected_updated_at`
/// behaves as for a deploy; the digest and observe-only fields are ignored.
BaselineOpResult delete_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id,
                                 const BaselineLifecycleInput& input = {});

/// Read one Baseline back as a `BaselineView` (the row, then its members with the degrade-
/// distinguishable member read). The inner optional is empty when no such Baseline exists; the
/// unexpected text is the store's (or "Baseline store unavailable.") when a read degraded.
std::expected<std::optional<BaselineView>, std::string>
read_baseline_view(const BaselineOpsDeps& deps, const std::string& baseline_id);

/// Make a twin's answer carry the token the write itself produced (`result.updated_at`) instead of
/// the one a read-back found. The members and flags still come from the read-back, but the token
/// is the only part a caller acts on: if a second write landed in between, the older token makes
/// the caller's next conditional update refuse as stale, not overwrite changes it never saw. A
/// result with no token (deploy, delete) leaves the view alone.
void stamp_write_token(BaselineView& view, const BaselineOpResult& result);

/// The view's JSON object, keys in this order: baseline_id, name, description, lifecycle,
/// updated_at, member_rule_ids, members_changed_since_deploy, redeploy_required. The ONE
/// projection the REST and MCP twins share.
nlohmann::ordered_json baseline_view_json(const BaselineView& view);

/// The name rules every surface shares, applied by create_baseline and update_baseline (so the
/// dashboard form is covered) and by `parse_baseline_write`: leading and trailing ASCII spaces
/// (0x20 only) are removed, then the name must be 1 to kBaselineNameMaxBytes bytes of valid UTF-8
/// with no byte below 0x20 or 0x7f, and not blank. Returns the trimmed name, which is the name that
/// is stored, compared for uniqueness and reported. Text on refusal: "name must be 1 to 200 bytes"
/// (empty, or over the bound after trimming), "name must not be blank" (only spaces), "name must
/// not contain control characters", "name must be valid UTF-8". Other Unicode (invisible or
/// direction-changing characters, other spaces) is accepted as sent. Idempotent.
[[nodiscard]] std::expected<std::string, std::string> normalise_baseline_name(std::string_view raw);

/// Pure parse and bounds check of a twin request body. Strict: an unknown field is refused.
/// Fields: `name` (string, checked and trimmed by `normalise_baseline_name`), `description`
/// (string, at most kBaselineDescriptionMaxBytes bytes), `member_rule_ids` (array of at most
/// kBaselineMemberIdsMax strings, each a valid rule id (`is_valid_rule_id`:
/// [A-Za-z0-9._-]{1,kBaselineMemberIdMaxBytes}). Create
/// requires `name`; update requires at least one of the three. The error is a plain sentence a
/// surface can put in a 400 / invalid-params message. Does not touch any store.
std::expected<BaselineWriteInput, std::string> parse_baseline_write(const nlohmann::json& body,
                                                                    BaselineWriteMode mode);

/// Parse the precondition an update carries: the `updated_at` a read of the Baseline returned,
/// as decimal digits, optionally inside ONE pair of double quotes (REST `If-Match`; MCP
/// `if_match`). `field` names the caller's own spelling in the refusal text. Refuses an empty
/// value, `*`, a weak validator (`W/`), a list, a sign, non-digits and a value over 18 digits;
/// the text never echoes the value. The REST route hands a repeated header over joined with ","
/// so a repeat is refused exactly as a list is.
[[nodiscard]] std::expected<std::int64_t, std::string>
parse_baseline_if_match(std::string_view raw, std::string_view field = "If-Match");

/// True for an id the store mints: exactly 12 lower-case hexadecimal characters. A twin checks it
/// before any audit row or store read, so a malformed id never reaches either.
bool baseline_id_is_wellformed(std::string_view id) noexcept;

/// Which twin is answering, so the text a failure carries names that surface's own route or tool.
enum class BaselineSurface { Rest, Mcp };

/// How a twin refuses a create or an update that did not succeed. InvalidInput, NotFound,
/// Conflict, PreconditionFailed and PreconditionRequired refuse the request (REST 400, 404, 409,
/// 412, 428; MCP -32602). StoreFault (REST 503), ActorUnavailable (the dashboard's session gone:
/// the twins always have an actor) and OutcomeUnconfirmed (REST 503) are faults (MCP -32603). Only
/// a failure with `retryable` set carries retry advice (`retry_after_ms`): a StoreFault, where
/// repeating the request as sent can succeed. OutcomeUnconfirmed carries none: the caller reads the
/// Baseline first.
enum class BaselineFailureKind {
    InvalidInput,
    NotFound,
    Conflict,
    PreconditionFailed,
    StoreFault,
    ActorUnavailable,
    OutcomeUnconfirmed,
    PreconditionRequired,
};

/// A stable lower-case token for a kind, for logs and tests; "unknown" for a value past the last.
constexpr std::string_view baseline_failure_kind_name(BaselineFailureKind k) noexcept {
    switch (k) {
    case BaselineFailureKind::InvalidInput:
        return "invalid_input";
    case BaselineFailureKind::NotFound:
        return "not_found";
    case BaselineFailureKind::Conflict:
        return "conflict";
    case BaselineFailureKind::PreconditionFailed:
        return "precondition_failed";
    case BaselineFailureKind::StoreFault:
        return "store_fault";
    case BaselineFailureKind::ActorUnavailable:
        return "actor_unavailable";
    case BaselineFailureKind::OutcomeUnconfirmed:
        return "outcome_unconfirmed";
    case BaselineFailureKind::PreconditionRequired:
        return "precondition_required";
    }
    return "unknown";
}

/// The one description of a failed create or update that both twins render: the text the caller
/// sees and the closing audit row, so the two surfaces cannot word or record the same failure
/// differently.
struct BaselineFailure {
    BaselineFailureKind kind{BaselineFailureKind::StoreFault};
    std::string message;
    std::string remediation; ///< empty when there is none
    /// "denied" for an input or lookup refusal, "failure" for a conflict or a store fault.
    std::string audit_result;
    std::string audit_target;
    std::string audit_detail;
    /// True when repeating the request as sent can succeed (a store fault): the answer then
    /// carries `retry_after_ms`.
    bool retryable{false};
};

/// What the `attempted` audit row says was asked for: the fields present and their sizes, with
/// the name passed through `audit_token`.
std::string baseline_request_summary(const BaselineWriteInput& input);

/// The detail of a `success` closing row, in this order: `name=<token>`, `members=<N>` (the
/// distinct ids stored; `unchanged` for an update that sent no member list), `members_sha256=<hex>`
/// (only when members were written), and for an update `prev_name=<token>` and
/// `deployed=true|false`.
std::string baseline_success_detail(BaselineWriteMode mode, const BaselineOpResult& result);

/// Describe a create or update result that is neither `Ok` nor `AuditRefused` (the attempt hook
/// already answered that one); nullopt for those two. `request_target` is the id the request
/// named (empty for a create, which has none until the store mints it).
std::optional<BaselineFailure> baseline_failure(BaselineSurface surface, BaselineWriteMode mode,
                                                const std::string& request_target,
                                                const BaselineOpResult& result);

/// What the `attempted` audit row of a deploy or a delete says was asked for, as fixed tokens with
/// no caller text: `if_match=<n>` when a version token was sent and `ack_empty_rule_set=true` when
/// the acknowledgement was sent, space separated, each only when present (empty when neither was).
/// It never carries the Baseline's name: the closing row does.
std::string baseline_lifecycle_request_summary(const BaselineLifecycleInput& input);

/// The `result` and `detail` of a deploy's or a delete's closing audit row once the operation
/// returned `Ok`. The detail is the dashboard's own text (`<name> deployed fleet-wide (agents=N,
/// members=M)` and its degraded and push-not-wired variants; for a delete `<name> (draft)` or
/// `<name> (was deployed; ...)`), so one audit query reads every surface. `result` is "degraded"
/// when the fan-out was deferred to the reconcile (push result -2), else "success". With
/// `with_member_digest` a deploy's detail ends ` members_sha256=<hex>` when the operation produced
/// one.
struct BaselineLifecycleAudit {
    std::string result;
    std::string detail;
};
BaselineLifecycleAudit baseline_deploy_audit(const BaselineOpResult& result,
                                             bool with_member_digest = false);
BaselineLifecycleAudit baseline_delete_audit(const BaselineOpResult& result);

/// How a twin reports what became of the fleet push after a deploy or a delete. `token` is one of
/// `dispatched` (agents = the count), `not_dispatched` (no push was wired or it failed; agents
/// absent), `deferred` (a store read degraded, the reconcile converges; agents absent) and, for
/// the delete of a draft, `not_applicable` (nothing to converge; agents absent).
struct BaselineFanOut {
    std::string_view token;
    std::optional<int> agents;
};
BaselineFanOut baseline_fan_out(BaselineLifecycleAction action, const BaselineOpResult& result);

/// The deploy and delete counterpart of `baseline_failure`: the one description of a refused or
/// failed deploy or delete that both twins render, for EVERY status the two operations return
/// (`Ok` and `AuditRefused` give nullopt, as there). REST: InvalidInput 400, NotFound 404,
/// PreconditionFailed 412, PreconditionRequired 428, StoreFault 503 (retryable),
/// ActorUnavailable 500, OutcomeUnconfirmed 503; MCP -32602 for the refusals and -32603 for the
/// faults. `EmptyRuleSetNotAcknowledged`, `MemberSetChanged` and `ApprovalNowRequired` are
/// InvalidInput. A `StoreFailure` whose text starts `kBaselineRowGonePrefix` is NotFound (the
/// Baseline was removed during the request); any other `StoreFailure` is a retryable StoreFault
/// whose text is never echoed. Texts are fixed literals (the refusal counts are numbers the server
/// computed).
std::optional<BaselineFailure> baseline_lifecycle_failure(BaselineSurface surface,
                                                          BaselineLifecycleAction action,
                                                          const std::string& request_target,
                                                          const BaselineOpResult& result);

} // namespace yuzu::server::guardian
