#pragma once

/// @file guardian_baseline_ops_types.hpp
/// Store-free value types for the shared Guardian Baseline write operations
/// (`guardian_baseline_ops.hpp`). This header names no store type, no httplib type and no MCP
/// type, so a surface that only needs to read a result (a REST or MCP twin, an MCP registry
/// file) can include it without reaching a store header.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::guardian {

/// Bounds the twin surfaces enforce through `parse_baseline_write`. The dashboard form applies
/// only the name bound (`normalise_baseline_name`, which every create and update runs).
inline constexpr std::size_t kBaselineNameMaxBytes = 200;
inline constexpr std::size_t kBaselineDescriptionMaxBytes = 2048;
inline constexpr std::size_t kBaselineMemberIdsMax = 500;
inline constexpr std::size_t kBaselineMemberIdMaxBytes = 256;

/// Exact text of the two banners the dashboard form shows for a missing name and an unavailable
/// Baseline store. Shared so the fragment and the operations name them once.
inline constexpr std::string_view kBaselineNameRequiredMessage = "Name is required.";
inline constexpr std::string_view kBaselineStoreUnavailableMessage = "Baseline store unavailable.";

/// Which write a request is: a create or an update of an existing Baseline.
enum class BaselineWriteMode { Create, Update };

/// Outcome of one Baseline operation. A surface maps each value to its own response; the values
/// say what happened, not how to render it.
enum class BaselineOpStatus {
    Ok,
    /// The Baseline store (or, for twin-supplied member ids, the Guard store) is not wired or not
    /// open. Nothing was written.
    StoreUnavailable,
    /// A read the operation needs failed (a Baseline read, or the Guard list used to check member
    /// ids). Distinct from NotFound. Nothing was written.
    ReadDegraded,
    /// The live member set could not be read, so a deploy cannot snapshot it. Nothing was written.
    MemberReadDegraded,
    /// No Baseline with that id. Nothing was written.
    NotFound,
    /// The input was refused: a missing or empty name, nothing to update, member ids that name no
    /// Guard (see `unknown_rule_ids`), or the text a member resolver supplied. Nothing was written.
    Invalid,
    /// A write was refused because the name is already taken. `error` is the store's text,
    /// conflict prefix included.
    Conflict,
    /// A write was refused for any other reason. `error` is the store's text.
    StoreFailure,
    /// The actor hook returned no principal. Nothing was written.
    ActorUnavailable,
    /// The attempt hook reported that its audit row was not recorded. Nothing was written.
    AuditRefused,
    /// An update carried `expected_updated_at` and the Baseline has moved on since the caller read
    /// it (compared against the row read for the operation, and again inside the first write's own
    /// statement). Nothing was written.
    PreconditionFailed,
    /// A create's or an update's one transaction ended without reporting completion (its commit
    /// was not confirmed), so the Baseline may or may not carry the change (a create: may or may
    /// not exist). `error` is the store's text, `kBaselineOutcomeUnconfirmedPrefix` included. A
    /// caller reads the Baseline (a create: lists the Baselines) before it repeats.
    OutcomeUnconfirmed,
    /// An update that replaces the member set carried no `expected_updated_at`, and the caller
    /// asked for one to be required (`BaselineOpsDeps::members_need_precondition`). Nothing was
    /// written.
    PreconditionRequired,
    /// A deploy of a Baseline whose members include no enabled Guard an agent can arm (no member,
    /// every member disabled, or every enabled member one the push drops or one with no armable
    /// spec), or the delete of a DEPLOYED Baseline, carried no `acknowledge_empty_rule_set`. The
    /// counts of the refusal are in `BaselineOpResult` (`rules_total`, `member_count`,
    /// `effective_rules`). Nothing was written.
    EmptyRuleSetNotAcknowledged,
    /// A deploy carried `expected_member_digest` and the Baseline's members, as they read now, are
    /// not the ones that digest names (`BaselineLifecycleInput`). Nothing was written.
    MemberSetChanged,
    /// A deploy carried `require_observe_only` and, as the Baseline's members and its previously
    /// deployed snapshot read now, the deploy is not observe-only (`BaselineDeployProbe`). Nothing
    /// was written.
    ApprovalNowRequired,
};

/// Which of the two lifecycle actions a request is.
enum class BaselineLifecycleAction { Deploy, Delete };

/// What the caller asks a deploy or a delete to honour, besides the Baseline's id.
struct BaselineLifecycleInput {
    /// Deploy: required when the Baseline's enabled members include no Guard an agent can arm.
    /// Delete: required when the Baseline is deployed. The wire name is `acknowledge_empty_rule_set`
    /// for both.
    bool acknowledge_empty_rule_set{false};
    /// The `updated_at` token the caller read (the If-Match value). Present means the action is
    /// applied only if the Baseline still carries it (compared against the row read for the
    /// operation, and again inside the write's own statement); absent means the write compares the
    /// token of the row the operation read, so a change after that read is still refused. The token
    /// covers the Baseline row only: editing, disabling or deleting a Guard does not move it.
    std::optional<std::int64_t> expected_updated_at;
    /// Deploy only: the `member_state_sha256` an approval was granted for. Present and different
    /// from the digest of the members as they read now is `MemberSetChanged`.
    std::optional<std::string> expected_member_digest;
    /// Deploy only: refuse (`ApprovalNowRequired`) unless the deploy is observe-only as the members
    /// and the previously deployed snapshot read now (`BaselineDeployProbe::observe_only`).
    bool require_observe_only{false};
};

/// What a deploy reads about the Baseline's members before it writes, computed in ONE place
/// (`probe_baseline_deploy`, and inside `deploy_baseline` from the same reads), so the deploy, the
/// approval gate of a twin and the refusals all see the same figures.
struct BaselineDeployProbe {
    std::string name;
    bool was_deployed{false};
    /// The Baseline row's `updated_at` as read.
    std::int64_t updated_at{0};
    std::size_t member_count{0};
    /// The Guard rows the store holds. Zero, with `rules_read` false, when the call had no member
    /// to resolve and read nothing.
    std::size_t rules_total{0};
    bool rules_read{false};
    /// Members an agent can arm: enabled, a valid rule id, a spec within the depth cap and a
    /// structured spec with a recognised spark and assertion that fit together (the full-sync
    /// push's own test, `push_row_is_deliverable` plus `push_row_has_armable_spec`). Zero is an
    /// empty rule set.
    std::size_t effective_rules{0};
    /// Members, enabled or not, that name no Guard or whose enforcement mode is not `audit`; and
    /// members in `audit` mode. A disabled member counts by its mode like any other: enabling it
    /// later makes agents enforce it.
    std::size_t enforcing_members{0};
    std::size_t observing_members{0};
    /// Redeploy only (zero for a first deploy): the members of the previously deployed snapshot
    /// that the new member set drops, and how many of them are not in `audit` mode or name no Guard
    /// (a dropped member the Guard store could not be read for counts there too). Dropping such a
    /// member un-enforces it fleet-wide.
    std::size_t dropped_members{0};
    std::size_t dropped_unaudited{0};
    /// The Baseline is deployed but its snapshot cannot be read, so what the redeploy replaces is
    /// unknown.
    bool previous_snapshot_unreadable{false};
    /// True when every member of the new set, enabled or not, resolves to a Guard in `audit` mode
    /// (vacuously true with no member) and, for a redeploy, every dropped previous member is in
    /// `audit` mode too and the previous snapshot is readable. Anything else, a member that names
    /// no Guard included, is not observe-only, and a deploy that is not observe-only needs an
    /// approval at a twin that asks for one.
    bool observe_only{false};
    /// Lower-case SHA-256 hex over one line per member of the new set, sorted by rule id: `rule_id
    /// TAB enabled TAB enforcement_mode TAB v<version> TAB content` (`rule_id` and
    /// `enforcement_mode` are each written as `<byte length>:<text>`; `enabled` is `1` or `0`;
    /// `content` is the SHA-256 of the Guard's spec, rendered source, prerequisites, scope
    /// expression and OS target; a member that names no Guard reads `rule_id TAB ? TAB ?`). Then
    /// one `dropped TAB rule_id TAB enabled TAB enforcement_mode` line per dropped previous member
    /// (length-prefixed the same way, and the same `?` form when it names no Guard) and, when the
    /// previous snapshot is unreadable, a `previous_snapshot_unreadable` line, all joined by LF. It
    /// changes when a member is added or removed, enabled or disabled, moves between modes or has
    /// its definition edited, and when the previous-snapshot state that decides `observe_only`
    /// differs. An edit to a Guard that is not
    /// a member (or a dropped member's definition) does not change it. Empty when the digest
    /// provider failed (then no digest check can pass and an approval cannot be bound).
    std::string member_state_sha256;
};

/// What `precheck_baseline_lifecycle` found: the figures a gate or a handler needs about a deploy
/// or a delete before any write. `probe` is filled for a deploy only.
struct BaselineLifecyclePrecheck {
    std::string name;
    bool was_deployed{false};
    std::int64_t updated_at{0};
    /// Delete only: the lower-case SHA-256 hex of the Baseline's `deployed_snapshot` text as read
    /// (the digest of the empty string for a draft). Empty for a deploy and when the digest
    /// provider failed.
    std::string deployed_snapshot_sha256;
    BaselineDeployProbe probe;
};

/// What the caller asks a create or an update to write. `member_rule_ids` present means "replace
/// the whole member set with this list"; absent means "leave the members as they are" (an update)
/// or "no members" (a create).
struct BaselineWriteInput {
    std::optional<std::string> name;
    std::optional<std::string> description;
    std::optional<std::vector<std::string>> member_rule_ids;
    /// Update only: the `updated_at` token the caller read (the If-Match value). Present means the
    /// update is applied only if the Baseline still carries it; absent means the update applies
    /// whatever the Baseline holds now.
    std::optional<std::int64_t> expected_updated_at;
};

struct BaselineOpResult {
    BaselineOpStatus status{BaselineOpStatus::Ok};
    /// Human-readable detail for every status but Ok. For Conflict, StoreFailure,
    /// MemberReadDegraded and ReadDegraded it is the store's own text, unmodified.
    std::string error;
    std::string baseline_id;
    /// Create: the name written (the trimmed name). Update: the name written (the trimmed name), or
    /// the name the row held when the write took it when the input had none. Deploy and delete: the
    /// name of the Baseline as read before the write.
    std::string name;
    /// Update: the name the row held when the update's write took it, answered by that same
    /// transaction (empty for the others).
    std::string prev_name;
    /// The Baseline was in the deployed lifecycle: for an update, when the write committed; for a
    /// delete, when the operation read it; for a deploy, the lifecycle it found, so a re-deploy
    /// reads true. Always false for a create.
    bool was_deployed{false};
    /// Create and update: the number of distinct member ids stored (duplicates collapse), 0 when
    /// none were written. Deploy: the member count the deploy read before it wrote.
    std::size_t member_count{0};
    /// Update: the member set was replaced. Create: members were supplied.
    bool members_written{false};
    /// Create and update, when members were written: the lower-case SHA-256 hex of the distinct
    /// member ids, sorted, joined by LF. Empty when no members were written or the digest failed.
    std::string members_sha256;
    /// Deploy and delete of a deployed Baseline: what the fleet push returned (agent count, -1
    /// push not wired or failed, -2 a store read degraded). -1 when no push ran.
    int push_result{-1};
    /// Deploy and delete of a deployed Baseline: the policy generation could not be raised after
    /// the write committed. A connected agent still receives the push, but an agent that was
    /// offline is not told until the generation is raised. False for every other operation.
    bool generation_bump_failed{false};
    /// Member ids that name no Guard (status Invalid from the existence check only).
    std::vector<std::string> unknown_rule_ids;
    /// Create, update and deploy: the `updated_at` the write itself produced, answered by its own
    /// statement or transaction. A twin answers with this token, not one read back afterwards,
    /// because a second write may have moved the row by then and the caller would hold a token for
    /// changes it never saw. Absent for delete.
    std::optional<std::int64_t> updated_at;
    /// Deploy (also a refusal of a deploy that read the members): the lower-case SHA-256 hex of the
    /// Baseline's member state and content as the rule rows read at the moment of the operation
    /// (`BaselineDeployProbe::member_state_sha256`).
    /// Empty when the digest failed or no member read happened.
    std::string member_state_sha256;
    /// Deploy refusals and successes: the number of Guard rows the store holds, and how many of the
    /// Baseline's members an agent can arm (enabled, a valid rule id, a depth within the cap, and a
    /// structured spec with a recognised spark and assertion that fit together; the push's own
    /// test). `member_count` is the number of members. Zero when the rule rows were not read, which
    /// `rules_read` says; use `baseline_rules_figure` to print it.
    std::size_t rules_total{0};
    bool rules_read{false};
    std::size_t effective_rules{0};
    /// Deploy: members, enabled or not, whose enforcement mode is not audit (or that name no Guard),
    /// and members in audit mode; and, for a redeploy, the dropped previous members and how many of
    /// them are not audit (`BaselineDeployProbe`).
    std::size_t enforcing_members{0};
    std::size_t observing_members{0};
    std::size_t dropped_members{0};
    std::size_t dropped_unaudited{0};
};

/// What a twin answers after a create or an update: the Baseline as stored once the write
/// completed. `members_changed_since_deploy` is true when the Baseline is deployed, its snapshot
/// is readable and its live members differ from that snapshot. `redeploy_required` is true in
/// that case and also when the snapshot cannot be read (agents cannot be confirmed to enforce the
/// live members); both are false for a draft. An edit never changes what agents enforce: only a
/// deploy does.
struct BaselineView {
    std::string baseline_id;
    std::string name;
    std::string description;
    std::string lifecycle;                    // "draft" | "deployed"
    std::vector<std::string> member_rule_ids; // sorted
    /// The Baseline's version token: it changes on every write, and an update's `If-Match` carries
    /// it back. Epoch seconds, but a write within the same second of the last still moves it
    /// forward, so it is not a reliable time of day.
    std::int64_t updated_at{0};
    bool members_changed_since_deploy{false};
    bool redeploy_required{false};
};

/// The surface a Baseline lifecycle request arrived through. Closed: a fourth surface is a new
/// value here and a new label value in `yuzu_server_guardian_baseline_lifecycle_total`.
enum class BaselineOpSurface { Rest, Mcp, Dashboard };

/// The one outcome a deploy or a delete attempt is counted under (`BaselineOpsDeps::
/// lifecycle_result_fn`). Applied: the write committed and no generation raise failed (a draft
/// delete raises none).
/// BumpFailed: the write committed but the generation raise did not land. Unconfirmed: the write
/// ended without the store reporting completion, so it may or may not have taken effect. Refused:
/// the operation stopped before the write for a reason about the request or the Baseline (the
/// acknowledgement, the version token, the approval conditions, a missing Baseline, a gone
/// caller). Failed: a store or audit-row fault stopped it, or the write itself failed.
enum class BaselineLifecycleResult { Applied, Refused, Failed, Unconfirmed, BumpFailed };

constexpr std::string_view baseline_lifecycle_action_name(BaselineLifecycleAction a) noexcept {
    return a == BaselineLifecycleAction::Deploy ? "deploy" : "delete";
}

constexpr std::string_view baseline_op_surface_name(BaselineOpSurface s) noexcept {
    switch (s) {
    case BaselineOpSurface::Rest:
        return "rest";
    case BaselineOpSurface::Mcp:
        return "mcp";
    case BaselineOpSurface::Dashboard:
        return "dashboard";
    }
    return "unknown";
}

constexpr std::string_view baseline_lifecycle_result_name(BaselineLifecycleResult r) noexcept {
    switch (r) {
    case BaselineLifecycleResult::Applied:
        return "applied";
    case BaselineLifecycleResult::Refused:
        return "refused";
    case BaselineLifecycleResult::Failed:
        return "failed";
    case BaselineLifecycleResult::Unconfirmed:
        return "unconfirmed";
    case BaselineLifecycleResult::BumpFailed:
        return "bump_failed";
    }
    return "unknown";
}

/// The ONE mapping from what a deploy or a delete returned to the result it is counted under.
constexpr BaselineLifecycleResult classify_baseline_lifecycle_result(BaselineOpStatus status,
                                                                     bool generation_bump_failed) noexcept {
    switch (status) {
    case BaselineOpStatus::Ok:
        return generation_bump_failed ? BaselineLifecycleResult::BumpFailed
                                      : BaselineLifecycleResult::Applied;
    case BaselineOpStatus::OutcomeUnconfirmed:
        return BaselineLifecycleResult::Unconfirmed;
    case BaselineOpStatus::StoreUnavailable:
    case BaselineOpStatus::ReadDegraded:
    case BaselineOpStatus::MemberReadDegraded:
    case BaselineOpStatus::StoreFailure:
    case BaselineOpStatus::AuditRefused:
        return BaselineLifecycleResult::Failed;
    case BaselineOpStatus::NotFound:
    case BaselineOpStatus::Invalid:
    case BaselineOpStatus::Conflict:
    case BaselineOpStatus::ActorUnavailable:
    case BaselineOpStatus::PreconditionFailed:
    case BaselineOpStatus::PreconditionRequired:
    case BaselineOpStatus::EmptyRuleSetNotAcknowledged:
    case BaselineOpStatus::MemberSetChanged:
    case BaselineOpStatus::ApprovalNowRequired:
        return BaselineLifecycleResult::Refused;
    }
    return BaselineLifecycleResult::Failed;
}

/// A stable lower-case token for a status, for logs and audit detail.
constexpr std::string_view baseline_op_status_name(BaselineOpStatus s) noexcept {
    switch (s) {
    case BaselineOpStatus::Ok:
        return "ok";
    case BaselineOpStatus::StoreUnavailable:
        return "store_unavailable";
    case BaselineOpStatus::ReadDegraded:
        return "read_degraded";
    case BaselineOpStatus::MemberReadDegraded:
        return "member_read_degraded";
    case BaselineOpStatus::NotFound:
        return "not_found";
    case BaselineOpStatus::Invalid:
        return "invalid";
    case BaselineOpStatus::Conflict:
        return "conflict";
    case BaselineOpStatus::StoreFailure:
        return "store_failure";
    case BaselineOpStatus::ActorUnavailable:
        return "actor_unavailable";
    case BaselineOpStatus::AuditRefused:
        return "audit_refused";
    case BaselineOpStatus::PreconditionFailed:
        return "precondition_failed";
    case BaselineOpStatus::OutcomeUnconfirmed:
        return "outcome_unconfirmed";
    case BaselineOpStatus::PreconditionRequired:
        return "precondition_required";
    case BaselineOpStatus::EmptyRuleSetNotAcknowledged:
        return "empty_rule_set_not_acknowledged";
    case BaselineOpStatus::MemberSetChanged:
        return "member_set_changed";
    case BaselineOpStatus::ApprovalNowRequired:
        return "approval_now_required";
    }
    return "unknown";
}

} // namespace yuzu::server::guardian
