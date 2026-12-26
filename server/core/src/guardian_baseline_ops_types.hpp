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
    /// none were written. Deploy: the stored member count read after the push.
    std::size_t member_count{0};
    /// Update: the member set was replaced. Create: members were supplied.
    bool members_written{false};
    /// Create and update, when members were written: the lower-case SHA-256 hex of the distinct
    /// member ids, sorted, joined by LF. Empty when no members were written or the digest failed.
    std::string members_sha256;
    /// Deploy and delete of a deployed Baseline: what the fleet push returned (agent count, -1
    /// push not wired or failed, -2 a store read degraded). -1 when no push ran.
    int push_result{-1};
    /// Member ids that name no Guard (status Invalid from the existence check only).
    std::vector<std::string> unknown_rule_ids;
    /// Create and update: the `updated_at` the write itself produced, answered by its own
    /// transaction. A twin answers with this token, not one read back afterwards, because a second
    /// write may have moved the row by then and the caller would hold a token for changes it never
    /// saw. Absent for deploy and delete.
    std::optional<std::int64_t> updated_at;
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
    }
    return "unknown";
}

} // namespace yuzu::server::guardian
