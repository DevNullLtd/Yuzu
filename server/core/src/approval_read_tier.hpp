#pragma once

// The approval read tier (#4654): how much of an approval ticket a reader sees.
//
// Every ticket, bound or not, is shown to a reader in one of two tiers:
//   kFull    - the whole ticket.
//   kReduced - the ticket with its CONTENT withheld. Exactly four fields are hidden: the bound
//              frozen `request`, `scope_expression`, `excluded_roots` and `review_comment`.
//              Everything else (id, status, who submitted it, timestamps, the instruction id)
//              stays visible.
//
// The tier never hides a ROW: the list, its counts and its paging are the same at both tiers.
// It only changes what a visible row discloses.
//
// The tier follows the caller's CURRENT CREDENTIAL, not the account behind it. FULL goes to the
// submitter (an exact, non-empty username match on `submitted_by`) and to a caller whose
// credential passes `Approval:Approve` through the permission evaluator, so a readonly or operator
// MCP token is reduced even when its owner could approve (the MCP tier check refuses the pair for
// that credential). The evaluator call is `AuthRoutes::probe_permission_for_read_tier`; this
// header holds only the pure rule that combines its answer with the submitter match.
//
// Pure decision code: no I/O and no store types, so it can be tested without a database.

#include <string_view>

namespace yuzu::server {

enum class ApprovalReadTier { kFull, kReduced };

/// The request-level answer of the `Approval:Approve` check. An RBAC read that could not be
/// completed is NOT a value here: callers answer 503 before they reach this rule, so an outage is
/// never collapsed into `kApproveDenied` (and so never silently reduces a row).
enum class TierAuthority { kApproveAllowed, kApproveDenied };

/// FULL iff the caller may approve, or the caller is the submitter. `viewer` must be non-empty to
/// match: two empty names are not the same person, so an empty viewer (or an empty `submitted_by`
/// with an empty viewer) never earns FULL by equality.
[[nodiscard]] inline ApprovalReadTier approval_read_tier(std::string_view submitted_by,
                                                         std::string_view viewer,
                                                         TierAuthority authority) noexcept {
    if (authority == TierAuthority::kApproveAllowed)
        return ApprovalReadTier::kFull;
    if (!viewer.empty() && viewer == submitted_by)
        return ApprovalReadTier::kFull;
    return ApprovalReadTier::kReduced;
}

} // namespace yuzu::server
