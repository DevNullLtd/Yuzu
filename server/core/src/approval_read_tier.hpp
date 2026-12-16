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

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace httplib {
struct Request;
}

namespace yuzu::server {

enum class ApprovalReadTier { kFull, kReduced };

/// Whether a row at `tier` hides its content. An EXHAUSTIVE switch with no `default`, on purpose:
/// a new `ApprovalReadTier` enumerator must be a compile warning here, not a silent fall-through
/// to the full shape at a `tier == kReduced` comparison (#4654 cppx-4). Every site that decides
/// full-versus-reduced from the tier calls this.
[[nodiscard]] constexpr bool is_reduced(ApprovalReadTier tier) noexcept {
    switch (tier) {
    case ApprovalReadTier::kFull:
        return false;
    case ApprovalReadTier::kReduced:
        return true;
    }
    return true; // unreachable; an out-of-range value withholds content, never discloses it
}

/// The ` tier=` audit label for `tier` (leading space included). Exhaustive for the same reason.
[[nodiscard]] constexpr std::string_view tier_audit_label(ApprovalReadTier tier) noexcept {
    switch (tier) {
    case ApprovalReadTier::kFull:
        return " tier=full";
    case ApprovalReadTier::kReduced:
        return " tier=reduced";
    }
    return " tier=reduced";
}

/// The request-level answer of the `Approval:Approve` check. An RBAC read that could not be
/// completed, or a probe whose own session lookup found no session (a 401: the caller already
/// authenticated, so this is "could not confirm"), is NOT a value here: callers answer 503 before
/// they reach this rule, so an outage is never collapsed into `kApproveDenied` (and so never
/// silently reduces a row). The mapping from the probe is `tier_authority_from_probe`
/// (`approval_probe_mapping.hpp`).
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

/// How a surface learns the request-level answer of the `Approval:Approve` check. Each surface
/// (legacy list, v1 list and detail, MCP list) holds one, wired in `server.cpp` as a call to
/// `AuthRoutes::probe_permission_for_read_tier`. An answer of `std::nullopt` means the decision
/// could not be made (an RBAC read failed); the surface answers 503 and builds no rows.
using ApprovalTierFn = std::function<std::optional<TierAuthority>(const httplib::Request&)>;

/// Resolves the request-level authority ONCE per request. An UNWIRED (empty) function is
/// `std::nullopt`, never `kApproveAllowed` or `kApproveDenied`: a wiring regression must read as
/// an outage (503), not as a silent full or silent reduced answer.
[[nodiscard]] inline std::optional<TierAuthority>
resolve_tier_authority(const ApprovalTierFn& fn, const httplib::Request& req) {
    if (!fn)
        return std::nullopt;
    return fn(req);
}

/// Counts the tiers served by one list response, for the `approval.read` audit detail.
struct TierTally {
    std::size_t full{0};
    std::size_t reduced{0};
    void add(ApprovalReadTier t) noexcept {
        if (is_reduced(t))
            ++reduced;
        else
            ++full;
    }
    /// ` full=F reduced=R`, appended to a list row's `surface=... count=N`.
    [[nodiscard]] std::string detail() const {
        return " full=" + std::to_string(full) + " reduced=" + std::to_string(reduced);
    }
};

} // namespace yuzu::server
