#pragma once

// The two mappings from `AuthRoutes::TierProbe` (the non-auditing permission probe, #4654) to the
// approval read-tier types. They live here, not in a lambda in server.cpp, so a test can pin every
// case pair and a regression that turns "could not decide" into an answer fails a test (#4654
// qe-4). Both map `kUnavailable` to "undecided": an outage, an RBAC read that failed, or a probe
// whose own session lookup found no session is NEVER collapsed into `kDenied`.
//
// Pure functions over enums. The one include of `auth_routes.hpp` is for the `TierProbe` enum.

#include "approval_read_admission.hpp"
#include "approval_read_tier.hpp"
#include "auth_routes.hpp"

#include <optional>

namespace yuzu::server {

/// The `Approval:Approve` answer for `resolve_tier_authority`: `std::nullopt` when the probe could
/// not decide (each surface answers 503 `approval read tier unavailable` and builds no rows).
[[nodiscard]] constexpr std::optional<TierAuthority>
tier_authority_from_probe(AuthRoutes::TierProbe probe) noexcept {
    switch (probe) {
    case AuthRoutes::TierProbe::kAllowed:
        return TierAuthority::kApproveAllowed;
    case AuthRoutes::TierProbe::kDenied:
        return TierAuthority::kApproveDenied;
    case AuthRoutes::TierProbe::kUnavailable:
        return std::nullopt;
    }
    return std::nullopt; // unreachable; an out-of-range value reads as undecided, never as an answer
}

/// The `Approval:Read` answer behind owner admission (`admit_approval_read`): `kUnavailable`
/// answers 503 and never admits anyone.
[[nodiscard]] constexpr ApprovalReadProbe
read_probe_from_probe(AuthRoutes::TierProbe probe) noexcept {
    switch (probe) {
    case AuthRoutes::TierProbe::kAllowed:
        return ApprovalReadProbe::kAllowed;
    case AuthRoutes::TierProbe::kDenied:
        return ApprovalReadProbe::kDenied;
    case AuthRoutes::TierProbe::kUnavailable:
        return ApprovalReadProbe::kUnavailable;
    }
    return ApprovalReadProbe::kUnavailable;
}

} // namespace yuzu::server
