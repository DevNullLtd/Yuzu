#pragma once

/// @file outbound_submitter_authority.hpp
/// Is the principal that submitted an outbound request still allowed to have it sent? (PR 1.8)
///
/// This is the sender's SubmitterAuthority for the submit surface: the stored submitter must still
/// hold `OutboundRequest:Execute` and, for a local account, the account must still be active. It
/// replaces the first release's "still holds the Administrator role" check; there is no second
/// path.
///
/// The answers keep the sender's fail-closed contract:
///  - Permitted only when every read that was needed completed and said yes;
///  - Denied when a read completed and said no, and for an id that cannot be a local account (empty
///    or federated: the first release is local administrators only), so the request ends dead;
///  - Unknown when any needed read could not be completed (the request is held, never sent).
///
/// When RBAC enforcement is on, the grant is read together with the stored RBAC setting in one
/// statement (a missing grant counts only while that setting is on; otherwise the read is not
/// completed). When it is off, the
/// securable is not consulted (nothing grants it) and the check falls back to the local account's
/// admin role, the record submit admission reads under RBAC off (not the `Administrator` grant
/// row). A view of the enforcement state that could not be confirmed is Unknown, never the off
/// branch.
///
/// Every read is a function the caller wires (outbound_submitter_authority_reads.hpp, called from
/// server.cpp), so the logic here is a pure decision a test drives with fakes.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "outbound_sender.hpp"

namespace yuzu::server::outbound {

/// How RBAC enforcement stands.
enum class RbacEnforcement : std::uint8_t {
    Enforced, ///< roles and permissions decide
    Off,      ///< enforcement is off and the view is fresh
    Unknown,  ///< the state could not be confirmed (a degraded view): treated as a hold
};

/// The reads the check makes. An empty function is a read that cannot be made: Unknown.
struct SubmitterAuthorityReads {
    std::function<RbacEnforcement()> enforcement;
    /// `OutboundRequest:Execute`, read together with the stored RBAC setting: true granted, false
    /// definitively denied while that setting is on, nullopt the read could not be completed or the
    /// missing grant is not confirmed.
    std::function<std::optional<bool>(const std::string& username)> holds_execute;
    /// The RBAC-off fallback: the local account's role is admin (the role column submit admission
    /// reads), true or false, nullopt the read could not be completed.
    std::function<std::optional<bool>(const std::string& username)> holds_local_admin_role;
    /// The local account exists and is active: true, false (gone or deactivated), nullopt the
    /// account store could not be read.
    std::function<std::optional<bool>(const std::string& username)> account_active;
};

class OutboundSubmitterAuthority final : public SubmitterAuthority {
public:
    explicit OutboundSubmitterAuthority(SubmitterAuthorityReads reads) : reads_(std::move(reads)) {}

    [[nodiscard]] AuthorityVerdict check(std::string_view submitter) const override;

private:
    SubmitterAuthorityReads reads_;
};

/// The pure decision, for a test to call without an object. Same answers as
/// OutboundSubmitterAuthority::check.
[[nodiscard]] AuthorityVerdict decide_submitter_authority(std::string_view submitter,
                                                          const SubmitterAuthorityReads& reads);

} // namespace yuzu::server::outbound
