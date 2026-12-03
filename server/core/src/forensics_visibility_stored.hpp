#pragma once

/// @file forensics_visibility_stored.hpp
/// Who may read Forensics-tier rows when all the server holds is a stored username (no request).
///
/// Why a separate file: `forensics_visibility.{hpp,cpp}`, the session resolver, are pinned free of
/// any store. This resolver has no session to ask `AuthRoutes` with, so it reads the RBAC store
/// itself. It makes ONE global proof and never a scoped lookup. Operator surfaces never use it.
/// `tests/test_forensics_tier_wiring_lexical.py` pins this file too.

#include <optional>
#include <string>
#include <utility>

#include "authz_model.hpp"
#include "dispatch_destructive_gate.hpp" // kForensicsSecurable
#include "forensics_visibility.hpp"
#include "rbac_store.hpp"
#include "schedule_arming_check.hpp" // ArmingResult, LegacyAdminFn

namespace yuzu::server {

/// The sessionless twin of `resolve_forensics_visible`, for a BARE STORED USERNAME with no request
/// (the file search job tick, asking for the job creator). Operator surfaces never use it: they
/// have a session and go through `resolve_forensics_visible`. Same shape of rule as
/// `schedule_arming_permitted`, one global proof of (Forensics, Read), same tri-state:
///   * empty username => Denied;
///   * null `rbac` => Unknown(Unwired); a store that is not open => Unknown(RbacUnavailable);
///   * RBAC enforcement not in effect (`rbac_enforcement_in_effect`) => the topology floor
///     (Forensics:Read is administrator-only while RBAC is off): an engine principal name is
///     Denied, otherwise `legacy_admin` (the creator's CURRENT legacy admin role, read lazily and
///     never cached): true => Granted, false or unset => Denied, unexpected =>
///     Unknown(RbacUnavailable);
///   * enforcement in effect => `check_permission_checked`: error => Unknown(RbacUnavailable),
///     true => Granted, false => Denied. `legacy_admin` is not called.
/// There is no session, so no JIT elevation, MCP tier or service scope applies, and no
/// management-group grant is consulted. Every Unknown is counted like the session resolver's.
[[nodiscard]] inline ForensicsVisibility
resolve_forensics_visible_stored(const RbacStore* rbac, yuzu::MetricsRegistry* metrics,
                                 const std::string& username, const LegacyAdminFn& legacy_admin) {
    if (username.empty())
        return ForensicsVisibility{std::in_place, authz::deny_all()};
    if (!rbac)
        return note_forensics_unknown(metrics, ForensicsUnknown::Unwired);
    if (!rbac->is_open())
        return note_forensics_unknown(metrics, ForensicsUnknown::RbacUnavailable);

    ArmingResult held{false};
    if (rbac_enforcement_in_effect(rbac))
        held = rbac->check_permission_checked(username, std::string{kForensicsSecurable}, "Read");
    // RBAC off: the topology floor. Never an engine principal; only a CURRENT legacy admin.
    else if (!authz::is_engine_principal_name(username) && legacy_admin)
        held = legacy_admin();

    if (!held)
        return note_forensics_unknown(metrics, ForensicsUnknown::RbacUnavailable);
    if (*held)
        return ForensicsVisibility{std::in_place, std::nullopt}; // Granted, global
    return ForensicsVisibility{std::in_place, authz::deny_all()};
}

} // namespace yuzu::server
