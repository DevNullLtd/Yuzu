#pragma once

/// @file outbound_submitter_authority_reads.hpp
/// The production reads behind the sender's submitter check (outbound_submitter_authority.hpp),
/// built from the account manager and the RBAC store so a test can drive the same wiring the
/// server uses.
///
/// - `holds_execute` (RBAC enforced): `OutboundRequest:Execute` through
///   `RbacStore::check_permission_confirmed`: a failed read, and a missing grant while the stored
///   RBAC setting (read in the same statement as the grant) is not on, are reads that could not
///   be completed. No RBAC store is a read that cannot be made.
/// - `holds_local_admin_role` (RBAC off): the local account's role column, the record submit
///   admission reads under RBAC off, through `AuthManager::holds_local_admin_role`. The
///   `Administrator` grant row is not read on this path.
/// - `account_active`: the account is active, through `AuthManager::account_is_active`.
///
/// `enforcement` is the caller's: it needs the server's view of the enforcement state.
///
/// Lifetime: the returned reads keep a reference to `auth` and the pointer `rbac`; both must
/// outlive every call of them.

#include <functional>

#include <yuzu/server/auth_types.hpp>

#include "outbound_submitter_authority.hpp"

namespace yuzu::server::auth {
class AuthManager;
}

namespace yuzu::server {
class RbacStore;
}

namespace yuzu::server::outbound {

[[nodiscard]] SubmitterAuthorityReads
make_submitter_authority_reads(const auth::AuthManager& auth, RbacStore* rbac,
                               std::function<RbacEnforcement()> enforcement);

} // namespace yuzu::server::outbound
