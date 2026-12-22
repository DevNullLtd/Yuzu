#pragma once

/// @file service_minter_authority.hpp
/// The one decision of what the account that minted a service-scoped API token can do NOW. A
/// service-scoped token may do to a device only what its minter can do to that device at the time
/// of the request, and never more than the `ITServiceOwner` ceiling. This file answers the minter
/// half: is the minting account active, and does it hold the pair. The ceiling, the service-tag
/// match and the HTTP answer (status, body, audit row, metric) belong to the calling gate.
///
/// Both functions only ever REFUSE: they add no authority to any caller. Nothing is cached here
/// beyond what `RbacStore::check_permission_checked` already caches, so a removed grant or a
/// deactivated account is seen on the next call (within the RBAC generation refresh bound for a
/// change made on another replica).
///
/// EXTEND these two functions; do not add a second account-state or minter-grant rule at a route.

#include <cstdint>
#include <string>

namespace yuzu::server {
class ManagementGroupStore;
class RbacStore;
class ScimStore;
namespace auth {
class AuthManager;
}
} // namespace yuzu::server

namespace yuzu::server::authz {

/// Zero refuses on purpose: a value-initialised `MinterAccountState{}` must never read "active".
enum class MinterAccountState : std::uint8_t {
    Inactive = 0, ///< the account is deactivated or removed (or the principal is not mintable)
    Unavailable,  ///< a read failed: refuse, retryable
    Active,
};

/// THE one answer to "is the account that minted this service-scoped token active right now".
///
///  - `oidc:` / `saml:` identity: the token-issuance gate's own decision (`decide_issuance`), so a
///    linked and deactivated or orphaned SCIM record is Inactive and an unreadable one is
///    Unavailable; and, when it admits (an active link, or NO SCIM record: never linked, or
///    `scim` is null), the account row too (an OIDC or SAML sign-in writes it): a deactivated or
///    removed row is Inactive and an unreadable one Unavailable. A manager with no account store
///    attached, or an id the store cannot hold (`is_valid_principal`: a SAML NameID with a
///    space, `=`, `;`, backslash or quote, or an id over 255 bytes), has no row to read and
///    keeps the SCIM answer.
///  - `engine:` principal or an empty string: Inactive.
///  - any other (local-style) username: `AuthManager::get_user_role`, which reads active accounts
///    only. No such account is Inactive; a store error is Unavailable.
///
/// `scim` is null when SCIM is not enabled, exactly as the issuance gate is wired.
[[nodiscard]] MinterAccountState minter_account_state(const auth::AuthManager& auth_mgr,
                                                      const ScimStore* scim,
                                                      const std::string& minter);

/// Zero refuses, as above.
enum class MinterVerdict : std::uint8_t {
    DenyGrant = 0, ///< active account that does not hold the pair for this device
    DenyInactive,  ///< the minting account is deactivated or removed
    Degraded,      ///< a read failed: refuse, retryable
    Admit,
};

struct MinterResult {
    MinterVerdict verdict{MinterVerdict::DenyGrant};
    /// Set only for `Degraded`. Closed set: "account", "rbac_store", "mgmt_group_store".
    const char* degrade_source{nullptr};
    /// Set only for `Degraded` with source "rbac_store": the closed reason label of the failed
    /// read (`ceiling_degrade_reason`). Informational: no production caller reads it, and the
    /// refusal does not bump `yuzu_server_rbac_read_degrade_total` (the stores count their own).
    const char* degrade_reason{nullptr};
};

/// THE one decision of "may the account that minted this service-scoped token do
/// <securable>:<operation> to <agent_id> right now". The account state is decided FIRST, so
/// `DenyGrant` always means an active account: granting the pair would admit.
///
/// The grant half is `RbacStore::check_scoped_permission_checked` on the minter (fleet-wide grant,
/// group-held roles, management-group grants and deny precedence, exactly as for an operator). An
/// empty `agent_id` asks the fleet-wide form, `check_permission_checked`. A null `mgmt` store with
/// an `agent_id` and no fleet-wide grant is `Degraded`, not `DenyGrant`: a group grant could not be
/// ruled out.
///
/// The caller has already refused a request with RBAC enforcement off.
[[nodiscard]] MinterResult
service_minter_check(const auth::AuthManager& auth_mgr, const ScimStore* scim,
                     const RbacStore& rbac, const ManagementGroupStore* mgmt,
                     const std::string& minter, const std::string& securable,
                     const std::string& operation, const std::string& agent_id);

} // namespace yuzu::server::authz
