#include "service_minter_authority.hpp"

#include "authz_gates.hpp" // authz::ceiling_degrade_reason: the closed RBAC degrade labels
#include "rbac_store.hpp"
#include "refusal_log_throttle.hpp" // one warn a minute for an unreadable SCIM link
#include "token_issuance_gate.hpp" // decide_issuance: the one SCIM-record rule

#include <yuzu/log_token.hpp>
#include <yuzu/server/auth.hpp>

#include <spdlog/spdlog.h>

namespace yuzu::server::authz {

namespace {

/// Asked on every service-token request while an outage lasts, so at most one line a minute.
void warn_link_unreadable(const std::string& minter) {
    static RefusalLogThrottle throttle;
    if (throttle.should_warn("scim_link"))
        spdlog::warn("service minter: the SCIM identity link of '{}' could not be read, so its "
                     "service-scoped tokens are refused until it can",
                     ::yuzu::log_key_token(minter));
}

/// An SSO minter's account state. THE one mapping for an SSO identity the server holds no SCIM
/// record for: `decide_issuance` answers `kAdmit` for it, as it does for a linked active record,
/// and both read Active here. Refusing the unrecorded identity instead means telling those two
/// apart in this function (`ScimStore::linked_resource_active_for_principal`), nowhere else.
MinterAccountState sso_minter_state(const ScimStore* scim, const std::string& minter) {
    switch (decide_issuance(scim, minter)) {
    case IssuanceVerdict::kAdmit:
        return MinterAccountState::Active;
    case IssuanceVerdict::kRefused:
        return MinterAccountState::Inactive;
    case IssuanceVerdict::kUnavailable:
        warn_link_unreadable(minter);
        return MinterAccountState::Unavailable;
    }
    return MinterAccountState::Inactive; // an out-of-range verdict refuses
}

} // namespace

MinterAccountState minter_account_state(const auth::AuthManager& auth_mgr, const ScimStore* scim,
                                        const std::string& minter) {
    // A service scope on an engine credential is a corrupted row, refused by the gates before
    // this is reached; refuse it here too.
    if (minter.empty() || minter.starts_with("engine:"))
        return MinterAccountState::Inactive;
    if (minter.starts_with("oidc:") || minter.starts_with("saml:"))
        return sso_minter_state(scim, minter);

    const auto role = auth_mgr.get_user_role(minter);
    if (role)
        return MinterAccountState::Active;
    return role.error() == auth::AuthManager::GetUserRoleError::NotFound
               ? MinterAccountState::Inactive
               : MinterAccountState::Unavailable;
}

MinterResult service_minter_check(const auth::AuthManager& auth_mgr, const ScimStore* scim,
                                  const RbacStore& rbac, const ManagementGroupStore* mgmt,
                                  const std::string& minter, const std::string& securable,
                                  const std::string& operation, const std::string& agent_id) {
    const MinterAccountState account = minter_account_state(auth_mgr, scim, minter);
    if (account == MinterAccountState::Unavailable)
        return {MinterVerdict::Degraded, "account", nullptr};
    if (account != MinterAccountState::Active)
        return {MinterVerdict::DenyInactive, nullptr, nullptr};

    const bool scoped = !agent_id.empty();
    const auto granted =
        scoped ? rbac.check_scoped_permission_checked(minter, securable, operation, agent_id, mgmt)
               : rbac.check_permission_checked(minter, securable, operation);
    if (!granted) {
        // The management-group store counts its own degraded reads, so no RBAC label here.
        if (granted.error() == kRbacErrMgmtGroupReadDegraded)
            return {MinterVerdict::Degraded, "mgmt_group_store", nullptr};
        return {MinterVerdict::Degraded, "rbac_store", ceiling_degrade_reason(granted.error())};
    }
    if (*granted)
        return {MinterVerdict::Admit, nullptr, nullptr};
    if (scoped && mgmt == nullptr)
        return {MinterVerdict::Degraded, "mgmt_group_store", nullptr};
    return {MinterVerdict::DenyGrant, nullptr, nullptr};
}

} // namespace yuzu::server::authz
