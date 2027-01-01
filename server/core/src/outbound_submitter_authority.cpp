#include "outbound_submitter_authority.hpp"

#include "outbound_submit_common.hpp"

namespace yuzu::server::outbound {

AuthorityVerdict decide_submitter_authority(std::string_view submitter,
                                            const SubmitterAuthorityReads& reads) {
    // An empty id, and a federated id (it contains a colon: a local account name never does), is
    // never permitted. The submit surface refuses both, so a stored one is a row that should not
    // exist: it ends dead rather than waiting for an answer nobody can give.
    if (submitter.empty() || is_federated_principal(submitter))
        return AuthorityVerdict::Denied;
    const std::string username{submitter};

    // 1. The grant. Every read that is needed must complete; a missing function cannot.
    if (!reads.enforcement)
        return AuthorityVerdict::Unknown;
    std::optional<bool> granted;
    switch (reads.enforcement()) {
    case RbacEnforcement::Enforced:
        if (!reads.holds_execute)
            return AuthorityVerdict::Unknown;
        granted = reads.holds_execute(username);
        break;
    case RbacEnforcement::Off:
        if (!reads.holds_local_admin_role)
            return AuthorityVerdict::Unknown;
        granted = reads.holds_local_admin_role(username);
        break;
    case RbacEnforcement::Unknown:
        return AuthorityVerdict::Unknown;
    }
    if (!granted)
        return AuthorityVerdict::Unknown;
    if (!*granted)
        return AuthorityVerdict::Denied;

    // 2. A grant row survives a deactivation, so the local account must also still be active.
    if (!reads.account_active)
        return AuthorityVerdict::Unknown;
    const auto active = reads.account_active(username);
    if (!active)
        return AuthorityVerdict::Unknown;
    return *active ? AuthorityVerdict::Permitted : AuthorityVerdict::Denied;
}

AuthorityVerdict OutboundSubmitterAuthority::check(std::string_view submitter) const {
    return decide_submitter_authority(submitter, reads_);
}

} // namespace yuzu::server::outbound
