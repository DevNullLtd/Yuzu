#include "token_issuance_gate.hpp"

namespace yuzu::server {

IssuanceVerdict verdict_for_link_state(const std::optional<LinkedResourceState>& state) {
    if (!state)
        return IssuanceVerdict::kUnavailable;
    if (!state->scim_id)
        return IssuanceVerdict::kAdmit; // genuinely unlinked
    if (state->active.has_value() && *state->active)
        return IssuanceVerdict::kAdmit;
    return IssuanceVerdict::kRefused; // deactivated, or an orphaned link (active unset)
}

IssuanceVerdict decide_issuance(const ScimStore* scim, const std::string& principal_id) {
    if (!principal_id.starts_with("oidc:") && !principal_id.starts_with("saml:"))
        return IssuanceVerdict::kAdmit;
    if (scim == nullptr)
        return IssuanceVerdict::kAdmit;
    return verdict_for_link_state(scim->linked_resource_active_for_principal(principal_id));
}

} // namespace yuzu::server
