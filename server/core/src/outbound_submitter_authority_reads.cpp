#include "outbound_submitter_authority_reads.hpp"

#include <optional>
#include <string>
#include <utility>

#include "rbac_store.hpp"

namespace yuzu::server::outbound {

SubmitterAuthorityReads
make_submitter_authority_reads(const auth::AuthManager& auth, RbacStore* rbac,
                               std::function<RbacEnforcement()> enforcement) {
    SubmitterAuthorityReads reads;
    reads.enforcement = std::move(enforcement);
    reads.holds_execute = [rbac](const std::string& username) -> std::optional<bool> {
        if (!rbac)
            return std::nullopt;
        const auto held = rbac->check_permission_checked(username, "OutboundRequest", "Execute");
        if (!held)
            return std::nullopt;
        return *held;
    };
    reads.holds_local_admin_role = [&auth](const std::string& username) {
        return auth.holds_local_admin_role(username);
    };
    reads.account_active = [&auth](const std::string& username) {
        return auth.account_is_active(username);
    };
    return reads;
}

} // namespace yuzu::server::outbound
