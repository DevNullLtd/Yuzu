#pragma once

/// @file mgmt_group_cascade_rows.hpp
/// The audit rows that record the role grants a management-group DELETE took with it, on both
/// delete surfaces (REST `DELETE /api/v1/management-groups/{id}` in rest_api_v1.cpp and the
/// Settings page delete in settings_routes.cpp). One copy, so the two surfaces cannot drift.
/// Extend this, never rebuild the rows at a call site.
///
/// WHY: the delete cascades (the role table references the group with ON DELETE CASCADE), and the
/// cascade also removes the grants held on every group BELOW the deleted one. Without a row per
/// grant, an investigator cannot tell WHICH principal lost WHICH role on WHICH group.
///
/// THE LIST comes from `ManagementGroupStore::delete_group_recording_grants`, which reads the
/// grants INSIDE the delete's own transaction (the subtree is locked first), so the list and the
/// delete see the same rows, and a read that fails refuses the delete (nothing is deleted).
///
/// THE ROWS are written AFTER the delete has committed and the delete's own `success` row is
/// written, from the returned list: one row per grant with the verb
/// `management_group.role_cascade_removed` (NOT `management_group.unassign_role`, so the trail
/// cannot read as a deliberate per-grant unassign), `result=success`, `target_type`
/// `ManagementGroup`, `target_id` the group the grant was held on (the deleted group or a
/// descendant), `detail` `<principal_id>:<role_name>; cascade_of=<deleted group id>`. The
/// per-grant rows are THE list of who lost access; the delete's own `attempted` and `success`
/// rows (written before and after the delete) carry only the member and descendant counts.
///
/// Every caller-controlled value in a detail passes `audit_token` (a space, `=`, `,` or a control
/// byte becomes `_`, so a value cannot forge an adjacent field or split the line; CWE-117) after
/// being cut at the cap of its own field (`kMgmtGroupPrincipalIdMaxBytes`,
/// `kMgmtGroupRoleNameMaxBytes`), a cut marked `~`.
///
/// BOUND: at most `kMgmtGroupDeleteGrantRowCap` grant rows are written (the store reads at most
/// that many). Past it ONE further `management_group.role_cascade_removed` row is written on the
/// deleted group with detail `roles_truncated=<n>; cascade_of=<deleted group id>` (n the grants
/// not written), never a silent drop.
///
/// A row that cannot be stored keeps the delete (it is already committed) and marks the response
/// `Sec-Audit-Failed`; the writer STOPS at the first row it cannot store (a failing audit store
/// would otherwise cost one wait per remaining row), so the rows after it are not written either.

#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp"
#include "web_utils.hpp" // audit_token

#include <cstddef>
#include <string>

namespace yuzu::server {

/// The audit verb of one grant removed by a group delete's cascade.
inline constexpr const char* kMgmtGroupRoleCascadeVerb = "management_group.role_cascade_removed";

/// Most per-grant rows (and so most grants the store reads) one group delete writes. Each row is a
/// synchronous audit write on the request thread, so the bound is also the bound on that latency.
inline constexpr std::size_t kMgmtGroupDeleteGrantRowCap = 500;

/// `v` cut to `cap` bytes back to a UTF-8 character boundary, marked with `~` when cut. The
/// caller has already held `v` to valid UTF-8 (a stored value is: the store writes
/// `sanitize_pg_text`).
[[nodiscard]] inline std::string mgmt_group_cut_for_audit(const std::string& v, std::size_t cap) {
    if (v.size() <= cap)
        return v;
    std::size_t n = cap;
    while (n > 0 && (static_cast<unsigned char>(v[n]) & 0xC0) == 0x80)
        --n;
    return v.substr(0, n) + "~";
}

/// The `<principal_id>:<role_name>` key of the unassign route's rows, each value cut at the cap of
/// its own field. That route has no length cap on the way in (a row stored over the assign cap
/// some other way must stay removable), so it bounds its detail with this.
[[nodiscard]] inline std::string mgmt_group_role_audit_key(const std::string& principal_id,
                                                           const std::string& role_name) {
    return mgmt_group_cut_for_audit(principal_id, kMgmtGroupPrincipalIdMaxBytes) + ":" +
           mgmt_group_cut_for_audit(role_name, kMgmtGroupRoleNameMaxBytes);
}

/// The `detail` of one cascade row: `<principal_id>:<role_name>; cascade_of=<deleted group id>`,
/// every value cut and passed through `audit_token`.
[[nodiscard]] inline std::string
mgmt_group_cascade_row_detail(const GroupRoleAssignment& grant, const std::string& deleted_group_id) {
    return audit_token(mgmt_group_cut_for_audit(grant.principal_id, kMgmtGroupPrincipalIdMaxBytes)) +
           ":" + audit_token(mgmt_group_cut_for_audit(grant.role_name, kMgmtGroupRoleNameMaxBytes)) +
           "; cascade_of=" + audit_token(deleted_group_id);
}

/// Writes the rows described above for a delete of `deleted_group_id` through `emit(action,
/// result, target_type, target_id, detail) -> bool` (true when the row was stored). `deleted`
/// is what the store returned. Returns false when a row could not be stored (the caller's own
/// emit has already marked the response). Call it AFTER the delete's `success` row.
template <class Emit>
inline bool emit_cascaded_grant_rows(const ManagementGroupStore::DeletedGroupGrants& deleted,
                                     const std::string& deleted_group_id, Emit&& emit) {
    const std::size_t written = deleted.grants.size() < kMgmtGroupDeleteGrantRowCap
                                    ? deleted.grants.size()
                                    : kMgmtGroupDeleteGrantRowCap;
    for (std::size_t i = 0; i < written; ++i) {
        const auto& g = deleted.grants[i];
        if (!emit(kMgmtGroupRoleCascadeVerb, "success", "ManagementGroup", g.group_id,
                  mgmt_group_cascade_row_detail(g, deleted_group_id)))
            return false;
    }
    if (deleted.total > written &&
        !emit(kMgmtGroupRoleCascadeVerb, "success", "ManagementGroup", deleted_group_id,
              "roles_truncated=" + std::to_string(deleted.total - written) +
                  "; cascade_of=" + audit_token(deleted_group_id)))
        return false;
    return true;
}

} // namespace yuzu::server
