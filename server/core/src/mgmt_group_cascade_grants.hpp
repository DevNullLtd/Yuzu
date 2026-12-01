#pragma once

/// @file mgmt_group_cascade_grants.hpp
/// The role grants a management-group DELETE takes with it, and the per-grant audit rows that
/// record them, on both delete surfaces (REST `DELETE /api/v1/management-groups/{id}` in
/// rest_api_v1.cpp and the Settings page delete in settings_routes.cpp). One copy, so the two
/// surfaces cannot drift. Extend this, never rebuild the read or the rows at a call site.
///
/// WHY: the delete cascades (the role table references the group with ON DELETE CASCADE), and the
/// cascade also removes the grants held on every group BELOW the deleted one. Without a row per
/// grant, an investigator cannot tell WHICH principal lost WHICH role on WHICH group.
///
/// THE READ: `ManagementGroupStore::get_group_roles` is FAIL-SOFT (a failed read returns an empty
/// list, so a failure cannot be told from "no grants") and is deliberately NOT used here. The
/// grants are read through `AccessReviewGrantOwner::read_all_checked`, the one checked read of the
/// group role table: it fails closed (an `unexpected`, never an empty list) and is read in ONE
/// statement. It reads EVERY grant on record (the owner has no per-group form), so it costs a
/// whole-table read per delete; the access-review population budget
/// (`AccessReviewGrantOwner::begin_population_build`) bounds how many such reads run at once, and a
/// request past the budget is refused (retryable), never served a shortened list. The subtree is
/// the deleted group plus `get_descendant_ids` (also checked), and only grants whose
/// `scope_group_id` is in it are kept; fleet-wide grants are never touched by the cascade.
///
/// A read that cannot be completed REFUSES the delete (the caller answers its fixed 503 BEFORE the
/// `attempted` row, so nothing is written and nothing is deleted). An unwired owner is the same
/// refusal: the grants cannot be read, and a delete that cannot record who loses access does not
/// proceed.
///
/// THE ROWS: after the delete has committed and its own `success` row is written, one
/// `management_group.unassign_role` row per grant, the verb, target type and detail shape of the
/// route that unassigns ONE grant (`management_group_role_audit_key` is the one copy of the
/// `principal_id:role_name` key, shared with that route): `result=success`, `target_id` the group
/// the grant was held on (the deleted group, or a descendant), `detail`
/// `<principal_id>:<role_name>; removed=true`. The per-grant rows are THE list of who lost
/// access; the delete's own `attempted` and `success` rows carry only the member and descendant
/// counts. The grants are read before the delete, so they are point-in-time: a grant added
/// between the read and the delete is removed without a row. A cascade row is written under the
/// delete's own session and is told from a deliberate unassign by its place in the trail: it comes
/// after that delete's `success` row, for a group that no longer exists.
///
/// BOUND: at most `kMgmtGroupDeleteGrantRowCap` grant rows are written. Past it ONE further row is
/// written, `management_group.unassign_role` on the deleted group with detail
/// `roles_truncated=<n>` (n the grants not written), never a silent drop.
///
/// A row that cannot be stored keeps the delete (it is already done) and marks the response
/// `Sec-Audit-Failed`; the writer STOPS at the first row it cannot store (a failing audit store
/// would otherwise cost one wait per remaining row), so the rows after it are not written either.

#include "access_review_grant_owner.hpp"
#include "access_review_model.hpp" // ScopedGrant
#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp"

#include <cstddef>
#include <expected>
#include <string>
#include <unordered_set>
#include <vector>

namespace yuzu::server {

/// Most per-grant rows one group delete writes. Each row is a synchronous audit write on the
/// request thread, so the bound is also the bound on that latency.
inline constexpr std::size_t kMgmtGroupDeleteGrantRowCap = 500;

/// The `<principal_id>:<role_name>` key of a group role audit row, each value cut at the cap of
/// its own field (`kMgmtGroupPrincipalIdMaxBytes`, `kMgmtGroupRoleNameMaxBytes`). A value over its
/// cap is cut back to a UTF-8 character boundary and marked with `~`; the route that unassigns
/// one grant bounds its detail with this, because that route has no length cap on the way in (a
/// row stored over the assign cap some other way must stay removable). The caller has already
/// held both values to clean, valid UTF-8 (`mgmt_group_text_is_clean`).
[[nodiscard]] inline std::string mgmt_group_role_audit_key(const std::string& principal_id,
                                                           const std::string& role_name) {
    const auto cut = [](const std::string& v, std::size_t cap) {
        if (v.size() <= cap)
            return v;
        std::size_t n = cap;
        while (n > 0 && (static_cast<unsigned char>(v[n]) & 0xC0) == 0x80)
            --n;
        return v.substr(0, n) + "~";
    };
    return cut(principal_id, kMgmtGroupPrincipalIdMaxBytes) + ":" +
           cut(role_name, kMgmtGroupRoleNameMaxBytes);
}

/// Reads the grants held on `group_id` and every group below it. `unexpected` carries a short
/// fixed reason (never database text) when the grants cannot be read: no owner wired, the
/// descendant walk failed, the read budget is spent, or the read itself failed.
[[nodiscard]] inline std::expected<std::vector<ScopedGrant>, std::string>
read_cascaded_group_grants(const AccessReviewGrantOwner* owner, const ManagementGroupStore& store,
                           const std::string& group_id) {
    if (owner == nullptr)
        return std::unexpected(std::string("grant owner not wired"));
    const auto descendants = store.get_descendant_ids(group_id);
    if (!descendants)
        return std::unexpected(std::string("descendant read failed"));
    // The slot is held for the duration of the whole-table read and released on return.
    auto lease = owner->begin_population_build();
    if (!lease)
        return std::unexpected(lease.error());
    auto all = owner->read_all_checked();
    if (!all)
        return std::unexpected(all.error());

    std::unordered_set<std::string> subtree(descendants->begin(), descendants->end());
    subtree.insert(group_id);
    std::vector<ScopedGrant> kept;
    for (auto& g : *all)
        if (!g.scope_group_id.empty() && subtree.contains(g.scope_group_id))
            kept.push_back(std::move(g));
    return kept;
}

/// Writes the per-grant rows described above through `emit(action, result, target_type,
/// target_id, detail) -> bool` (true when the row was stored). Returns false when a row could
/// not be stored (the caller's own emit has already marked the response). Call it AFTER the
/// delete's `success` row.
template <class Emit>
inline bool emit_cascaded_grant_rows(const std::vector<ScopedGrant>& grants,
                                     const std::string& deleted_group_id, Emit&& emit) {
    constexpr const char* kAction = "management_group.unassign_role";
    const std::size_t written = grants.size() < kMgmtGroupDeleteGrantRowCap
                                    ? grants.size()
                                    : kMgmtGroupDeleteGrantRowCap;
    for (std::size_t i = 0; i < written; ++i) {
        const auto& g = grants[i];
        if (!emit(kAction, "success", "ManagementGroup", g.scope_group_id,
                  mgmt_group_role_audit_key(g.principal_id, g.role_name) + "; removed=true"))
            return false;
    }
    if (grants.size() > written &&
        !emit(kAction, "success", "ManagementGroup", deleted_group_id,
              "roles_truncated=" + std::to_string(grants.size() - written)))
        return false;
    return true;
}

} // namespace yuzu::server
