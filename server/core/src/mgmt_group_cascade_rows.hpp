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
/// THE LIST comes from `ManagementGroupStore::delete_group_recording_grants`, which locks the
/// deleted group and the groups below it, reads the grants of that locked set in the delete's own
/// transaction, deletes and commits. What it guarantees is stated on that function (the set of
/// groups below the group AT ITS LAST LOCK PASS; a group that commits under the subtree after
/// that waits for a locked parent). A read that fails refuses the delete (nothing is deleted).
/// When COMMIT is not acknowledged the store resolves the outcome itself (`pg_xact_status` on the
/// transaction id, else a checked read: only "the group is gone" counts) and returns it as
/// `DeleteOutcome`: `kCommitted` (the rows below are written), `kRolledBack` (the failure is
/// `store_error`, nothing was deleted) or `kUnknown` (the failure is `outcome_unknown`; no row is
/// written and the grants are logged by `log_unrecorded_cascade`).
///
/// THE ROWS are written AFTER the delete has committed and the delete's own `success` row is
/// written, from the returned list: one row per grant with the verb
/// `management_group.role_cascade_removed` (NOT `management_group.unassign_role`, so the trail
/// cannot read as a deliberate per-grant unassign), `result=success`, `target_type`
/// `ManagementGroup`, `target_id` the group the grant was held on (the deleted group or a
/// descendant), `detail` `<principal_id>:<role_name>; cascade_of=<deleted group id>`. The
/// principal TYPE (user, group) is not in the detail, as in the unassign route's row, so a user
/// and a group principal with the same id and role read alike. The per-grant rows are THE list
/// of who lost access; the delete's `attempted` row carries only the member and descendant
/// counts and its `success` row adds `roles_removed=<n>`, the number of grants removed, so a
/// shortfall of rows is visible.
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
/// Whatever is NOT recorded this way is written to the server log instead
/// (`log_unrecorded_cascade`): at ERROR when the writer stopped or the outcome is unknown, with
/// the deleted group id, the rows written, the total and the first
/// `kMgmtGroupCascadeLogIdentities` unrecorded grants as `group:principal:role` (each through
/// `log_token`); at WARN with counts only when just the row cap applies (the store does not read
/// past the cap, so those identities are not known). Grants past the bound are counted, not named.

#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp"
#include "web_utils.hpp" // audit_token

#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <cstddef>
#include <string>

namespace yuzu::server {

/// Most unrecorded grants the log fallback names in its one line.
inline constexpr std::size_t kMgmtGroupCascadeLogIdentities = 20;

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
mgmt_group_cascade_row_detail(const GroupRoleAssignment& grant,
                              const std::string& deleted_group_id) {
    const auto id = mgmt_group_cut_for_audit(grant.principal_id, kMgmtGroupPrincipalIdMaxBytes);
    const auto role = mgmt_group_cut_for_audit(grant.role_name, kMgmtGroupRoleNameMaxBytes);
    return audit_token(id) + ":" + audit_token(role) +
           "; cascade_of=" + audit_token(deleted_group_id);
}

/// Writes the rows described above for a delete of `deleted_group_id` through `emit(action,
/// result, target_type, target_id, detail) -> bool` (true when the row was stored). `deleted`
/// is what the store returned. Returns false when a row could not be stored (the caller's own
/// emit has already marked the response). Call it AFTER the delete's `success` row.
/// Why some of a delete's grants have no audit row, for `log_unrecorded_cascade`.
enum class CascadeLogReason {
    kWriterStopped, ///< the audit store refused a row and the writer stopped (ERROR)
    kPastRowCap,    ///< the cap cut the list; only the counts are known (WARN)
    kOutcomeUnknown ///< the delete's outcome is not confirmed, no row was written (ERROR)
};

/// Writes what has no audit row to the server log, bounded: the deleted group id, the total, the
/// rows written and, when the store returned grants past `written`, the first
/// `kMgmtGroupCascadeLogIdentities` of them as `group:principal:role` (each through `log_token`;
/// the grants past that bound, and any past the store's read cap, are counted, never named).
/// Never throws.
inline void log_unrecorded_cascade(const ManagementGroupStore::DeletedGroupGrants& deleted,
                                   const std::string& deleted_group_id, std::size_t written,
                                   CascadeLogReason reason) noexcept {
    try {
        std::string named;
        std::size_t shown = 0;
        for (std::size_t i = written;
             i < deleted.grants.size() && shown < kMgmtGroupCascadeLogIdentities; ++i, ++shown) {
            const auto& g = deleted.grants[i];
            if (!named.empty())
                named += ' ';
            named += ::yuzu::log_token(g.group_id) + ":" + ::yuzu::log_token(g.principal_id) +
                     ":" + ::yuzu::log_token(g.role_name);
        }
        const std::size_t unrecorded = deleted.total - written;
        const char* why = reason == CascadeLogReason::kWriterStopped
                              ? "the audit store refused a row and the writer stopped"
                          : reason == CascadeLogReason::kPastRowCap
                              ? "past the row cap"
                              : "the delete's outcome is not confirmed (the group may be gone)";
        std::string tail;
        if (shown > 0)
            tail = "; first " + std::to_string(shown) + " as group:principal:role: " + named +
                   (unrecorded > shown ? " (the rest are counted, not listed)" : "");
        const auto level = reason == CascadeLogReason::kPastRowCap ? spdlog::level::warn
                                                                   : spdlog::level::err;
        spdlog::log(level,
                    "management_group.role_cascade_removed: group {}: {} role grant(s), {} audit "
                    "row(s) written, {} grant(s) not recorded ({}){}",
                    ::yuzu::log_token(deleted_group_id), deleted.total, written, unrecorded, why,
                    tail);
    } catch (...) {
        // Logging must never turn a completed delete into an exception.
    }
}

/// Writes the per-grant rows described above for a delete of `deleted_group_id` through
/// `emit(action, result, target_type, target_id, detail) -> bool` (true when the row was stored).
/// `deleted` is what the store returned for a `kCommitted` outcome. Returns false when a row could
/// not be stored (the caller's own emit has already marked the response). Call it AFTER the
/// delete's `success` row.
template <class Emit>
inline bool emit_cascaded_grant_rows(const ManagementGroupStore::DeletedGroupGrants& deleted,
                                     const std::string& deleted_group_id, Emit&& emit) {
    const std::size_t to_write = deleted.grants.size() < kMgmtGroupDeleteGrantRowCap
                                     ? deleted.grants.size()
                                     : kMgmtGroupDeleteGrantRowCap;
    std::size_t written = 0;
    bool stopped = false;
    for (std::size_t i = 0; i < to_write && !stopped; ++i) {
        const auto& g = deleted.grants[i];
        if (emit(kMgmtGroupRoleCascadeVerb, "success", "ManagementGroup", g.group_id,
                 mgmt_group_cascade_row_detail(g, deleted_group_id)))
            ++written;
        else
            stopped = true;
    }
    if (!stopped && deleted.total > to_write &&
        !emit(kMgmtGroupRoleCascadeVerb, "success", "ManagementGroup", deleted_group_id,
              "roles_truncated=" + std::to_string(deleted.total - to_write) +
                  "; cascade_of=" + audit_token(deleted_group_id)))
        stopped = true;
    if (stopped)
        log_unrecorded_cascade(deleted, deleted_group_id, written,
                               CascadeLogReason::kWriterStopped);
    else if (deleted.total > to_write)
        log_unrecorded_cascade(deleted, deleted_group_id, written, CascadeLogReason::kPastRowCap);
    return !stopped;
}

} // namespace yuzu::server
