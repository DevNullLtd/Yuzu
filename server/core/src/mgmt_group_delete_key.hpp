#pragma once

/// @file mgmt_group_delete_key.hpp
/// The `detail` key of every `management_group.delete` audit row, on both delete surfaces (REST
/// `DELETE /api/v1/management-groups/{id}` in rest_api_v1.cpp and the Settings page delete in
/// settings_routes.cpp): `members=<n> descendants=<n> roles=<n> name=<group name>`. One copy, so
/// the two surfaces cannot drift. Extend this, never rebuild the key at a call site.
///
/// A group delete cascades (the parent, member and role tables reference the group with ON DELETE
/// CASCADE), so the `attempted` row records what the delete will take with it, AS READ JUST BEFORE
/// the delete (a point-in-time count, not a list):
///   - `members`: the DIRECT members of this group only, not those of its descendants;
///   - `descendants`: the groups below this one;
///   - `roles`: the role grants held on this group only (not on its descendants).
/// A count that could not be read is `unreadable`, never 0, and a failed count never refuses the
/// delete. `get_group_roles` is fail-soft (a failed read returns an empty list), so a failure of
/// that read ALONE cannot be told from "no grants"; the two checked reads share its store, so when
/// either of them failed `roles` is `unreadable` too.
///
/// The name is last because it can hold spaces (a reader takes the key's counts from the front),
/// and is `(not recordable)` when it is over the length bound, holds a control byte or is not
/// valid UTF-8 (`mgmt_group_name_ok`), so no unclean text reaches the audit trail.

#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp"

#include <string>

namespace yuzu::server {

/// Reads the counts for `group` (an existing group) and builds the key. Never throws on a failed
/// read; each failed count renders `unreadable`.
[[nodiscard]] inline std::string mgmt_group_delete_audit_key(const ManagementGroupStore& store,
                                                             const ManagementGroup& group) {
    const auto count_text = [](const auto& list) -> std::string {
        return list ? std::to_string(list->size()) : std::string("unreadable");
    };
    const auto members = store.get_members_checked(group.id);
    const auto descendants = store.get_descendant_ids(group.id);
    const std::string roles = (members && descendants)
                                  ? std::to_string(store.get_group_roles(group.id).size())
                                  : std::string("unreadable");
    return "members=" + count_text(members) + " descendants=" + count_text(descendants) +
           " roles=" + roles +
           " name=" + (mgmt_group_name_ok(group.name) ? group.name : "(not recordable)");
}

} // namespace yuzu::server
