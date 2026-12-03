#pragma once

/// @file mgmt_group_delete_key.hpp
/// The `detail` key of every `management_group.delete` audit row, on both delete surfaces (REST
/// `DELETE /api/v1/management-groups/{id}` in rest_api_v1.cpp and the Settings page delete in
/// settings_routes.cpp): `members=<n> descendants=<n> name=<group name>`. One copy, so the two
/// surfaces cannot drift. Extend this, never rebuild the key at a call site.
///
/// A group delete cascades (the parent, member and role tables reference the group with ON DELETE
/// CASCADE), so the `attempted` row records what the delete will take with it, AS READ JUST BEFORE
/// the delete (a point-in-time count, not a list):
///   - `members`: the DIRECT members of this group only, not those of its descendants;
///   - `descendants`: the groups below this one.
/// A count that could not be read is `unreadable`, never 0, and a failed count never refuses the
/// delete.
///
/// The role grants the cascade also removes are NOT counted in the key. They are read inside the
/// delete's own transaction (`ManagementGroupStore::delete_group_recording_grants`) and recorded
/// one row each after the delete, by mgmt_group_cascade_rows.hpp (`get_group_roles` is fail-soft,
/// so a count built on it could read as a false zero, and is not used).
///
/// The name is last because it can hold spaces (a reader takes the key's counts from the front),
/// and is `(not recordable)` when it is over the length bound, holds a control byte or is not
/// valid UTF-8 (`mgmt_group_name_ok`), so no unclean text reaches the audit trail. A name that
/// passes that test is also passed through `log_key_token`, which folds the Unicode line breaks
/// `mgmt_group_name_ok` lets through (NEL and the other C1 controls, U+2028, U+2029) to `_`.
///
/// The `success` row of a delete carries the same key with `roles_removed=<n>` inserted before
/// the name (`mgmt_group_delete_success_key`): the number of role grants the cascade removed
/// (this group's and every descendant's), so "no per-grant rows" can be told from "the rows were
/// lost". The `attempted` and failure rows do not carry it (the grants are not known until the
/// delete's own transaction has read them).

#include "management_group_store.hpp"
#include "mgmt_group_limits.hpp"

#include <yuzu/log_token.hpp> // log_key_token

#include <cstddef>
#include <string>

namespace yuzu::server {

/// Reads the counts for `group` (an existing group) and builds the key. Never throws on a failed
/// read; each failed count renders `unreadable`.
[[nodiscard]] inline std::string mgmt_group_delete_audit_key(const ManagementGroupStore& store,
                                                             const ManagementGroup& group) {
    const auto count_text = [](const auto& list) -> std::string {
        return list ? std::to_string(list->size()) : std::string("unreadable");
    };
    // A COUNT(*), not the member list: a very large group must not be materialised to be counted.
    const auto members = store.count_members_checked(group.id);
    const auto descendants = store.get_descendant_ids(group.id);
    return "members=" + (members ? std::to_string(*members) : std::string("unreadable")) +
           " descendants=" + count_text(descendants) +
           " name=" +
           (mgmt_group_name_ok(group.name) ? ::yuzu::log_key_token(group.name)
                                           : std::string("(not recordable)"));
}

/// The key of a delete's `success` row: `key` (from `mgmt_group_delete_audit_key`) with
/// ` roles_removed=<n>` inserted before the ` name=` field.
[[nodiscard]] inline std::string mgmt_group_delete_success_key(const std::string& key,
                                                               std::size_t roles_removed) {
    const auto at = key.find(" name=");
    const std::string field = " roles_removed=" + std::to_string(roles_removed);
    if (at == std::string::npos)
        return key + field;
    return key.substr(0, at) + field + key.substr(at);
}

} // namespace yuzu::server
