#pragma once

/// @file mgmt_group_update_detail.hpp
/// The `detail` of every `management_group.update` audit row, on both update surfaces (REST
/// `PUT /api/v1/management-groups/{id}` in rest_api_v1.cpp and the MCP tool
/// `update_management_group` in mcp_server.cpp). One copy, so the two surfaces cannot drift.
/// Extend this, never rebuild a key at a call site.
///
/// Two keys:
///   - the NAME key (`mgmt_group_update_name_key`): the group name the update leaves, or
///     `(not recordable)` when `mgmt_group_name_ok` refuses it. A recordable name is also passed
///     through `log_key_token`, which folds the Unicode line breaks `mgmt_group_name_ok` lets
///     through (NEL and the other C1 controls, U+2028, U+2029). This is the `detail` of the
///     `attempted` row and of the `session_revoked` and `permission_revoked` rows (nothing was
///     changed or tried).
///   - the CHANGE key (`mgmt_group_update_change_key`): the `detail` of the `success` row and of
///     the failure rows written after the store call (`name_conflict`, `validation_refused`,
///     `store_error`, `group_not_found`; on those the fields say what the refused update would
///     have changed). It is `[parent_id=<old>-><new>] [membership_type=<old>-><new>]
///     [scope_expression=<old>-><new>] [description=changed] name=<name key>`: only the fields
///     that differ, in that order, the name last because it can hold spaces. An empty value is
///     `(empty)`. `description` records only that it changed, not its value.
///
/// Every old and new value is cut at `kMgmtGroupUpdateValueCapBytes` on a UTF-8 character
/// boundary (a cut value ends in `~`) and passed through `audit_token` (a space, `=`, `,` or a
/// control byte becomes `_`, so a value cannot forge an adjacent field or split the line;
/// CWE-117). The mapping is lossy by design: two different values can render alike, and a
/// value that itself contains `->` reads ambiguously. With three fields at two values each the
/// key is at most about 3 * 2 * 96 + 100 + 256 = 1 KB.

#include "management_group_types.hpp"
#include "mgmt_group_limits.hpp"
#include "web_utils.hpp" // audit_token

#include <yuzu/log_token.hpp> // log_key_token

#include <cstddef>
#include <string>

namespace yuzu::server {

/// Most bytes of ONE old or new value in a change key.
inline constexpr std::size_t kMgmtGroupUpdateValueCapBytes = 96;

/// The name key: see the file comment.
[[nodiscard]] inline std::string mgmt_group_update_name_key(const std::string& name) {
    return mgmt_group_name_ok(name) ? ::yuzu::log_key_token(name) : std::string("(not recordable)");
}

namespace detail {
/// `v` cut to the value cap back to a UTF-8 character boundary (marked `~`), then `audit_token`.
/// An empty value reads `(empty)`.
[[nodiscard]] inline std::string update_value_token(const std::string& v) {
    if (v.empty())
        return "(empty)";
    std::string cut = v;
    if (cut.size() > kMgmtGroupUpdateValueCapBytes) {
        std::size_t n = kMgmtGroupUpdateValueCapBytes;
        // Back up over continuation bytes so the cut ends on a character boundary (a value that
        // is not valid UTF-8 is cut at a byte and then folded to `_` by audit_token).
        while (n > 0 && (static_cast<unsigned char>(cut[n]) & 0xC0) == 0x80)
            --n;
        cut = cut.substr(0, n) + "~";
    }
    return audit_token(cut);
}
inline void append_change(std::string& out, const char* field, const std::string& before,
                          const std::string& after) {
    if (before == after)
        return;
    out += field;
    out += '=';
    out += update_value_token(before);
    out += "->";
    out += update_value_token(after);
    out += ' ';
}
} // namespace detail

/// The change key between the group as it was (`before`) and as the update leaves it (`after`).
[[nodiscard]] inline std::string mgmt_group_update_change_key(const ManagementGroup& before,
                                                              const ManagementGroup& after) {
    std::string out;
    detail::append_change(out, "parent_id", before.parent_id, after.parent_id);
    detail::append_change(out, "membership_type", before.membership_type, after.membership_type);
    detail::append_change(out, "scope_expression", before.scope_expression,
                          after.scope_expression);
    if (before.description != after.description)
        out += "description=changed ";
    return out + "name=" + mgmt_group_update_name_key(after.name);
}

} // namespace yuzu::server
