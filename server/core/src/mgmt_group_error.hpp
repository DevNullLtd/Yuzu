#pragma once

/// @file mgmt_group_error.hpp
/// The one answer to "is this ManagementGroupStore error message a store fault?", shared by the
/// REST create, update and assign-role routes (rest_api_v1.cpp), the Settings create form
/// (settings_routes.cpp) and the four MCP management-group write tools (mcp_server.cpp: create,
/// update, add member, assign role), so those three cannot drift. The other REST group routes
/// (delete, add and remove member) map store errors on their own and are NOT routed through it.
/// The create audit token (`create_failure_token`, below) is shared by the three create surfaces
/// and by the REST update. The `detail` of every failure audit row of the create, update,
/// add-member, remove-member, assign-role, unassign-role and delete writes comes from
/// `mgmt_group_failure_detail` (below); the REST update and the REST and Settings deletes also use
/// `kMgmtGroupTokenStoreError` for their store-fault row.
///
/// The store returns `std::expected<..., std::string>`. A fault of the store itself (not open, no
/// pool connection, a failed query) carries one of the FIXED messages below, always at the START
/// of the string. Every other message is a validation answer, and some of those echo caller text
/// (`RbacStore::validate_assignment` writes "unrecognized principal_type '<value>'"). Matching
/// the word "failed" anywhere in the message let a caller value holding that word turn a client
/// error into a retryable 503 with a failure audit row, so the match is on the fixed prefix only
/// and caller text can never be at the start of a message.
///
/// A NEW message in management_group_store.cpp forces a decision: the tests tagged
/// `[mgmt_group_error]` (tests/unit/server/test_rest_mgmt_group_roles_floor.cpp) scan the store
/// source for every string literal passed to `std::unexpected` and fail unless it is either
/// classified as a fault here or named in the test's own list of validation messages (or of the
/// read-path faults that never reach a classifier). A message built any other way (`std::format`,
/// a named constant) is not seen by the scan.

#include <array>
#include <string>
#include <string_view>

namespace yuzu::server {

[[nodiscard]] constexpr bool mgmt_group_error_is_store_fault(std::string_view msg) noexcept {
    constexpr std::array<std::string_view, 2> kExact = {"database not open",
                                                        "pool acquire timed out"};
    constexpr std::array<std::string_view, 9> kPrefix = {
        "failed to resolve ancestor chain",
        "failed to create group: ",
        "query failed: ",
        "update failed: ",
        "delete failed: ",
        "add_member failed: ",
        "remove_member failed: ",
        "assign_role failed: ",
        "unassign_role failed: ",
    };
    for (const auto e : kExact)
        if (msg == e)
            return true;
    for (const auto p : kPrefix)
        if (msg.starts_with(p))
            return true;
    return false;
}

/// The text `ManagementGroupStore::create_group` returns for a duplicate group name. A named
/// constant is not seen by the literal scan above, so the store's literal and this constant are
/// pinned equal by a test (`[mgmt-audit-first]`, test_rest_mgmt_group_audit_first.cpp); the
/// scan's own list names the same text as a validation message.
inline constexpr std::string_view kMgmtGroupNameConflict = "a group with that name already exists";

/// The text `ManagementGroupStore::update_group` returns when the stored row no longer equals the
/// row the caller read (another update landed in between). Pinned equal to the store's literal by
/// a test (`[mgmt_group_error]`); the scan's own list names the same text as a validation message.
inline constexpr std::string_view kMgmtGroupModifiedSinceRead =
    "group changed since it was read; read it again and retry";

/// The three FIXED audit tokens of a failed group create, named once so a call site compares
/// against the constant instead of a hand-typed literal. `kMgmtGroupTokenStoreError` is also the
/// store-fault token of the delete rows; the other failure tokens (`group_not_found`,
/// `session_revoked`, `permission_revoked`) are still spelled at each call site.
inline constexpr std::string_view kMgmtGroupTokenNameConflict = "name_conflict";
inline constexpr std::string_view kMgmtGroupTokenStoreError = "store_error";
inline constexpr std::string_view kMgmtGroupTokenValidationRefused = "validation_refused";
/// The update was refused because the group changed after it was read
/// (`kMgmtGroupModifiedSinceRead`).
inline constexpr std::string_view kMgmtGroupTokenConflict = "conflict";
/// The delete's COMMIT was not acknowledged and the transaction status does not settle it (it was
/// unavailable or in progress, or it said committed and the group is still there or unreadable),
/// so whether the delete took effect is unknown (a delete failure row only; the
/// caller answers 503).
inline constexpr std::string_view kMgmtGroupTokenOutcomeUnknown = "outcome_unknown";

/// The FIXED audit token for a failed group create: `name_conflict` (a duplicate name),
/// `store_error` (a store fault) or `validation_refused` (any other store answer, e.g. a parent
/// that vanished after the pre-check). Never the store's own text, which can carry database
/// output. The REST create route, the MCP `create_management_group` tool and the Settings create
/// form all use this one function.
[[nodiscard]] constexpr std::string_view create_failure_token(std::string_view err) noexcept {
    if (err == kMgmtGroupNameConflict)
        return kMgmtGroupTokenNameConflict;
    if (err == kMgmtGroupModifiedSinceRead)
        return kMgmtGroupTokenConflict;
    if (mgmt_group_error_is_store_fault(err))
        return kMgmtGroupTokenStoreError;
    return kMgmtGroupTokenValidationRefused;
}

/// The `detail` of a FAILURE row of a management-group write (create, update, add member, remove
/// member, assign role, unassign role, delete), on every surface: `<token> <key>`. The token is
/// one of the fixed tokens (it holds no space) and the key is the bounded clean-text value the
/// `attempted` row already carries in its `detail`: the group NAME for create, the AGENT ID for
/// add and remove, the `principal_id:role_name` pair for assign and unassign role, for update the
/// group NAME as the update leaves it (the rows written after the store call carry the update
/// key of mgmt_group_update_detail.hpp instead), and for delete the `members=<n> descendants=<n>
/// name=<group name>` key (`mgmt_group_delete_audit_key`, mgmt_group_delete_key.hpp; the counts
/// are read just before the delete). A failure row can then be paired with its `attempted` row
/// (a create's `target_id` is empty on both). A reader takes the first space-delimited word as
/// the token. The key is checked before any row is written (`mgmt_group_name_ok`,
/// `mgmt_group_agent_id_length_ok` and `mgmt_text_ok`: at most 256 bytes, no control byte; for a
/// role write the two values are each at most 1024 bytes, or cut to 1024 with a `~` marker on a
/// removal, so the key is at most about 2 KB) and holds no control byte; store text is never
/// part of it. An empty key leaves the bare token. Extend this, never concatenate the two at a
/// call site.
[[nodiscard]] inline std::string mgmt_group_failure_detail(std::string_view token,
                                                           std::string_view key) {
    std::string d(token);
    if (!key.empty()) {
        d += ' ';
        d.append(key);
    }
    return d;
}

} // namespace yuzu::server
