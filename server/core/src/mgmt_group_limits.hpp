#pragma once

/// @file mgmt_group_limits.hpp
/// The bounds, value sets, clean-text predicates and refusal texts for the free-text values a
/// management-group write routes to a text bind and into its audit rows: a group NAME, a member
/// AGENT ID, a PARENT group id, a DESCRIPTION, a SCOPE EXPRESSION, a MEMBERSHIP TYPE and a role
/// assignment's three key fields. The PREDICATES (`mgmt_group_name_ok`, `mgmt_group_id_ok`,
/// `mgmt_group_text_is_clean`, `mgmt_group_membership_type_ok`, `mgmt_group_role_fields_ok`)
/// and the numeric bounds are shared by the REST routes (rest_api_v1.cpp), the Settings create
/// form (settings_routes.cpp) and the MCP tools (mcp_server.cpp). The refusal MESSAGES are not
/// all shared: the description and scope_expression bound texts are formatted at each REST and
/// MCP site, so a changed bound must be changed in those texts too.
///
/// WHY at the handler: the create and member writes are audit-first (ADR-0033 section 9), so a
/// value that the store later refuses would already have burned an `attempted` row, and each
/// value lands in two audit rows (attempted + outcome). A value that no check bounded was
/// limited only by the 4 MiB request-body cap. A name too large for the unique index on `name`
/// would surface as a store fault, a retryable 503, though the caller caused it. The refusal is
/// made before any audit row and without a store read.
///
/// The clean-text rule is the one in rbac_text.hpp (no byte below 0x20, no DEL) plus well-formed
/// UTF-8 (the exact set PostgreSQL's UTF8 accepts, `yuzu::utf8_sequence_length`). It is the same
/// rule the member and role id fields were already held to.
///
/// EXTEND this file, never copy it into a handler. No store, no I/O, no wire types.

#include <yuzu/log_token.hpp> // yuzu::utf8_sequence_length
#include <yuzu/server/auth_types.hpp> // auth::kMaxAgentIdLength

#include <cstddef>
#include <string_view>

#include "rbac_text.hpp"

namespace yuzu::server {

/// Longest group name, in bytes. Equals the MCP schema bound (`kMgmtGroupNameMaxLen`,
/// mcp_input_bounds.hpp); mcp_server.cpp static_asserts the two agree.
inline constexpr std::size_t kMgmtGroupNameMaxBytes = 256;

/// Longest agent id a membership write accepts: the same cap every other agent-id entry point
/// uses.
inline constexpr std::size_t kMgmtGroupAgentIdMaxBytes = auth::kMaxAgentIdLength;

/// Longest group id a write accepts (a parent id in a create body, a group id in a member route
/// path). A generated group id is 12 lowercase hex characters; 256 matches the MCP `group_id`
/// bound (`kMgmtGroupIdMaxLen`).
inline constexpr std::size_t kMgmtGroupIdMaxBytes = 256;

/// Longest group `description` the REST create and update routes accept. Equals the MCP schema
/// bound (`kMgmtGroupDescriptionMaxLen`, mcp_input_bounds.hpp); mcp_server.cpp static_asserts the
/// two agree. Held at the route on a PRESENT field, never in the store: update starts from the
/// stored row, so a store rule would block every later edit of a group holding a legacy value.
inline constexpr std::size_t kMgmtGroupDescriptionMaxBytes = 1024;

/// Longest group `scope_expression` the REST create and update routes accept. Equals the MCP
/// schema bound (`kMgmtGroupScopeExprMaxLen`); mcp_server.cpp static_asserts the two agree.
inline constexpr std::size_t kMgmtGroupScopeExprMaxBytes = 4096;

/// The two membership types a write accepts. A present value outside this set is refused at the
/// route / tool / form (never in the store, for the reason above); an absent one means `static`.
/// ONE predicate for the REST routes, the MCP tools and the Settings form. The two tokens are
/// ALSO spelled out in the MCP tool schemas' `enum` (mcp_server.cpp) and the OpenAPI schemas
/// (rest_api_v1.cpp); only the length bounds are `static_assert`-tied to the MCP schemas.
[[nodiscard]] constexpr bool mgmt_group_membership_type_ok(std::string_view v) noexcept {
    return v == "static" || v == "dynamic";
}

/// Refusal text for a membership type outside the set above (REST 400, MCP -32602, Settings form).
inline constexpr std::string_view kMgmtGroupMembershipTypeText =
    "membership_type must be 'static' or 'dynamic'";

/// True when `s` holds no control byte, no DEL and only well-formed UTF-8. An empty string is
/// clean. This is the single predicate behind the REST and MCP `mgmt_text_ok`.
[[nodiscard]] inline bool mgmt_group_text_is_clean(std::string_view s) noexcept {
    if (!rbac_text_is_clean(s))
        return false;
    for (std::size_t i = 0; i < s.size();) {
        if (static_cast<unsigned char>(s[i]) < 0x80) {
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
        if (len == 0)
            return false;
        i += len;
    }
    return true;
}

/// A group name a create may carry: at most kMgmtGroupNameMaxBytes and clean text. An EMPTY name
/// passes here (the store's own empty-name refusal and the handlers' `name required` answers
/// stay where they were).
[[nodiscard]] inline bool mgmt_group_name_ok(std::string_view s) noexcept {
    return s.size() <= kMgmtGroupNameMaxBytes && mgmt_group_text_is_clean(s);
}

/// A group id a write may carry: at most kMgmtGroupIdMaxBytes and clean text. An id that fails
/// this cannot name a group, so a handler answers it as an unknown group (a create's parent id:
/// `parent group not found`; a member route's path id: 404).
[[nodiscard]] inline bool mgmt_group_id_ok(std::string_view s) noexcept {
    return s.size() <= kMgmtGroupIdMaxBytes && mgmt_group_text_is_clean(s);
}

/// The length half of the agent id rule, for the member routes, which already hold the id to the
/// clean-text rule separately (so an unclean id keeps its `denied` row).
[[nodiscard]] constexpr bool mgmt_group_agent_id_length_ok(std::string_view s) noexcept {
    return s.size() <= kMgmtGroupAgentIdMaxBytes;
}

/// Longest `principal_id` and `role_name` a group role assignment accepts (`principal_type` is
/// held to the same number and is one of three short words in practice). A group role row is frozen
/// into an access-review campaign and attested by those three fields, and the
/// attest endpoints refuse one over 1024 bytes (`kPrincipalIdMaxLen` / `kRoleNameMaxLen`,
/// access_review_model.hpp; access_review_model.cpp static_asserts the two agree), so a longer one
/// could never be reviewed. Bounding the write here is what keeps one delegated caller from making
/// a campaign impossible to open.
inline constexpr std::size_t kMgmtGroupPrincipalIdMaxBytes = 1024;
inline constexpr std::size_t kMgmtGroupRoleNameMaxBytes = 1024;

/// True when a group role assignment's three key fields are each 1 to their cap in bytes and clean
/// text. The clean-text half is what makes the cap hold for the STORED value: the store writes
/// `sanitize_pg_text(...)`, which turns each invalid byte or NUL into a 3-byte U+FFFD, so an
/// unclean 1024-byte value could otherwise be stored at up to three times the cap (both routes
/// already refuse unclean text first, so this is for a caller that skips them). The cap lives here
/// and in `ManagementGroupStore::assign_role`, not in `RbacStore::validate_assignment`, which both
/// stores share and which has no length bound: a new assignment route must bound its ids itself.
[[nodiscard]] inline bool mgmt_group_role_fields_ok(std::string_view principal_type,
                                                    std::string_view principal_id,
                                                    std::string_view role_name) noexcept {
    return !principal_type.empty() && principal_type.size() <= kMgmtGroupPrincipalIdMaxBytes &&
           !principal_id.empty() && principal_id.size() <= kMgmtGroupPrincipalIdMaxBytes &&
           !role_name.empty() && role_name.size() <= kMgmtGroupRoleNameMaxBytes &&
           mgmt_group_text_is_clean(principal_type) && mgmt_group_text_is_clean(principal_id) &&
           mgmt_group_text_is_clean(role_name);
}

/// The fixed refusal text of `mgmt_group_role_fields_ok` (never an echo of the caller's value). It
/// starts with no store-fault prefix, so REST answers it 400 and MCP invalid-params.
inline constexpr std::string_view kMgmtGroupRoleFieldsInvalidText =
    "principal_type, principal_id and role_name must be 1-1024 bytes";

/// The fixed refusal texts (never an echo of the caller's value), shared so the surfaces agree.
inline constexpr std::string_view kMgmtGroupNameInvalidText =
    "group name must be at most 256 bytes and must not contain control characters or invalid "
    "UTF-8";
inline constexpr std::string_view kMgmtGroupAgentIdTooLongText =
    "agent_id must be at most 256 bytes";

// Boundary pins.
static_assert(kMgmtGroupNameMaxBytes == 256);
static_assert(kMgmtGroupAgentIdMaxBytes == 256);
static_assert(kMgmtGroupIdMaxBytes == 256);
static_assert(kMgmtGroupPrincipalIdMaxBytes == 1024 && kMgmtGroupRoleNameMaxBytes == 1024,
              "kMgmtGroupRoleFieldsInvalidText spells out 1024: update it with the constants");
static_assert(mgmt_group_agent_id_length_ok(std::string_view{}));

} // namespace yuzu::server
