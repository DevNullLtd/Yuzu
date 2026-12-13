#pragma once

/// @file mgmt_group_body_shape.hpp
/// The ONE body-shape check for the management-group REST routes that read string fields from a
/// JSON body: "the body is an object and each named field is absent or a JSON string".
/// Shared by group create and update, add-member, and the two role routes (rest_api_v1.cpp), so
/// the routes cannot drift into three spellings of one check.
///
/// WHY: `nlohmann::json::value(key, default)` THROWS on a wrong-typed value (a number or null
/// where a string is read), and a handler that does not catch it answers a bare 500. The check
/// runs on the parsed body BEFORE any accessor, answers 400 and writes no audit row. A present
/// `null` counts as "present and not a string"; it is never defaulted.
///
/// EXTEND this file, never copy it into a handler. No store, no I/O.

#include <nlohmann/json.hpp>

#include <array>
#include <span>
#include <string_view>

namespace yuzu::server {

/// True when `body` is a JSON object and every field named in `fields` is either absent or a
/// JSON string. Anything else (a non-object body, a present number, bool, null, array or object)
/// is false.
[[nodiscard]] inline bool
mgmt_group_body_is_object_of_strings(const nlohmann::json& body,
                                     std::span<const char* const> fields) {
    if (!body.is_object())
        return false;
    for (const char* f : fields) {
        const auto it = body.find(f);
        if (it != body.end() && !it->is_string())
            return false;
    }
    return true;
}

/// Group create / update body: the five string fields the two routes read.
/// Add EVERY body field a handler reads to the array its route checks: nothing mechanical ties the
/// arrays to the handlers' reads, and a field read with `value(...)` but missing here is the
/// bare-500 defect this header exists to prevent.
inline constexpr std::array<const char*, 5> kMgmtGroupWriteBodyFields = {
    "name", "description", "parent_id", "membership_type", "scope_expression"};

/// The read-only members a GET returns. A GET-edit-PUT client echoes them back, so an UPDATE body
/// may carry them (they are ignored). Only `mgmt_group_update_fields_ok` (the UPDATE body) holds
/// the key set closed; a CREATE body is not checked for unknown keys and ignores them.
inline constexpr std::array<const char*, 5> kMgmtGroupReadOnlyEchoFields = {
    "id", "created_by", "created_at", "updated_at", "members"};

/// True when an UPDATE body names at least one writable field and carries no member that is
/// neither a writable field, a read-only echo nor in `extra_allowed` (the MCP tool's `group_id`).
/// Without it a typo such as {"membership": "dynamic"} or an empty body answered 200 with a
/// success audit row and changed nothing (SG-5 governance, B-up-3). Presence only: the types are
/// the caller's other check.
[[nodiscard]] inline bool
mgmt_group_update_fields_ok(const nlohmann::json& body,
                            std::span<const char* const> extra_allowed = {}) {
    if (!body.is_object())
        return false;
    const auto in = [](std::string_view key, auto&& list) {
        for (const char* f : list)
            if (key == f)
                return true;
        return false;
    };
    bool names_writable = false;
    for (const auto& [key, value] : body.items()) {
        if (in(key, kMgmtGroupWriteBodyFields))
            names_writable = true;
        else if (!in(key, kMgmtGroupReadOnlyEchoFields) && !in(key, extra_allowed))
            return false;
    }
    return names_writable;
}

/// Add-member body: the one string field the route reads.
inline constexpr std::array<const char*, 1> kMgmtGroupMemberBodyFields = {"agent_id"};

/// Role assign / unassign body: the three string fields the two routes read.
inline constexpr std::array<const char*, 3> kMgmtGroupRoleBodyFields = {
    "principal_type", "principal_id", "role_name"};

/// Refusal text for a wrong-shaped group create / update body (400, no audit row).
inline constexpr std::string_view kMgmtGroupWriteBodyShapeText =
    "the body must be a JSON object whose name, description, parent_id, membership_type and "
    "scope_expression are strings";

/// Refusal text for an update body that names no writable field or carries an unknown one
/// (400, no audit row).
inline constexpr std::string_view kMgmtGroupUpdateFieldsText =
    "the body must name at least one of name, description, parent_id, membership_type and "
    "scope_expression, and carry no other field than the read-only id, created_by, created_at, "
    "updated_at and members";

/// Refusal text for a wrong-shaped add-member body (400, no audit row).
inline constexpr std::string_view kMgmtGroupMemberBodyShapeText =
    "the body must be a JSON object whose agent_id is a string";

/// Refusal text for a wrong-shaped role assign / unassign body (400, no audit row).
inline constexpr std::string_view kMgmtGroupRoleBodyShapeText =
    "the body must be a JSON object whose principal_type, principal_id and role_name are strings";

} // namespace yuzu::server
