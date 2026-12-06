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
[[nodiscard]] inline bool mgmt_group_body_is_object_of_strings(const nlohmann::json& body,
                                                               std::span<const char* const> fields) {
    if (!body.is_object())
        return false;
    for (const char* f : fields)
        if (body.contains(f) && !body[f].is_string())
            return false;
    return true;
}

/// Group create / update body: the five string fields the two routes read.
inline constexpr std::array<const char*, 5> kMgmtGroupWriteBodyFields = {
    "name", "description", "parent_id", "membership_type", "scope_expression"};

/// Add-member body: the one string field the route reads.
inline constexpr std::array<const char*, 1> kMgmtGroupMemberBodyFields = {"agent_id"};

/// Role assign / unassign body: the three string fields the two routes read.
inline constexpr std::array<const char*, 3> kMgmtGroupRoleBodyFields = {
    "principal_type", "principal_id", "role_name"};

/// Refusal text for a wrong-shaped group create / update body (400, no audit row).
inline constexpr std::string_view kMgmtGroupWriteBodyShapeText =
    "the body must be a JSON object whose name, description, parent_id, membership_type and "
    "scope_expression are strings";

/// Refusal text for a wrong-shaped add-member body (400, no audit row).
inline constexpr std::string_view kMgmtGroupMemberBodyShapeText =
    "the body must be a JSON object whose agent_id is a string";

/// Refusal text for a wrong-shaped role assign / unassign body (400, no audit row).
inline constexpr std::string_view kMgmtGroupRoleBodyShapeText =
    "the body must be a JSON object whose principal_type, principal_id and role_name are strings";

} // namespace yuzu::server
