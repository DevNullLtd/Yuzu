#pragma once

/// @file guardian_rule_error.hpp
/// The one answer to "is this GuaranteedStateStore create_rule / update_rule error a fault of the
/// store itself?", shared by the REST create and update routes (rest_api_v1.cpp), the MCP
/// `create_guardian_rule` / `update_guardian_rule` tools (mcp_server.cpp) and the dashboard create,
/// edit and enable/disable actions (guardian_routes.cpp), so those cannot drift.
///
/// A fault of the store (not open, no pool connection, the push-size probe could not run, a
/// statement, the generation bump or the commit failed) is a retryable condition: REST 503, MCP
/// `kInternalError`, both with a retry hint, and the audit row carries the fixed token below, never
/// the store's text. Every other message is the store's own answer to the request (a conflict, `not
/// found`, a validation text, the push-size refusal): a client error with its fixed text. The match
/// is on a fixed PREFIX only, because some messages echo caller text (`rule name '<value>' already
/// exists`) and a caller value must never be able to turn a client error into a retryable fault.
///
/// A new fault message in guaranteed_state_store.cpp's `create_rule` / `update_rule` forces a
/// decision: the test tagged `[guardian_rule_error]`
/// (tests/unit/server/test_guaranteed_state_store.cpp) pins each prefix below to the message the
/// store really returns.

#include <array>
#include <string_view>

namespace yuzu::server {

/// The `detail` of a failure audit row for a store fault: fixed, so no libpq text reaches the
/// audit trail.
inline constexpr std::string_view kGuardianTokenStoreError = "store_error";

/// The `detail` of a failure audit row for a conflict (a write over a rule that changed since it
/// was read, or a duplicate name or id): fixed, so no rule name or caller text reaches the trail.
inline constexpr std::string_view kGuardianTokenConflict = "conflict";

/// The text `GuaranteedStateStore::push_budget_refusal` returns when its size probe cannot run.
inline constexpr std::string_view kGuardianPushProbeFault = "push size check failed: store error";

[[nodiscard]] constexpr bool guardian_rule_error_is_store_fault(std::string_view msg) noexcept {
    constexpr std::array<std::string_view, 1> kExact = {"database not open"};
    constexpr std::array<std::string_view, 8> kPrefix = {
        "no database connection: ",
        "push size check failed: ",
        "BEGIN failed: ",
        "insert failed: ",
        "update failed: ",
        "delete failed: ",
        "policy generation bump failed: ",
        "commit failed: ",
    };
    for (const auto e : kExact)
        if (msg == e)
            return true;
    for (const auto p : kPrefix)
        if (msg.starts_with(p))
            return true;
    return false;
}

} // namespace yuzu::server
