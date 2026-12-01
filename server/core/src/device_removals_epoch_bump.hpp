#pragma once

/// @file device_removals_epoch_bump.hpp
/// The pure half of the device removals feed's operator epoch bump, shared by the REST route
/// `POST /api/v1/inventory/removals/epoch-bump` (hardware_routes.cpp) and the MCP tool
/// `bump_device_removals_epoch` (mcp_server.cpp), so the two transports cannot drift on the
/// acknowledgement, the audit text, the refusal wording or the response shape. No httplib, no MCP, no
/// libpq, no store type: the store is reached through `EpochBumpFn`.
///
/// WHAT A BUMP DOES. It stores a fresh random nonce that the database epoch
/// (`DeviceInventoryStore::database_epoch`) digests, so the epoch changes. Every removals consumer
/// that holds the old epoch, or a cursor issued under it, is refused on its next pull (a terminal
/// 400 / -32602) and re-baselines with a full walk. That is the whole effect, and it is not
/// neutral: it is the supported recovery after a restore the other epoch inputs cannot see, and it
/// costs every consumer a re-baseline. The request therefore carries an explicit acknowledgement,
/// and both handlers refuse one that does not.
///
/// GATE (not stated here, in the handlers): a durable Administrator by the A2/A1 predicate
/// (`rbac_admin_predicate.hpp`) INSTEAD OF a securable, plus the regime re-check, plus (REST) the
/// MFA step-up row, plus an `attempted` audit row written before the store call. See the A2/A1 row of
/// `.claude/routed-concerns-access-control.md`.
///
/// Every string here is fixed text or a validated epoch token (`e1:` and 16 hex digits); none echoes
/// a caller-supplied value, so a caller's text cannot reach a log line or an audit row through it.

#include "device_inventory_types.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <string>
#include <string_view>

namespace yuzu::server::device_removals_epoch_bump {

/// `DeviceInventoryStore::bump_removals_epoch`; empty = unwired, answered as unavailable.
using EpochBumpFn = std::function<std::expected<RemovalsEpochBump, EpochBumpError>()>;

/// Audit action of the bump. The target is `device_removals_page::kAuditTargetType` /
/// `kAuditTargetId`, the same target as the feed read.
inline constexpr std::string_view kAuditAction = "inventory.devices.removals.epoch_bump";

/// The one body key, and the only one a request may carry.
inline constexpr std::string_view kAckKey = "acknowledge_consumers_rebaseline";

/// A request body bound: the body is one boolean.
inline constexpr std::size_t kBodyMaxBytes = 1024;

inline constexpr std::string_view kAckRefusal =
    "acknowledge_consumers_rebaseline must be the JSON boolean true: bumping the epoch refuses "
    "every removals consumer that holds the current epoch or a cursor issued under it, and each "
    "re-baselines with a full walk";

/// Parse `{"acknowledge_consumers_rebaseline": true}`: a JSON object carrying that one key as the
/// boolean `true`. A non-object, a missing, false or non-boolean value and any other key are
/// refused. An EMPTY body is not accepted here (the caller parses first and refuses a non-JSON
/// body). The error text is fixed and echoes nothing.
[[nodiscard]] inline std::expected<void, std::string> parse_request(const nlohmann::json& body) {
    if (!body.is_object())
        return std::unexpected(std::string("request body must be a JSON object"));
    for (const auto& [key, value] : body.items()) {
        (void)value;
        if (key != kAckKey)
            return std::unexpected(std::string("unknown field in the request body"));
    }
    const auto it = body.find(std::string(kAckKey));
    if (it == body.end() || !it->is_boolean() || !it->get<bool>())
        return std::unexpected(std::string(kAckRefusal));
    return {};
}

/// Audit detail of the `attempted` row: the epoch in force before the bump. A token, never text.
[[nodiscard]] inline std::string attempted_detail(const std::string& previous_epoch) {
    return "previous_epoch=" + previous_epoch;
}

/// Audit detail of the `success` row.
[[nodiscard]] inline std::string success_detail(const std::string& previous_epoch,
                                                const std::string& epoch) {
    return "previous_epoch=" + previous_epoch + "; epoch=" + epoch;
}

/// Audit detail of the `failure` row. `kFailed` (a COMMIT that did not confirm) is the one outcome
/// that may have changed the stored nonce, so its row says so; every other failure wrote nothing.
[[nodiscard]] inline std::string failure_detail(const std::string& previous_epoch, EpochBumpError e) {
    const char* what = e == EpochBumpError::kFailed       ? "bump failed; the outcome is unconfirmed"
                       : e == EpochBumpError::kRolledBack ? "bump failed and was rolled back; nothing was written"
                                                          : "bump not attempted; nothing was written";
    return "previous_epoch=" + previous_epoch + "; " + what;
}

/// The caller-facing text for a failed bump. Only `kFailed` may have changed the epoch, so only its
/// remediation names the read that finds out.
[[nodiscard]] inline std::string failure_message(EpochBumpError e) {
    switch (e) {
    case EpochBumpError::kFailed:
        return "the removals epoch bump failed and its outcome is unconfirmed";
    case EpochBumpError::kRolledBack:
        return "the removals epoch bump failed and was rolled back; the epoch was not changed";
    case EpochBumpError::kNotOpen:
        return "the removals epoch was not changed: the removals store is closed";
    case EpochBumpError::kPoolTimeout:
        break;
    }
    return "the removals epoch was not changed: the database is unavailable";
}
[[nodiscard]] inline std::string failure_remediation(EpochBumpError e) {
    switch (e) {
    case EpochBumpError::kFailed:
        return "read the feed's epoch (a removals page names it) to see whether the bump took "
               "effect before repeating the request: each repeat produces a further new epoch";
    case EpochBumpError::kNotOpen:
        return "the removals store is closed; the server must be restarted";
    case EpochBumpError::kPoolTimeout:
    case EpochBumpError::kRolledBack:
        break;
    }
    return "retry once the database is available";
}

/// The retry delay a failed bump advertises, in milliseconds, or -1 for none; the ONE classifier
/// the REST route and the MCP tool both use. A pool timeout and a rolled-back transaction changed
/// nothing and may be repeated after the delay. `kFailed` (a COMMIT that did not confirm) may have
/// changed the epoch, so a blind repeat would produce a further new epoch: no delay, the
/// remediation names the read that finds out. `kNotOpen` (a closed store) lasts until a restart.
inline constexpr std::int64_t kRetryAfterMs = 5000;
[[nodiscard]] inline std::int64_t retry_after_ms(EpochBumpError e) noexcept {
    return e == EpochBumpError::kPoolTimeout || e == EpochBumpError::kRolledBack ? kRetryAfterMs
                                                                                 : -1;
}

/// Response body shared by the REST route and the MCP tool: the new epoch and the one it replaced.
[[nodiscard]] inline nlohmann::json result_json(const std::string& previous_epoch,
                                                const std::string& epoch) {
    return nlohmann::json{{"epoch", epoch}, {"previous_epoch", previous_epoch}};
}

} // namespace yuzu::server::device_removals_epoch_bump
