#pragma once

/// @file outbound_submit_batch.hpp
/// Many outbound submits in one call: the shape both transports accept, the runner that hands the
/// items to the enqueue service one at a time, and the answer both transports give.
/// The REST route (outbound_request_routes.cpp) and the MCP tool (mcp_tools_outbound.cpp) share
/// all of it; the approval ticket of a batch is in outbound_submit_batch_ticket.hpp.
///
/// TWO STEPS. `parse_batch` judges the shape of the whole call and refuses it whole: nothing is
/// queued. `run_batch` then submits the items in list order through the enqueue service, each by
/// itself. It is not one transaction: a queued item stays queued whatever happens to a later one.
///
/// WHAT STOPS A BATCH. A refusal that is the item's own fault (`SubmitRefusal::caller_fault`)
/// refuses that item and the next one is tried. Any other error stops the batch: every later item
/// is `NotAttempted`. So do the time limit and a stopping server, which are checked before each
/// item but the first. An item that carries an ordering key is not attempted when an earlier item
/// of the same connection and ordering key was not queued (`Queued` and `Existing` both count as
/// queued).
///
/// SENDING IT AGAIN. Every item has a caller key, so an item an earlier call stored answers
/// `Existing`, in whatever state it is now. `NotAttempted` speaks of this call only: an earlier call
/// may have stored the item.
///
/// AUDIT. The enqueue service writes the rows of each item that passes its checks, marked with the
/// item's place. The runner writes two rows for the call (kBatchAuditAction): `attempted` before
/// the first item, and `success` (every item queued or existing) or `failure` after the last. When
/// the first cannot be stored, no item is submitted. The last holds the counts and, when the batch
/// stopped, the reason and the item it stopped at. No row closes a batch whose process died.
///
/// No variable value, caller key or ordering key reaches an audit row, a log line or an answer.
/// No store, no httplib. The clock is a port.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "outbound_enqueue_service.hpp"
#include "outbound_request_types.hpp"
#include "outbound_submit_ticket.hpp" // SubmitArguments, the shape of one item

namespace yuzu::server::outbound {

inline constexpr std::size_t kRestBatchMaxItems = 100;
/// Lower than over REST: a person reads every item before approving the batch.
inline constexpr std::size_t kMcpBatchMaxItems = 25;
/// Most bytes of variable names and values one batch may hold, over all its items.
inline constexpr std::size_t kBatchMaxVariableBytes = 1024u * 1024;
/// Most structural JSON values a batch body may hold (body_cap_policy.hpp carries the same figure).
inline constexpr std::size_t kBatchBodyMaxJsonValues = 5'000;
/// No further item is started once a batch has run this long.
inline constexpr std::chrono::seconds kBatchTimeLimit{15};
inline constexpr std::string_view kBatchAuditAction = "outbound.request.submit_batch";

/// What differs between the transports.
struct BatchLimits {
    std::size_t max_items;
    std::chrono::seconds max_ttl;
    bool takes_approval_id; ///< false: `approval_id` is an unknown field
};
inline constexpr BatchLimits kRestBatchLimits{kRestBatchMaxItems, kMaxTtl, false};
inline constexpr BatchLimits kMcpBatchLimits{kMcpBatchMaxItems, kMcpMaxTtl, true};

struct BatchArguments {
    std::vector<SubmitArguments> items;      ///< `ttl` and `approval_id` of an item are never set
    std::optional<std::chrono::seconds> ttl; ///< one lifetime for every item
    std::optional<std::string> approval_id;
};

/// Why the whole call was refused. Fixed text; it never holds a value of the call.
struct BatchFault {
    std::string_view reason;  ///< a closed token
    std::string_view message; ///< fixed text
    std::size_t item = 0;     ///< the item at fault, counted from 1; 0 = the call itself
};

inline constexpr std::string_view kBatchTooManyItemsReason = "too_many_items";
inline constexpr std::string_view kBatchDuplicateKeyReason = "duplicate_caller_key";

/// `fault.message`, led by "item N: " when it names an item.
[[nodiscard]] std::string batch_fault_text(const BatchFault& fault);

/// Reads a call strictly: only `items`, `ttl_seconds` and, where the limits allow it,
/// `approval_id`; 1 to `max_items` items, each an object `parse_submit_arguments` accepts and
/// holding neither `ttl_seconds` nor `approval_id`; a lifetime from 1 second to `max_ttl`; at most
/// kBatchMaxVariableBytes in all; and no two items with the same connection, definition and caller
/// key. The definition is compared by id alone, as the store's key namespace is.
[[nodiscard]] std::expected<BatchArguments, BatchFault> parse_batch(const nlohmann::json& call,
                                                                    const BatchLimits& limits);

/// Who submits the batch. The same for every item.
struct BatchCaller {
    std::string principal; ///< submitter and audit principal
    std::string correlation_id;
    std::string token_id; ///< empty: none
    SubmitSurface surface = SubmitSurface::Rest;
    SubmitAttribution attribution;
};

enum class BatchResult : std::uint8_t { Queued, Existing, Refused, NotAttempted, Unknown };
/// "queued", "existing", "refused", "not_attempted" or "unknown".
[[nodiscard]] std::string_view batch_result_name(BatchResult result) noexcept;

/// The reasons of a `NotAttempted` entry that are not the name of the error that stopped the batch.
inline constexpr std::string_view kBatchTimeLimitReason = "batch_time_limit";
inline constexpr std::string_view kBatchServerStoppingReason = "server_stopping";
inline constexpr std::string_view kBatchEarlierItemReason = "earlier_item_not_queued";

struct BatchEntry {
    BatchResult result = BatchResult::NotAttempted;
    std::string request_id;                     ///< Queued and Existing
    RequestState state = RequestState::Pending; ///< Queued and Existing
    std::string_view reason;                    ///< the other three: a closed token
    std::string_view message;                   ///< Refused and Unknown
    std::string_view remediation;               ///< Refused and Unknown
    std::int64_t retry_after_ms = -1;           ///< NotAttempted, when waiting helps; < 0: none
    bool audit_persisted = true;
};

struct BatchOutcome {
    std::vector<BatchEntry> entries; ///< one per item, in order
    /// false when a row of the call, or an item's success row, was not stored
    bool audit_persisted = true;
    /// Set when the first item met an error that stopped the batch, or the first audit row could
    /// not be stored: no item has a result, so the call answers as a single submit with this error
    /// does. The entries are then not shown.
    std::optional<RequestError> call_error;

    [[nodiscard]] std::size_t count(BatchResult result) const noexcept;
};

/// How the runner reaches the service, the audit store, the clock and the server's stop signal. All
/// four are required; an unset one answers `call_error` Unavailable.
struct BatchPorts {
    std::function<std::expected<Accepted, RequestError>(const SubmitRequest&)> submit;
    SubmitAuditSink audit; ///< false or a throw: the row was not stored
    std::function<std::chrono::steady_clock::time_point()> now;
    std::function<bool()> stopping; ///< true, or a throw: the server is stopping
};

/// Runs a parsed batch. `ttl` is the lifetime every item is queued with. Never throws for a fault
/// of a port.
[[nodiscard]] BatchOutcome run_batch(const BatchArguments& batch, std::chrono::seconds ttl,
                                     const BatchCaller& caller, const BatchPorts& ports);

/// The answer of an outcome without `call_error`: the counts `queued`, `existing`, `refused`,
/// `not_attempted` and `unknown`, `items` in order, and `audit_persisted` (false) only when a row
/// was not stored.
[[nodiscard]] nlohmann::json batch_view(const BatchOutcome& outcome);

} // namespace yuzu::server::outbound
