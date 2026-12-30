#pragma once

/// @file outbound_submit_batch_ticket.hpp
/// The approval ticket of `submit_outbound_request_batch`: the text an approver reads, and the
/// checks the approval gate (mcp_server.cpp) makes before it mints or consumes one.
///
/// WHAT A TICKET APPROVES. One submit of every item of the batch, in the order shown. The subject
/// shows the number of items and their one lifetime, and for each item the connection id, the pack,
/// the definition id, whether it has an ordering key, the name and the length in bytes of each
/// variable, and its payload digest. It holds no variable value and no key. The binding line covers
/// the payload digest, the caller key and the ordering key of every item, their order and the
/// lifetime, so a call that differs in any of them does not match.
///
/// THE SUBJECT IS NEVER CUT SHORT. A batch whose subject is longer than kBatchSubjectMaxBytes is
/// refused before a ticket is minted.
///
/// CHECKS. Every item is dry-run, and the queue is asked for room for all the new items together.
/// One certain refusal refuses the whole call, names the first such item, and mints or spends no
/// approval. The subject does not say which items are already stored. When all of them are, the
/// call is answered with those requests and needs no ticket. The answer is advisory: the runner
/// decides again, item by item.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

#include "outbound_submit_batch.hpp"
#include "outbound_submit_ticket.hpp"

namespace yuzu::server::outbound {

/// First line of a batch subject. It does not start with kSubjectHeader, so a stored batch ticket
/// is never taken for a ticket of a single submit, nor the reverse.
inline constexpr std::string_view kBatchSubjectHeader = "outbound_batch_submit v1";
static_assert(!kBatchSubjectHeader.starts_with(kSubjectHeader) &&
              !kSubjectHeader.starts_with(kBatchSubjectHeader));

[[nodiscard]] constexpr bool is_batch_subject(std::string_view stored_subject) noexcept {
    return stored_subject.starts_with(kBatchSubjectHeader);
}

inline constexpr std::size_t kBatchSubjectMaxBytes = 16u * 1024;
inline constexpr std::string_view kBatchSubjectTooLongReason = "batch_too_large_to_approve";

/// The subject of `batch`. `digests` holds the payload digest of each item, in order.
/// Deterministic. nullopt when the sizes differ or the digest provider fails. It does not judge the
/// length.
[[nodiscard]] std::optional<std::string>
build_batch_ticket_subject(const BatchArguments& batch, const std::vector<Sha256Digest>& digests);

/// Every item is stored already; `outcome` holds one `Existing` entry per item.
struct BatchGateExisting {
    BatchOutcome outcome;
};

using BatchGateResult = std::variant<GateProceed, BatchGateExisting, GateRefusal>;

/// The checks before a ticket of `submit_outbound_request_batch` is minted or consumed (see the
/// file comment). A refusal that belongs to an item starts its message with "item N: ". Uses
/// `ports.dry_run` and `ports.batch_room`; an unset one is refused as not wired. Never throws.
[[nodiscard]] BatchGateResult evaluate_batch_gate(const nlohmann::json& arguments,
                                                  std::string_view principal,
                                                  const OutboundRequestPorts& ports) noexcept;

/// The typed output schema of the tool. The handler and the approval gate both answer with it.
extern const char* const kMcpBatchOutputSchema;

} // namespace yuzu::server::outbound
