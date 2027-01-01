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
/// One certain refusal refuses the whole call and mints or spends no approval; it names the first
/// item at fault, or no item when the queue has room for each alone but not for all of them
/// together. So does a stopping server, which is asked before each item and before the subject is
/// built. The subject does not say which items are already stored. When all of them are, the call is answered with those
/// requests and needs no ticket. The answer is advisory: the runner decides again, item by item.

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
/// `ports.dry_run`, `ports.batch_room` and `ports.stopping`; an unset one is refused as not wired.
/// Never throws.
[[nodiscard]] BatchGateResult evaluate_batch_gate(const nlohmann::json& arguments,
                                                  std::string_view principal,
                                                  const OutboundRequestPorts& ports) noexcept;

/// The typed output schema of the tool. The handler and the approval gate both answer with it.
inline constexpr const char* kMcpBatchOutputSchema =
    R"j({"type":"object","properties":{"queued":{"type":"integer","description":"Items queued by this call"},"existing":{"type":"integer","description":"Items whose caller_key and payload had been queued before"},"refused":{"type":"integer"},"not_attempted":{"type":"integer"},"unknown":{"type":"integer"},"items":{"type":"array","description":"One entry for each item, in the order sent","items":{"type":"object","properties":{"result":{"type":"string","enum":["queued","existing","refused","not_attempted","unknown"]},"request_id":{"type":"string","description":"queued and existing: the id for get_outbound_request"},"state":{"type":"string","enum":["pending","sending","retry_wait","needs_resolution","delivered","dead","cancelled","expired","abandoned"],"description":"queued and existing: the state when the call was answered"},"reason":{"type":"string","description":"refused, not_attempted and unknown: a fixed token"},"message":{"type":"string","description":"refused and unknown: fixed text"},"remediation":{"type":"string","description":"refused and unknown: what to do next"},"retry_after_ms":{"type":"integer","description":"not_attempted, when waiting helps"}},"required":["result"],"additionalProperties":false}},"audit_persisted":{"type":"boolean","description":"Present (false) only when an audit row for this call failed to persist"}},"required":["queued","existing","refused","not_attempted","unknown","items"],"additionalProperties":false})j";

} // namespace yuzu::server::outbound
