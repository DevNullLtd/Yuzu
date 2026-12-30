#include "outbound_submit_batch_ticket.hpp"

#include <chrono>
#include <utility>

#include "outbound_submit_common.hpp"

namespace yuzu::server::outbound {
namespace {

using Json = nlohmann::json;

[[nodiscard]] std::chrono::seconds lifetime_of(const BatchArguments& batch) noexcept {
    return batch.ttl.value_or(kMcpMaxTtl);
}

[[nodiscard]] GateRefusal internal_refusal(std::string_view reason, std::string_view message,
                                           std::string_view remediation, bool with_retry) {
    GateRefusal g;
    g.code = GateCode::Internal;
    g.reason = std::string{reason};
    g.message = std::string{message};
    g.remediation = std::string{remediation};
    if (with_retry)
        g.retry_after_ms = retry_after_ms_of(kStoreUnavailableRetrySeconds);
    g.caller_fault = false;
    return g;
}

[[nodiscard]] GateRefusal stopping_refusal() {
    return internal_refusal(kBatchServerStoppingReason, "the server is stopping",
                            "retry shortly; no approval was created or consumed", true);
}

} // namespace

std::optional<std::string> build_batch_ticket_subject(const BatchArguments& batch,
                                                      const std::vector<Sha256Digest>& digests) {
    if (digests.size() != batch.items.size())
        return std::nullopt;
    const std::string count_text = std::to_string(batch.items.size());
    const std::string ttl_text = std::to_string(lifetime_of(batch).count());
    std::vector<std::string> digest_hex;
    digest_hex.reserve(digests.size());
    for (const auto& d : digests)
        digest_hex.push_back(to_hex(d));

    // Every field is length-prefixed by digest_fields. The payload digest already covers an
    // ordering key; the key is bound here too, so the binding does not rest on the digest alone.
    std::vector<std::string_view> fields{kBatchSubjectHeader, count_text, ttl_text};
    fields.reserve(3 + 4 * batch.items.size());
    for (std::size_t i = 0; i < batch.items.size(); ++i) {
        const auto& item = batch.items[i];
        fields.emplace_back(digest_hex[i]);
        fields.emplace_back(item.caller_key);
        fields.emplace_back(item.ordering_key ? "1" : "0");
        fields.emplace_back(item.ordering_key ? std::string_view{*item.ordering_key}
                                              : std::string_view{});
    }
    const auto binding = digest_fields(fields);
    if (!binding)
        return std::nullopt;

    std::string out;
    out += kBatchSubjectHeader;
    out += "\nitems: " + count_text;
    out += "\nttl_seconds: " + ttl_text + " (counted from the creation of this approval)";
    for (std::size_t i = 0; i < batch.items.size(); ++i) {
        const auto& item = batch.items[i];
        out += "\nitem " + std::to_string(i + 1);
        out += "\n  connection_id: " + std::to_string(item.connection_id);
        out += "\n  pack: " + fold_for_subject(item.pack, kSubjectNameClip);
        out += "\n  definition_id: " + fold_for_subject(item.definition_id, kSubjectNameClip);
        if (item.ordering_key)
            out += "\n  ordering_key: present";
        out += "\n  variables: " + std::to_string(item.variables.size());
        for (const auto& [name, value] : item.variables)
            out += "\n    " + fold_for_subject(name, kSubjectNameClip) + ": " +
                   std::to_string(value.size()) + " bytes";
        out += "\n  payload_digest: " + digest_hex[i];
    }
    out += "\nbinding: " + to_hex(*binding);
    return out;
}

BatchGateResult evaluate_batch_gate(const Json& arguments, std::string_view principal,
                                    const OutboundRequestPorts& ports) noexcept {
    try {
        if (!ports.dry_run || !ports.batch_room || !ports.stopping)
            return internal_refusal("not_wired", "service unavailable", {}, false);
        // 1. A federated principal cannot submit, so it is refused before anything is read.
        if (is_federated_principal(principal)) {
            GateRefusal g;
            g.code = GateCode::PermissionDenied;
            g.reason = std::string{kFederatedReason};
            g.message = std::string{kFederatedMessage};
            g.remediation = std::string{kFederatedRemediation};
            g.caller_fault = true;
            return g;
        }
        // 2. The shape of the whole call.
        const auto batch = parse_batch(arguments, kMcpBatchLimits);
        if (!batch) {
            const std::string text = batch_fault_text(batch.error());
            return refusal_for(ArgumentFault{batch.error().reason, text});
        }

        // 3. Every item is dry-run, in order. The first refusal wins and is named.
        const std::chrono::seconds ttl = lifetime_of(*batch);
        std::vector<Sha256Digest> digests;
        digests.reserve(batch->items.size());
        BatchOutcome stored;
        std::int64_t new_bytes = 0;
        std::int64_t new_items = 0;
        for (std::size_t i = 0; i < batch->items.size(); ++i) {
            if (ports.stopping())
                return stopping_refusal();
            SubmitRequest request = make_submit_request(
                batch->items[i], principal, std::string_view{}, std::string_view{}, ttl);
            const auto dry = ports.dry_run(request);
            if (!dry) {
                GateRefusal g = refusal_for(dry.error());
                g.message = "item " + std::to_string(i + 1) + ": " + g.message;
                return g;
            }
            digests.push_back(dry->payload_digest);
            BatchEntry entry;
            if (dry->existing) {
                entry.result = BatchResult::Existing;
                entry.request_id = dry->existing->request_id;
                entry.state = dry->existing->state;
            } else {
                ++new_items;
                new_bytes += dry->body_bytes;
            }
            stored.entries.push_back(std::move(entry));
        }

        // 4. Every item is stored already: those requests are the answer.
        if (new_items == 0)
            return BatchGateExisting{std::move(stored)};

        // 5. Room for all the new items together (each dry run asked for one only).
        const auto room = ports.batch_room(principal, new_bytes, new_items);
        if (!room)
            return refusal_for(room.error());

        // 6. The ticket's subject, which is never cut short.
        if (ports.stopping())
            return stopping_refusal();
        auto subject = build_batch_ticket_subject(*batch, digests);
        if (!subject)
            return internal_refusal("digest_unavailable",
                                    "the approval subject could not be computed",
                                    "retry shortly; no approval was created or consumed", true);
        if (subject->size() > kBatchSubjectMaxBytes) {
            GateRefusal g;
            g.code = GateCode::InvalidParams;
            g.reason = std::string{kBatchSubjectTooLongReason};
            g.message =
                "the approval text of this batch is longer than an approver can read in full";
            g.remediation = "send fewer items, or items with fewer variables, in each call; no "
                            "approval was created or consumed";
            g.caller_fault = true;
            return g;
        }
        return GateProceed{std::move(*subject)};
    } catch (...) {
        return internal_refusal("internal", "the submit could not be checked",
                                "retry shortly; no approval was created or consumed", true);
    }
}

} // namespace yuzu::server::outbound
