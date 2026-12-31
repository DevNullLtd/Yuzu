#include "outbound_submit_batch.hpp"

#include <spdlog/spdlog.h>

#include <limits>
#include <set>
#include <tuple>
#include <utility>

#include "outbound_submit_common.hpp"
#include "web_utils.hpp"

namespace yuzu::server::outbound {
namespace {

using Json = nlohmann::json;

[[nodiscard]] std::unexpected<BatchFault> call_fault(std::string_view reason,
                                                     std::string_view message) {
    return std::unexpected(BatchFault{reason, message, 0});
}

[[nodiscard]] bool known_call_key(std::string_view key, const BatchLimits& limits) {
    return key == "items" || key == "ttl_seconds" ||
           (limits.takes_approval_id && key == "approval_id");
}

/// The one lifetime of the call, or the fault. Absent: nullopt.
[[nodiscard]] std::expected<std::optional<std::chrono::seconds>, BatchFault>
read_ttl(const Json& call, const BatchLimits& limits) {
    const auto it = call.find("ttl_seconds");
    if (it == call.end())
        return std::optional<std::chrono::seconds>{};
    if (!it->is_number_integer())
        return call_fault("bad_ttl", "ttl_seconds must be an integer");
    std::int64_t seconds = 0;
    if (it->is_number_unsigned()) {
        const auto wide = it->get<std::uint64_t>();
        seconds = wide > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())
                      ? std::numeric_limits<std::int64_t>::max()
                      : static_cast<std::int64_t>(wide);
    } else {
        seconds = it->get<std::int64_t>();
    }
    if (seconds < 1)
        return call_fault("bad_ttl", "ttl_seconds must be at least 1");
    if (seconds > limits.max_ttl.count())
        return call_fault("bad_ttl", "ttl_seconds is above the longest lifetime of this call "
                                     "(7 days over REST, 24 hours over MCP)");
    return std::optional<std::chrono::seconds>{std::chrono::seconds{seconds}};
}

/// The fixed wait of a refusal in milliseconds, or -1 when waiting does not help.
[[nodiscard]] std::int64_t hint_ms(const SubmitRefusal& refusal) noexcept {
    return refusal.retry_after_seconds > 0 ? retry_after_ms_of(refusal.retry_after_seconds) : -1;
}

} // namespace

std::string batch_fault_text(const BatchFault& fault) {
    if (fault.item == 0)
        return std::string{fault.message};
    return "item " + std::to_string(fault.item) + ": " + std::string{fault.message};
}

std::expected<BatchArguments, BatchFault> parse_batch(const Json& call, const BatchLimits& limits) {
    if (!call.is_object())
        return call_fault("bad_arguments", "the call must be an object");
    for (const auto& [key, value] : call.items()) {
        (void)value;
        if (!known_call_key(key, limits))
            return call_fault("bad_arguments",
                              "the call takes only items, ttl_seconds and, over MCP, approval_id");
    }

    BatchArguments out;
    auto ttl = read_ttl(call, limits);
    if (!ttl)
        return std::unexpected(ttl.error());
    out.ttl = *ttl;
    const auto approval = call.find("approval_id");
    if (approval != call.end()) {
        if (!approval->is_string() || approval->get_ref<const std::string&>().size() > 128)
            return call_fault("bad_arguments", "approval_id must be a string of at most 128 bytes");
        out.approval_id = approval->get<std::string>();
    }

    const auto items = call.find("items");
    if (items == call.end() || !items->is_array() || items->empty())
        return call_fault("bad_arguments", "items must be an array with at least one item");
    if (items->size() > limits.max_items)
        return call_fault(kBatchTooManyItemsReason,
                          "the call holds more items than it may (100 over REST, 25 over MCP)");

    std::set<std::tuple<std::int64_t, std::string, std::string>> used;
    std::size_t variable_bytes = 0;
    std::size_t position = 0;
    for (const auto& raw : *items) {
        ++position;
        if (raw.is_object() && (raw.contains("ttl_seconds") || raw.contains("approval_id")))
            return std::unexpected(BatchFault{
                "bad_arguments", "an item takes neither ttl_seconds nor approval_id", position});
        auto item = parse_submit_arguments(raw);
        if (!item)
            return std::unexpected(BatchFault{item.error().reason, item.error().message, position});
        for (const auto& [name, value] : item->variables)
            variable_bytes += name.size() + value.size();
        if (variable_bytes > kBatchMaxVariableBytes)
            return std::unexpected(BatchFault{
                "batch_too_large", "the names and values of all variables together are over 1 MiB",
                position});
        if (!used.emplace(item->connection_id, item->definition_id, item->caller_key).second)
            return std::unexpected(
                BatchFault{kBatchDuplicateKeyReason,
                           "caller_key is used twice for one connection and definition", position});
        out.items.push_back(std::move(*item));
    }
    return out;
}

std::string_view batch_result_name(BatchResult result) noexcept {
    switch (result) {
    case BatchResult::Queued:
        return "queued";
    case BatchResult::Existing:
        return "existing";
    case BatchResult::Refused:
        return "refused";
    case BatchResult::NotAttempted:
        return "not_attempted";
    case BatchResult::Unknown:
        return "unknown";
    }
    return "unknown";
}

std::size_t BatchOutcome::count(BatchResult result) const noexcept {
    std::size_t n = 0;
    for (const auto& entry : entries)
        n += entry.result == result ? 1 : 0;
    return n;
}

BatchOutcome run_batch(const BatchArguments& batch, std::chrono::seconds ttl,
                       const BatchCaller& caller, const BatchPorts& ports) {
    const std::size_t total = batch.items.size();
    BatchOutcome out;
    out.entries.resize(total);

    // Why and at which item the batch stopped; empty while it has not.
    std::string stopped;
    const auto note_stop = [&](std::size_t at, std::string_view reason) {
        stopped = " stopped=" + std::string{reason} + " at=" + std::to_string(at + 1) + "/" +
                  std::to_string(total);
        spdlog::warn("outbound_submit_batch: a batch ended early,{} correlation_id={}", stopped,
                     audit_token(caller.correlation_id));
    };
    // Every item from `from` on is not attempted, for `reason`.
    const auto stop_from = [&](std::size_t from, std::string_view reason, std::int64_t retry_ms) {
        for (std::size_t i = from; i < total; ++i) {
            out.entries[i].result = BatchResult::NotAttempted;
            out.entries[i].reason = reason;
            out.entries[i].retry_after_ms = retry_ms;
        }
    };
    const auto fail_call = [&](RequestError error) {
        out.call_error = error;
        stop_from(0, request_error_name(error), hint_ms(submit_refusal_of(error)));
    };
    if (!ports.submit || !ports.audit || !ports.now || !ports.stopping) {
        fail_call(RequestError::Unavailable);
        return out;
    }
    const auto clock = [&]() -> std::optional<std::chrono::steady_clock::time_point> {
        try {
            return ports.now();
        } catch (...) {
            spdlog::warn("outbound_submit_batch: the clock threw");
            return std::nullopt;
        }
    };
    const auto stopping = [&] {
        try {
            return ports.stopping();
        } catch (...) {
            spdlog::warn("outbound_submit_batch: the stop signal threw");
            return true;
        }
    };
    const auto start = clock();
    if (!start) {
        fail_call(RequestError::Unavailable);
        return out;
    }

    SubmitAuditRow row;
    row.principal = caller.principal;
    row.correlation_id = caller.correlation_id;
    row.action = std::string{kBatchAuditAction};
    row.target_id = "batch";
    row.attribution = caller.attribution;
    const auto write = [&](const char* result, std::string detail) {
        row.result = result;
        row.detail = std::move(detail);
        try {
            return ports.audit(row);
        } catch (...) {
            spdlog::warn("outbound_submit_batch: the audit sink threw");
            return false;
        }
    };

    std::string opening =
        "items=" + std::to_string(total) + " surface=" + surface_name(caller.surface);
    if (!caller.token_id.empty())
        opening += " token=" + audit_token(caller.token_id);
    if (batch.approval_id)
        opening += " approval=" + audit_token(*batch.approval_id);
    if (!write("attempted", std::move(opening))) {
        out.audit_persisted = false;
        fail_call(RequestError::AuditUnavailable);
        return out;
    }

    // The connection and ordering key of every keyed item that was not queued.
    std::set<std::pair<std::int64_t, std::string>> held;
    for (std::size_t i = 0; i < total; ++i) {
        const SubmitArguments& item = batch.items[i];
        if (i > 0) {
            if (stopping()) {
                note_stop(i, kBatchServerStoppingReason);
                stop_from(i, kBatchServerStoppingReason, -1);
                break;
            }
            const auto now = clock();
            if (!now || *now - *start >= kBatchTimeLimit) {
                note_stop(i, kBatchTimeLimitReason);
                stop_from(i, kBatchTimeLimitReason, -1);
                break;
            }
        }
        BatchEntry& entry = out.entries[i];
        const std::pair<std::int64_t, std::string> hold_key{item.connection_id,
                                                            item.ordering_key.value_or("")};
        if (item.ordering_key && held.contains(hold_key)) {
            entry.reason = kBatchEarlierItemReason;
            continue;
        }

        SubmitRequest request = make_submit_request(item, caller.principal, caller.correlation_id,
                                                    caller.token_id, ttl);
        request.surface = caller.surface;
        request.approval_id = batch.approval_id;
        request.attribution = caller.attribution;
        request.batch_item = std::to_string(i + 1) + "/" + std::to_string(total);
        // A throw may follow a commit, so it reads as a lost commit.
        std::expected<Accepted, RequestError> answer =
            std::unexpected(RequestError::OutcomeUnknown);
        try {
            answer = ports.submit(request);
        } catch (...) {
            spdlog::warn("outbound_submit_batch: a submit threw");
        }

        if (answer) {
            entry.result = answer->existing ? BatchResult::Existing : BatchResult::Queued;
            entry.request_id = answer->request_id;
            entry.state = answer->state;
            entry.audit_persisted = answer->audit_persisted;
            out.audit_persisted = out.audit_persisted && answer->audit_persisted;
            continue;
        }
        if (item.ordering_key)
            held.insert(hold_key);
        const RequestError error = answer.error();
        const SubmitRefusal refusal = submit_refusal_of(error);
        if (refusal.caller_fault) {
            entry.result = BatchResult::Refused;
            entry.reason = refusal.reason;
            entry.message = refusal.message;
            entry.remediation = refusal.remediation;
            continue;
        }
        // A fault of the server stops the batch.
        note_stop(i, refusal.reason);
        if (error == RequestError::OutcomeUnknown) {
            entry.result = BatchResult::Unknown;
            entry.reason = refusal.reason;
            entry.message = refusal.message;
            entry.remediation = refusal.remediation;
            stop_from(i + 1, refusal.reason, -1);
        } else {
            stop_from(i, refusal.reason, hint_ms(refusal));
        }
        if (i == 0)
            out.call_error = error;
        break;
    }

    const std::size_t placed = out.count(BatchResult::Queued) + out.count(BatchResult::Existing);
    const bool closed =
        write(placed == total ? "success" : "failure",
              "items=" + std::to_string(total) +
                  " queued=" + std::to_string(out.count(BatchResult::Queued)) +
                  " existing=" + std::to_string(out.count(BatchResult::Existing)) +
                  " refused=" + std::to_string(out.count(BatchResult::Refused)) +
                  " not_attempted=" + std::to_string(out.count(BatchResult::NotAttempted)) +
                  " unknown=" + std::to_string(out.count(BatchResult::Unknown)) + stopped);
    out.audit_persisted = out.audit_persisted && closed;
    return out;
}

Json batch_view(const BatchOutcome& outcome) {
    Json view;
    for (const auto result : {BatchResult::Queued, BatchResult::Existing, BatchResult::Refused,
                              BatchResult::NotAttempted, BatchResult::Unknown})
        view[std::string{batch_result_name(result)}] = outcome.count(result);
    Json items = Json::array();
    for (const auto& entry : outcome.entries) {
        Json item{{"result", std::string{batch_result_name(entry.result)}}};
        switch (entry.result) {
        case BatchResult::Queued:
        case BatchResult::Existing:
            item["request_id"] = entry.request_id;
            item["state"] = std::string{state_name(entry.state)};
            break;
        case BatchResult::Refused:
        case BatchResult::Unknown:
            item["reason"] = std::string{entry.reason};
            item["message"] = std::string{entry.message};
            if (!entry.remediation.empty())
                item["remediation"] = std::string{entry.remediation};
            break;
        case BatchResult::NotAttempted:
            item["reason"] = std::string{entry.reason};
            if (entry.retry_after_ms >= 0)
                item["retry_after_ms"] = entry.retry_after_ms;
            break;
        }
        items.push_back(std::move(item));
    }
    view["items"] = std::move(items);
    if (!outcome.audit_persisted)
        view["audit_persisted"] = false;
    return view;
}

} // namespace yuzu::server::outbound
