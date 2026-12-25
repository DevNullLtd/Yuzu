#pragma once

/// @file mcp_execution_targets.hpp
/// Argument parser of the MCP tool `get_execution_targets`, the twin of
/// GET /api/v1/executions/{id}/targets, and the detail text of its failure audit row. Pure (no
/// server, no store), so the input contract is tested without one. Strict: an argument it does
/// not know, or a value out of bounds, is an error and never ignored. Every message is built from
/// server literals, never caller bytes.

#include "execution_tracker.hpp"
#include "mcp_retry.hpp"
#include "model_param_helpers.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::mcp {

struct ExecutionTargetsArgs {
    std::string execution_id;
    ExecutionTargetQuery query;
};

namespace execution_targets_detail {

/// Appends the stored tokens of the array argument `name` to `out`; absent is "no filter". With
/// `allow_none`, the token `none` selects the undecided outcome. Returns the refusal message,
/// which names every valid token, or an empty string.
template <std::size_t N>
std::string parse_filter(const nlohmann::json& args, const char* name,
                         const std::array<const char*, N>& valid, bool allow_none,
                         std::vector<std::string>& out) {
    const auto it = args.find(name);
    if (it == args.end())
        return {};
    const std::size_t max_items = N + (allow_none ? 1 : 0);
    std::string valid_list;
    for (const char* v : valid)
        valid_list += (valid_list.empty() ? "" : ", ") + std::string(v);
    if (allow_none)
        valid_list += ", none";
    const std::string bad = std::string(name) + " must be an array of 1 to " +
                            std::to_string(max_items) + " of: " + valid_list;
    if (!it->is_array() || it->empty() || it->size() > max_items)
        return bad;
    for (const auto& item : *it) {
        if (!item.is_string())
            return bad;
        const auto& token = item.get_ref<const std::string&>();
        // The undecided outcome is stored empty, as parse_target_filter (rest_api_v1.cpp) maps it.
        if (allow_none && token == "none")
            out.emplace_back();
        else if (std::any_of(valid.begin(), valid.end(),
                             [&](const char* v) { return token == v; }))
            out.push_back(token);
        else
            return bad;
    }
    return {};
}

} // namespace execution_targets_detail

[[nodiscard]] inline std::expected<ExecutionTargetsArgs, std::string>
parse_execution_targets_args(const nlohmann::json& args) {
    using execution_targets_detail::parse_filter;
    if (!args.is_object())
        return std::unexpected("arguments must be a JSON object");

    static constexpr std::array<std::string_view, 5> kKeys{"execution_id", "disposition",
                                                           "outcome", "limit", "cursor"};
    for (const auto& [key, value] : args.items()) {
        if (std::find(kKeys.begin(), kKeys.end(), key) == kKeys.end())
            return std::unexpected("unknown argument: the accepted arguments are execution_id, "
                                   "disposition, outcome, limit and cursor");
    }

    ExecutionTargetsArgs out;
    const auto id = args.find("execution_id");
    const auto id_char = [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '-';
    };
    if (id != args.end() && id->is_string())
        out.execution_id = id->get<std::string>();
    if (out.execution_id.empty() || out.execution_id.size() > 128 ||
        !std::all_of(out.execution_id.begin(), out.execution_id.end(), id_char))
        return std::unexpected("execution_id must be a string of 1 to 128 characters from "
                               "A-Z, a-z, 0-9, _ and -");

    for (auto&& bad : {parse_filter(args, "disposition", kTargetDispositionTokens, false,
                                    out.query.dispositions),
                       parse_filter(args, "outcome", kTargetOutcomeTokens, true,
                                    out.query.outcomes)}) {
        if (!bad.empty())
            return std::unexpected(bad);
    }

    if (const auto limit = args.find("limit"); limit != args.end()) {
        // A value above int64 wraps negative in the conversion, so the range check refuses it.
        const auto n = limit->is_number_integer() ? limit->get<std::int64_t>() : 0;
        if (n < 1 || n > kExecutionTargetPageMax)
            return std::unexpected("limit must be an integer from 1 to " +
                                   std::to_string(kExecutionTargetPageMax));
        out.query.limit = static_cast<int>(n);
    }

    // The cursor is the agent_id of the last row of the previous page, so it is held to what a
    // stored id can be. An empty id and an id holding a control byte are stored as given.
    if (const auto cursor = args.find("cursor"); cursor != args.end()) {
        if (!cursor->is_string() || cursor->get_ref<const std::string&>().size() > kMaxTargetIdBytes ||
            !model_detail::valid_text(cursor->get_ref<const std::string&>()))
            return std::unexpected("invalid cursor; restart from the first page");
        out.query.after_agent_id = cursor->get<std::string>();
    }
    return out;
}

/// The detail of the generic failure row a degraded read leaves: the run the read was about and
/// the correlation id of the answer, so a row and its answer read as a pair. `execution_id` has
/// passed parse_execution_targets_args, so it holds only A-Z, a-z, 0-9, _ and -.
[[nodiscard]] inline std::string execution_targets_failure_detail(std::string_view execution_id,
                                                                  std::string_view cid) {
    return "execution_id=" + std::string(execution_id) + " cid=" + std::string(cid);
}

/// How a read that could not be served is answered: the message, the remediation (empty for none)
/// and the retry hint (negative for none). A read cut off by its statement time limit usually
/// fails identically on a retry, so it carries no hint; every other fault is the store-fault
/// answer. The strings are server literals.
struct ExecutionTargetsReadFailure {
    std::string_view message;
    std::string_view remediation;
    std::int64_t retry_after_ms;
};

[[nodiscard]] constexpr ExecutionTargetsReadFailure
execution_targets_read_failure(ExecutionTargetReadFault fault) noexcept {
    if (fault == ExecutionTargetReadFault::kStatementTimeout)
        return {"execution targets unavailable: the read exceeded the server's statement time "
                "limit",
                "narrow the disposition or outcome filters or lower the limit", -1};
    return {"execution tracker degraded", {}, kMcpStoreFaultRetryMs};
}

} // namespace yuzu::server::mcp
