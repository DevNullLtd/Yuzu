#include "execution_model.hpp"

#include <algorithm>
#include <cmath>

namespace yuzu::server {

nlohmann::json execution_list_row_json(const ExecutionListRow& row) {
    return nlohmann::json{
        {"id", row.id},
        {"definition_id", row.definition_id},
        {"definition_name", row.definition_name},
        {"status", row.status},
        {"dispatched_by", row.dispatched_by},
        {"dispatched_at", row.dispatched_at},
        {"agents_targeted", row.agents_targeted},
        {"agents_responded", row.agents_responded},
        {"agents_success", row.agents_success},
        {"agents_failure", row.agents_failure},
        {"completed_at", row.completed_at},
        {"rerun_of", row.rerun_of},
        {"error_preview", row.error_preview},
    };
}

nlohmann::json execution_agent_status_json(const AgentExecStatus& a) {
    return nlohmann::json{
        {"agent_id", a.agent_id},
        {"status", a.status},
        {"dispatched_at", a.dispatched_at},
        {"first_response_at", a.first_response_at},
        {"completed_at", a.completed_at},
        {"exit_code", a.exit_code},
        {"error_detail", a.error_detail},
    };
}

namespace {

// The statuses an agent or the server treats as final. running must never count.
bool is_terminal_status(const std::string& status) {
    // `timed_out` and `unknown` are the server's own final outcomes (#2673); they reach this
    // only through `overlay_server_outcomes`.
    return status == "success" || status == "failure" || status == "timeout" ||
           status == "rejected" || status == "timed_out" || status == "unknown";
}

} // namespace

ExecutionKpi compute_execution_kpi(const std::vector<AgentExecStatus>& agents) {
    ExecutionKpi k;
    std::vector<double> durations_ms;
    durations_ms.reserve(agents.size());
    for (const auto& a : agents) {
        if (!is_terminal_status(a.status))
            continue;
        ++k.total;
        if (a.status == "success")
            ++k.succeeded;
        else
            ++k.failed;
        if (a.completed_at > 0 && a.dispatched_at > 0 && a.completed_at >= a.dispatched_at) {
            durations_ms.push_back(static_cast<double>(a.completed_at - a.dispatched_at) *
                                   1000.0);
        }
    }
    if (!durations_ms.empty()) {
        std::sort(durations_ms.begin(), durations_ms.end());
        k.has_duration_data = true;
        auto percentile = [&](double p) {
            const double idx = p * static_cast<double>(durations_ms.size() - 1);
            const auto lo = static_cast<size_t>(std::floor(idx));
            const auto hi = static_cast<size_t>(std::ceil(idx));
            if (lo == hi)
                return durations_ms[lo];
            const double frac = idx - static_cast<double>(lo);
            return durations_ms[lo] + (durations_ms[hi] - durations_ms[lo]) * frac;
        };
        k.p50_ms = percentile(0.50);
        k.p95_ms = percentile(0.95);
    }
    return k;
}

nlohmann::json execution_kpi_json(const ExecutionKpi& k) {
    nlohmann::json j{
        {"total", k.total},
        {"succeeded", k.succeeded},
        {"failed", k.failed},
    };
    if (k.has_duration_data) {
        j["p50_ms"] = k.p50_ms;
        j["p95_ms"] = k.p95_ms;
    } else {
        j["p50_ms"] = nullptr;
        j["p95_ms"] = nullptr;
    }
    return j;
}

nlohmann::json execution_coverage_json(const ExecutionCoverage& c, bool confined) {
    const auto count = [&c](int64_t v) -> nlohmann::json {
        return c.recorded ? nlohmann::json(v) : nlohmann::json(nullptr);
    };
    return nlohmann::json{
        {"state", c.recorded ? "recorded" : "unrecorded"},
        {"population", c.recorded && !confined
                           ? nlohmann::json(c.connected_only ? "connected_only" : "listed")
                           : nlohmann::json(nullptr)},
        {"intended", count(c.intended)},
        {"contacted", count(c.contacted)},
        {"responded", count(c.responded)},
        {"failed", count(c.failed)},
        {"timed_out", count(c.timed_out)},
        {"offline", count(c.offline)},
        {"not_sent", count(c.not_sent)},
        {"withheld", count(c.withheld)},
        {"pending", count(c.pending)},
        {"late", count(c.late)},
        {"not_delivered", count(c.not_delivered)},
        {"unknown", count(c.unknown)},
        // The deadline and the population describe the whole run (a large run's deadline
        // scales with its device count), so a confined caller gets neither.
        {"deadline_at", confined ? nlohmann::json(nullptr) : count(c.deadline_at)},
    };
}

nlohmann::json execution_child_row_json(const Execution& c) {
    return nlohmann::json{
        {"id", c.id},
        {"status", c.status},
        {"dispatched_at", c.dispatched_at},
    };
}

nlohmann::json execution_targets_page_json(const std::string& exec_id,
                                           const ExecutionTargetPage& page, int page_size,
                                           bool confined) {
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& r : page.rows)
        rows.push_back({{"agent_id", r.agent_id},
                        {"disposition", r.disposition},
                        {"outcome", r.outcome},
                        {"resolved_at", r.resolved_at},
                        {"last_signal_at", r.last_signal_at}});
    return nlohmann::json{
        {"execution_id", exec_id},
        // The whole run's population: not served to a caller confined to part of it.
        // targets_state and targets_incomplete are served to every caller, as the detail
        // route's coverage block serves its run-wide state: a confined caller needs them
        // to tell a list that is not recorded or may be partial from an empty one.
        {"population", confined || page.population.empty() ? nlohmann::json(nullptr)
                                                           : nlohmann::json(page.population)},
        {"targets_state", page.targets_state},
        {"targets_incomplete", page.targets_incomplete},
        {"targets", rows},
        {"page_size", page_size},
        {"has_more", page.has_more},
        {"next_cursor", page.has_more ? page.rows.back().agent_id : std::string{}}};
}

nlohmann::json execution_response_row_json(const StoredResponse& r) {
    return nlohmann::json{
        {"agent_id", r.agent_id},
        {"execution_id", r.execution_id},
        {"status", r.status},
        {"output", r.output},
        {"timestamp", r.timestamp},
    };
}

} // namespace yuzu::server
