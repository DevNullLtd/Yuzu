#include "guardian_model.hpp"

#include "baseline_store.hpp"
#include "guaranteed_state_store.hpp"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace yuzu::server {

namespace {

void set_fault(GuardianReadFault* fault, GuardianReadFault value) noexcept {
    if (fault)
        *fault = value;
}

// Only the unrepresented-pending read can report a statement timeout; every other store
// degrade is transient.
GuardianReadFault fault_of(const UnrepresentedPendingError& e) noexcept {
    return e.kind == UnrepresentedPendingFault::kStatementTimeout
               ? GuardianReadFault::kStatementTimeout
               : GuardianReadFault::kTransient;
}

} // namespace

std::vector<std::string>
guardian_online_scope(const std::optional<std::vector<std::string>>& agent_scope,
                      const std::vector<std::string>& online_agent_ids) {
    if (!agent_scope)
        return online_agent_ids;
    const std::unordered_set<std::string> online(online_agent_ids.begin(), online_agent_ids.end());
    std::vector<std::string> out;
    for (const auto& id : *agent_scope)
        if (online.contains(id))
            out.push_back(id);
    return out;
}

std::optional<GuardianStatusRollup>
guardian_status_rollup(GuaranteedStateStore& store,
                       const std::optional<std::vector<std::string>>& agent_scope,
                       const std::vector<std::string>& online_agent_ids) {
    // ADR-0038 catastrophic-read set: a degraded read must never render as a
    // silent 0 that would misreport the fleet as compliant (mirrors the
    // pre-existing inline logic this replaces in rest_api_v1.cpp verbatim).
    auto rule_names_result = store.rule_names();
    auto errored_result = store.errored_rule_count(
        std::optional{guardian_online_scope(agent_scope, online_agent_ids)});
    auto any_errored_result = store.errored_rule_count(agent_scope);
    auto uncertain_result = store.uncertain_rule_count(agent_scope);
    // UP-14: the agents whose latest unpaired event is later than their pair clock, or whose pair
    // clock is recorded more than 300 s in the database's future (the future-clock arm), under the
    // SAME agent_scope (applied in SQL by the store, so a hidden agent never appears in the ids or
    // the count). A failed read degrades the whole rollup like the three above, never a silent
    // zero.
    auto unordered_result = store.unordered_agents(agent_scope);
    if (!rule_names_result || !errored_result || !any_errored_result || !uncertain_result ||
        !unordered_result)
        return std::nullopt;
    GuardianStatusRollup out;
    out.total_rules = static_cast<std::int64_t>(rule_names_result->size());
    out.compliant_rules = 0;
    out.drifted_rules = 0;
    out.errored_rules = static_cast<std::int64_t>(*errored_result);
    // Distinct rules errored anywhere in scope, less those errored on an online agent. Clamped
    // because a census write can land between the two reads.
    out.offline_errored_rules = std::max<std::int64_t>(
        0, static_cast<std::int64_t>(*any_errored_result) - out.errored_rules);
    out.uncertain_rules = static_cast<std::int64_t>(*uncertain_result);
    out.unordered_agents = unordered_result->count;
    out.unordered_agent_ids = std::move(unordered_result->ids);
    return out;
}

std::optional<GuardianAgentStatusRollup>
guardian_agent_status_rollup(GuaranteedStateStore& store, const std::string& agent_id) {
    // Mirrors the pre-existing inline logic in rest_api_v1.cpp's
    // GET /guaranteed-state/status/{agent_id} handler verbatim (#2146 Batch B1
    // extraction, same precedent as guardian_status_rollup's own #4037 header
    // comment) — REST and MCP cannot drift on this derivation by construction.
    auto statuses_result = store.agent_rule_statuses_for_agent(agent_id);
    if (!statuses_result)
        return std::nullopt;
    std::vector<std::string> rule_ids;
    rule_ids.reserve(statuses_result->size());
    for (const auto& st : *statuses_result)
        rule_ids.push_back(st.rule_id);
    auto rule_names_result = store.rule_names_for(rule_ids);
    if (!rule_names_result)
        return std::nullopt;
    const auto& rule_names = *rule_names_result;
    GuardianAgentStatusRollup out;
    for (const auto& st : *statuses_result) {
        if (!rule_names.count(st.rule_id))
            continue; // rule deleted between the status read and the name read
        ++out.total_rules;
        if (st.state == "errored")
            ++out.errored_rules;
        if (st.order_uncertain || st.projection_pending)
            ++out.uncertain_rules;
    }
    return out;
}

std::optional<std::vector<GuardianRuleAgentStatusRow>>
guardian_rule_agent_status_rows(GuaranteedStateStore& store, const std::string& rule_id) {
    auto statuses = store.agent_rule_statuses(rule_id);
    if (!statuses)
        return std::nullopt;
    std::vector<GuardianRuleAgentStatusRow> out;
    out.reserve(statuses->size());
    for (const auto& s : *statuses) {
        GuardianRuleAgentStatusRow row;
        row.agent_id = s.agent_id;
        row.state = s.state;
        row.updated_at = s.updated_at;
        row.order_uncertain = s.order_uncertain;
        row.projection_pending = s.projection_pending;
        out.push_back(std::move(row));
    }
    return out;
}

std::optional<GuardianDeviceGuardsReport>
guardian_device_all_guards(GuaranteedStateStore& store, const std::string& agent_id,
                           GuardianReadFault* fault) {
    set_fault(fault, GuardianReadFault::kNone);
    // #7217: retained events with no census row are invisible to the census read below. Same
    // ADR-0038 posture: a degrade must never render as "nothing pending". Issued BEFORE the
    // census read, so that a pair repaired between the two reads then appears in BOTH
    // categories (a harmless over-report) instead of in neither. The reads are not one atomic
    // snapshot; the counts are exact per read, not a joint snapshot.
    auto unrepresented = store.unrepresented_pending_for_agent(agent_id, std::nullopt);
    if (!unrepresented) {
        set_fault(fault, fault_of(unrepresented.error()));
        return std::nullopt;
    }
    auto statuses = store.agent_rule_statuses_for_agent(agent_id);
    if (!statuses) {
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    std::vector<std::string> rule_ids;
    rule_ids.reserve(statuses->size());
    for (const auto& s : *statuses)
        rule_ids.push_back(s.rule_id);
    auto names = store.rule_names_for(rule_ids);
    if (!names) {
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    // The stored emit-order pair state of this device. No row is an answer (nullopt), a failed
    // read is a transient degrade: never a null `ordering` standing in for "could not read".
    auto order = store.agent_order_for_agent(agent_id);
    if (!order) {
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    GuardianDeviceGuardsReport out;
    out.guards.reserve(statuses->size());
    for (const auto& s : *statuses) {
        GuardianDeviceGuardRow row;
        row.rule_id = s.rule_id;
        const auto it = names->find(s.rule_id);
        row.name = (it != names->end() && !it->second.empty()) ? it->second : s.rule_id;
        row.state = s.state;
        row.updated_at = s.updated_at;
        row.order_uncertain = s.order_uncertain;
        row.projection_pending = s.projection_pending;
        out.guards.push_back(std::move(row));
    }
    out.unrepresented_pending_guards = unrepresented->count;
    out.unrepresented_pending_rule_ids = std::move(unrepresented->rule_ids);
    out.ordering = std::move(*order);
    return out;
}

std::optional<GuardianDeviceComplianceRollup>
guardian_device_compliance_rollup(BaselineStore& baseline_store, GuaranteedStateStore& store,
                                  const std::string& baseline_name, const std::string& agent_id,
                                  bool* store_degraded, bool* pii_access_began,
                                  GuardianReadFault* fault) {
    *store_degraded = false;
    *pii_access_began = false;
    set_fault(fault, GuardianReadFault::kNone);
    bool baseline_store_ok = true;
    const auto baseline = baseline_store.get_baseline_by_name(baseline_name, &baseline_store_ok);
    if (!baseline_store_ok) {
        // Pre-PII fault: no per-agent data has been touched yet, same
        // "no PII was looked up yet" posture this route has always had -
        // pii_access_began stays false, caller owes no audit row.
        *store_degraded = true;
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    if (!baseline)
        return std::nullopt; // genuinely no such baseline, not a fault

    // ADR-0055 catastrophic-read set: a degraded deployed_member_rule_ids
    // read must never render as an empty guard_ids that flows through as a
    // false-clean "0 guards, fully compliant" report for this baseline.
    // The baseline itself was found, so this and every read below counts as
    // having begun accessing this agent's per-baseline standing.
    *pii_access_began = true;
    auto guard_ids_result = baseline_store.deployed_member_rule_ids(baseline->baseline_id);
    if (!guard_ids_result) {
        *store_degraded = true;
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    const auto& guard_ids = *guard_ids_result;

    // #7217: pending events for snapshot members with no census row are invisible to
    // agent_rule_statuses_for_agent. Same ADR-0038 posture and same audit obligation as the reads
    // below (pii_access_began is already true): a degrade must never render as "nothing
    // pending". An empty guard_ids is an engaged-empty filter, which the store answers without a
    // query. Issued BEFORE the census read, so that a pair repaired between the two reads
    // then appears in BOTH categories (a harmless over-report) instead of in neither. The reads
    // are not one atomic snapshot; the counts are exact per read, not a joint snapshot.
    auto unrepresented = store.unrepresented_pending_for_agent(
        agent_id, std::optional<std::vector<std::string>>(guard_ids));
    if (!unrepresented) {
        *store_degraded = true;
        set_fault(fault, fault_of(unrepresented.error()));
        return std::nullopt;
    }

    // ADR-0038 catastrophic-read set: this route's compliance counts are an
    // enforce-gate/census consumer - a degrade must never render as a silent
    // "0 guards reported" that would misreport the device as compliant.
    // agent_rule_statuses_for_agent is the behavioral-PII read proper - by
    // the time either of these two calls happens, the PII access has
    // already executed regardless of whether it degraded, so a failure
    // here MUST still be audited (pii_access_began is already true above).
    auto rule_names_result = store.rule_names_for(guard_ids);
    auto statuses_result = store.agent_rule_statuses_for_agent(agent_id);
    if (!rule_names_result || !statuses_result) {
        *store_degraded = true;
        set_fault(fault, GuardianReadFault::kTransient);
        return std::nullopt;
    }
    const auto& rule_names = *rule_names_result;

    std::unordered_map<std::string, GuardianAgentRuleStatus> dev;
    for (auto& st : *statuses_result)
        dev[st.rule_id] = std::move(st);

    GuardianDeviceComplianceRollup out;
    out.baseline_id = baseline->baseline_id;
    out.baseline_name = baseline->name;
    out.baseline_lifecycle = baseline->lifecycle;
    out.deployed = (baseline->lifecycle == kBaselineDeployed);
    out.snapshot_total = static_cast<std::int64_t>(guard_ids.size());

    // Report-driven device-applicable subset: emit ONLY the deployed-snapshot
    // members this device has actually reported a verdict for (guard_ids
    // order, so the emitted subset keeps a stable order).
    for (const auto& rid : guard_ids) {
        const auto it = dev.find(rid);
        if (it == dev.end())
            continue; // not applicable to this device
        ++out.total_guards;
        std::string status = "pending";
        const std::string& s = it->second.state;
        if (s == "compliant") { status = s; ++out.compliant; }
        else if (s == "drifted") { status = s; ++out.drifted; }
        else if (s == "errored") { status = s; ++out.errored; }
        const std::string& updated_at = it->second.updated_at;
        if (!updated_at.empty() && updated_at > out.last_updated)
            out.last_updated = updated_at;
        const auto nit = rule_names.find(rid);
        GuardianDeviceComplianceGuardRow row;
        row.rule_id = rid;
        row.name = (nit != rule_names.end() && !nit->second.empty()) ? nit->second : rid;
        row.status = status;
        row.updated_at = updated_at;
        row.order_uncertain = it->second.order_uncertain;
        row.projection_pending = it->second.projection_pending;
        if (row.order_uncertain || row.projection_pending)
            ++out.uncertain_guards;
        out.guards.push_back(std::move(row));
    }
    out.unrepresented_pending_guards = unrepresented->count;
    out.unrepresented_pending_rule_ids = std::move(unrepresented->rule_ids);
    out.pending = out.total_guards - (out.compliant + out.drifted + out.errored);
    return out;
}

} // namespace yuzu::server
