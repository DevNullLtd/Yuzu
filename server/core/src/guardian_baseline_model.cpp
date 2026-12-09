#include "guardian_baseline_model.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <optional>
#include <utility>

namespace yuzu::server {

namespace {

constexpr const char* kLifecycleDeployed = "deployed";
constexpr const char* kDispositionInclude = "include";
constexpr const char* kDispositionExclude = "exclude";

void count_state(BaselineStatusCensus& c, const BaselineStatusSample& s) {
    if (s.state == "compliant")
        ++c.compliant;
    else if (s.state == "drifted")
        ++c.drifted;
    else if (s.state == "errored")
        ++c.errored;
    else
        ++c.unknown;
    if (s.order_uncertain || s.projection_pending)
        ++c.uncertain;
}

} // namespace

namespace {

// nullopt: the text is not a JSON array. Otherwise the sorted string elements.
std::optional<std::vector<std::string>> parse_snapshot_array(const std::string& text) {
    auto snap = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    if (!snap.is_array())
        return std::nullopt;
    std::vector<std::string> out;
    for (const auto& e : snap)
        if (e.is_string())
            out.push_back(e.get<std::string>());
    std::sort(out.begin(), out.end());
    return out;
}

} // namespace

std::vector<std::string> baseline_parse_deployed_snapshot(const std::string& deployed_snapshot) {
    if (deployed_snapshot.empty())
        return {};
    return parse_snapshot_array(deployed_snapshot).value_or(std::vector<std::string>{});
}

bool baseline_members_drifted(const std::string& lifecycle, const std::string& deployed_snapshot,
                              std::vector<std::string> live_members) {
    if (lifecycle != kLifecycleDeployed || deployed_snapshot.empty())
        return false;
    const auto deployed = parse_snapshot_array(deployed_snapshot);
    if (!deployed)
        return false;
    std::sort(live_members.begin(), live_members.end());
    return live_members != *deployed;
}

BaselineAssignment baseline_split_assignment(const std::vector<BaselineGroupRef>& refs) {
    BaselineAssignment a;
    for (const auto& r : refs) {
        if (r.disposition == kDispositionInclude)
            a.include_groups.push_back(r.group_id);
        else if (r.disposition == kDispositionExclude)
            a.exclude_groups.push_back(r.group_id);
    }
    std::sort(a.include_groups.begin(), a.include_groups.end());
    std::sort(a.exclude_groups.begin(), a.exclude_groups.end());
    return a;
}

BaselineSummary build_baseline_summary(const BaselineRecord& rec, std::size_t member_count,
                                       bool drifted, const BaselineAssignment& assignment) {
    BaselineSummary s;
    s.baseline_id = rec.baseline_id;
    s.name = rec.name;
    s.description = rec.description;
    s.lifecycle = rec.lifecycle;
    s.deployed_by = rec.deployed_by;
    s.created_by = rec.created_by;
    s.updated_by = rec.updated_by;
    s.deployed_at = rec.deployed_at;
    s.created_at = rec.created_at;
    s.updated_at = rec.updated_at;
    s.member_count = member_count;
    s.drifted = drifted;
    s.include_group_count = assignment.include_groups.size();
    s.exclude_group_count = assignment.exclude_groups.size();
    return s;
}

BaselineStatusCensus baseline_tally_census(const std::vector<BaselineStatusSample>& samples) {
    BaselineStatusCensus c;
    for (const auto& s : samples)
        count_state(c, s);
    return c;
}

BaselineDetail build_baseline_detail(const BaselineRecord& rec, std::vector<std::string> live_members,
                                     const std::vector<BaselineGroupRef>& assignment,
                                     const std::unordered_map<std::string, BaselineRuleInfo>& rules,
                                     const std::vector<BaselineStatusSample>& statuses) {
    std::sort(live_members.begin(), live_members.end());

    BaselineDetail d;
    d.assignment = baseline_split_assignment(assignment);
    d.deployed_snapshot_members = baseline_parse_deployed_snapshot(rec.deployed_snapshot);
    const bool drifted = baseline_members_drifted(rec.lifecycle, rec.deployed_snapshot, live_members);
    d.summary = build_baseline_summary(rec, live_members.size(), drifted, d.assignment);

    // Bucket the census rows by rule once, so a Baseline with many members stays linear.
    std::unordered_map<std::string, BaselineStatusCensus> by_rule;
    for (const auto& s : statuses)
        count_state(by_rule[s.rule_id], s);

    d.members.reserve(live_members.size());
    for (auto& rid : live_members) {
        BaselineMemberDetail m;
        m.rule_id = rid;
        m.name = rid;
        if (auto it = rules.find(rid); it != rules.end()) {
            m.rule_resolved = true;
            if (!it->second.name.empty())
                m.name = it->second.name;
            m.severity = it->second.severity;
            m.enforcement_mode = it->second.enforcement_mode;
        }
        if (auto it = by_rule.find(rid); it != by_rule.end()) {
            m.census = it->second;
            d.census.compliant += m.census.compliant;
            d.census.drifted += m.census.drifted;
            d.census.errored += m.census.errored;
            d.census.unknown += m.census.unknown;
            d.census.uncertain += m.census.uncertain;
        }
        d.members.push_back(std::move(m));
    }
    return d;
}

} // namespace yuzu::server
