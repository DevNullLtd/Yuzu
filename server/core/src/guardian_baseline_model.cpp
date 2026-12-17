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

// nullopt: the text is not a JSON array of strings. Otherwise the sorted, de-duplicated elements.
std::optional<std::vector<std::string>> parse_snapshot_array(const std::string& text) {
    auto snap = nlohmann::json::parse(text, nullptr, /*allow_exceptions=*/false);
    if (!snap.is_array())
        return std::nullopt;
    std::vector<std::string> out;
    out.reserve(snap.size());
    for (const auto& e : snap) {
        if (!e.is_string())
            return std::nullopt;
        out.push_back(e.get<std::string>());
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

void sort_unique(std::vector<std::string>& v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
}

} // namespace

std::vector<std::string> baseline_parse_deployed_snapshot(const std::string& deployed_snapshot) {
    if (deployed_snapshot.empty())
        return {};
    return parse_snapshot_array(deployed_snapshot).value_or(std::vector<std::string>{});
}

std::string_view baseline_snapshot_state(const std::string& lifecycle,
                                         const std::string& deployed_snapshot) {
    if (lifecycle != kLifecycleDeployed)
        return kBaselineSnapshotNone;
    // A deployed Baseline with no snapshot text is unreadable, not "none": enforcement reads it
    // as zero guards, so the fleet cannot be confirmed in sync with the live members.
    if (deployed_snapshot.empty())
        return kBaselineSnapshotUnreadable;
    return parse_snapshot_array(deployed_snapshot) ? kBaselineSnapshotOk
                                                   : kBaselineSnapshotUnreadable;
}

bool baseline_members_drifted(const std::string& lifecycle, const std::string& deployed_snapshot,
                              std::vector<std::string> live_members) {
    if (lifecycle != kLifecycleDeployed)
        return false;
    // An unreadable snapshot (empty, not JSON, not an array, or a non-string element) cannot be
    // confirmed in sync, so it reads drifted on every surface.
    if (deployed_snapshot.empty())
        return true;
    const auto deployed = parse_snapshot_array(deployed_snapshot);
    if (!deployed)
        return true;
    sort_unique(live_members);
    return live_members != *deployed;
}

BaselineCapResult baseline_apply_list_cap(std::size_t total, std::size_t cap) noexcept {
    const std::size_t kept = total < cap ? total : cap;
    return {kept, total > kept};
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

BaselineSummary build_baseline_summary(const BaselineRecord& rec,
                                       std::vector<std::string> live_members,
                                       const BaselineAssignment& assignment) {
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
    s.member_count = live_members.size();
    s.snapshot_state = std::string(baseline_snapshot_state(rec.lifecycle, rec.deployed_snapshot));
    s.drifted = baseline_members_drifted(rec.lifecycle, rec.deployed_snapshot,
                                         std::move(live_members));
    s.include_group_count = assignment.include_groups.size();
    s.exclude_group_count = assignment.exclude_groups.size();
    return s;
}

void baseline_tally_sample(BaselineStatusCensus& c, const BaselineStatusSample& s) {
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

BaselineDetail build_baseline_detail(
    const BaselineRecord& rec, std::vector<std::string> live_members,
    const std::vector<BaselineGroupRef>& assignment,
    const std::unordered_map<std::string, BaselineRuleInfo>& rules,
    const std::unordered_map<std::string, BaselineStatusCensus>& census_by_rule) {
    sort_unique(live_members);

    BaselineDetail d;
    d.assignment = baseline_split_assignment(assignment);
    d.deployed_snapshot_members = baseline_parse_deployed_snapshot(rec.deployed_snapshot);
    d.summary = build_baseline_summary(rec, live_members, d.assignment);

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
        if (auto it = census_by_rule.find(rid); it != census_by_rule.end()) {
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

namespace {

nlohmann::ordered_json census_json(const BaselineStatusCensus& c) {
    nlohmann::ordered_json o = nlohmann::ordered_json::object();
    o["compliant"] = c.compliant;
    o["drifted"] = c.drifted;
    o["errored"] = c.errored;
    o["unknown"] = c.unknown;
    o["uncertain"] = c.uncertain;
    o["total"] = c.total();
    return o;
}

nlohmann::ordered_json string_array_json(const std::vector<std::string>& v) {
    auto a = nlohmann::ordered_json::array();
    for (const auto& e : v)
        a.push_back(e);
    return a;
}

} // namespace

nlohmann::ordered_json baseline_summary_json(const BaselineSummary& s) {
    nlohmann::ordered_json o = nlohmann::ordered_json::object();
    o["baseline_id"] = s.baseline_id;
    o["name"] = s.name;
    o["description"] = s.description;
    o["lifecycle"] = s.lifecycle;
    o["deployed_by"] = s.deployed_by;
    o["created_by"] = s.created_by;
    o["updated_by"] = s.updated_by;
    o["deployed_at"] = s.deployed_at;
    o["created_at"] = s.created_at;
    o["updated_at"] = s.updated_at;
    o["member_count"] = static_cast<std::int64_t>(s.member_count);
    o["drifted"] = s.drifted;
    o["snapshot_state"] = s.snapshot_state;
    o["include_group_count"] = static_cast<std::int64_t>(s.include_group_count);
    o["exclude_group_count"] = static_cast<std::int64_t>(s.exclude_group_count);
    return o;
}

nlohmann::ordered_json baseline_detail_json(const BaselineDetail& d) {
    auto o = baseline_summary_json(d.summary);
    auto members = nlohmann::ordered_json::array();
    for (const auto& m : d.members) {
        nlohmann::ordered_json mo = nlohmann::ordered_json::object();
        mo["rule_id"] = m.rule_id;
        mo["name"] = m.name;
        mo["severity"] = m.severity;
        mo["enforcement_mode"] = m.enforcement_mode;
        mo["rule_resolved"] = m.rule_resolved;
        mo["census"] = census_json(m.census);
        members.push_back(std::move(mo));
    }
    o["members"] = std::move(members);
    o["deployed_snapshot_members"] = string_array_json(d.deployed_snapshot_members);
    nlohmann::ordered_json assignment = nlohmann::ordered_json::object();
    assignment["include_groups"] = string_array_json(d.assignment.include_groups);
    assignment["exclude_groups"] = string_array_json(d.assignment.exclude_groups);
    o["assignment"] = std::move(assignment);
    o["census"] = census_json(d.census);
    o["census_basis"] = std::string(kBaselineCensusBasis);
    o["census_member_set"] = std::string(kBaselineCensusMemberSet);
    return o;
}

nlohmann::ordered_json baseline_summaries_json(const std::vector<BaselineSummary>& items) {
    auto a = nlohmann::ordered_json::array();
    for (const auto& s : items)
        a.push_back(baseline_summary_json(s));
    return a;
}

std::string baseline_json_text(const nlohmann::ordered_json& j) {
    return j.dump(-1, ' ', false, nlohmann::ordered_json::error_handler_t::replace);
}

} // namespace yuzu::server
