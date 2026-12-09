#pragma once

/// @file guardian_baseline_model.hpp
/// Pure, no-httplib READ model of a Guardian Baseline, shared by every surface that reads one
/// (the GuardianApi seam today; the dashboard renderers, REST and MCP twins in later changes).
///
/// Everything here is a plain value type or a pure function over plain inputs. It names no store
/// type and includes no store header, so `guardian_api.hpp` can include it while staying inside
/// the ADR-0031 seam closure. The store-facing mapping (reading the Baseline, its members, its
/// assignment, the rule catalogue and the per-rule status census) lives in the core-only
/// `guardian_api.cpp`; this file only turns those already-read values into the shared shapes.
///
/// What a Baseline is, and which member set is enforced:
///   - `members` is the LIVE member set (what an operator last edited).
///   - `deployed_snapshot` is the member set captured at the last deploy and is the set the fleet
///     ACTUALLY enforces. A deployed Baseline whose live members differ from its snapshot is
///     `drifted` ("re-deploy to apply"). Both are exposed; neither stands in for the other.
///
/// The status census here is RAW: it tallies the stored per-(agent, rule) verdicts of each live
/// member exactly as the census holds them. It does NOT fold an offline agent to "unknown" and it
/// does NOT add synthetic "not implemented" pairs for platforms Guardian cannot arm a guard type
/// on (the dashboard does both, from a live online-agent list this model never sees), so its
/// figures can differ from the dashboard percentages. `kBaselineCensusBasis` names that basis for
/// the surfaces that emit the census.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace yuzu::server {

/// Hard cap on the baselines one list read returns. Baselines are operator-authored config, so
/// the cap is generous; a list longer than this reports `truncated` and the true `total`.
inline constexpr std::size_t kGuardianBaselineListCap = 500;

/// The basis of every figure in a `BaselineStatusCensus`: the census counts each member's stored
/// state as is. An offline device is NOT folded to unknown and a rule a platform does not
/// implement is NOT excluded or added, so a figure can differ from the dashboard percentage.
inline constexpr std::string_view kBaselineCensusBasis = "raw";

/// Management groups of a Baseline's assignment, split by disposition (include minus exclude;
/// exclude wins). Each vector is sorted by group id.
struct BaselineAssignment {
    std::vector<std::string> include_groups;
    std::vector<std::string> exclude_groups;
};

/// Raw stored per-(agent, rule) verdict tallies. A pair whose stored state is not one of
/// compliant / drifted / errored counts as `unknown`. `uncertain` is not a bucket: such a pair
/// is ALSO counted in one of the four above, so it is excluded from `total()`.
struct BaselineStatusCensus {
    std::int64_t compliant{0};
    std::int64_t drifted{0};
    std::int64_t errored{0};
    std::int64_t unknown{0};
    std::int64_t uncertain{0};
    [[nodiscard]] std::int64_t total() const noexcept {
        return compliant + drifted + errored + unknown;
    }
};

struct BaselineSummary {
    std::string baseline_id;
    std::string name;
    std::string description;
    std::string lifecycle; // "draft" | "deployed"
    std::string deployed_by;
    std::string created_by;
    std::string updated_by;
    std::int64_t deployed_at{0}; // epoch seconds; 0 if never deployed
    std::int64_t created_at{0};  // epoch seconds
    std::int64_t updated_at{0};  // epoch seconds
    std::size_t member_count{0}; // live members
    bool drifted{false};         // live members differ from the deployed snapshot
    std::size_t include_group_count{0};
    std::size_t exclude_group_count{0};
};

/// One live member Guard of a Baseline with its raw status census.
struct BaselineMemberDetail {
    std::string rule_id;
    std::string name;             // falls back to rule_id when the rule is not in the catalogue
    std::string severity;         // empty when the rule is not in the catalogue
    std::string enforcement_mode; // empty when the rule is not in the catalogue
    bool rule_resolved{false};    // false: the rule is no longer in the catalogue
    BaselineStatusCensus census;
};

struct BaselineDetail {
    BaselineSummary summary;
    std::vector<BaselineMemberDetail> members;            // live, sorted by rule_id
    std::vector<std::string> deployed_snapshot_members;   // the enforced set, sorted
    BaselineAssignment assignment;
    BaselineStatusCensus census; // sum over `members` (pairs, not distinct agents)
};

struct BaselineList {
    std::vector<BaselineSummary> items; // ordered by name, at most kGuardianBaselineListCap
    std::size_t total{0};               // baselines that exist, before the cap
    bool truncated{false};              // total > items.size()
};

// ── Plain inputs the builders consume (mapped from the stores by the caller) ───────────────

struct BaselineRecord {
    std::string baseline_id;
    std::string name;
    std::string description;
    std::string lifecycle;
    std::string deployed_snapshot; // raw JSON array of rule ids; empty until first deploy
    std::string created_by;
    std::string updated_by;
    std::string deployed_by;
    std::int64_t created_at{0};
    std::int64_t updated_at{0};
    std::int64_t deployed_at{0};
};

struct BaselineGroupRef {
    std::string group_id;
    std::string disposition; // "include" | "exclude"
};

struct BaselineRuleInfo {
    std::string name;
    std::string severity;
    std::string enforcement_mode;
};

/// One stored (agent, rule) verdict of the status census.
struct BaselineStatusSample {
    std::string rule_id;
    std::string state; // "compliant" | "drifted" | "errored" (anything else counts as unknown)
    bool order_uncertain{false};
    bool projection_pending{false};
};

// ── Pure functions ─────────────────────────────────────────────────────────────────────────

/// The rule ids of a stored `deployed_snapshot`, sorted (duplicates kept). Empty when the text is
/// empty, is not valid JSON, is not an array, or holds no string element; non-string elements are
/// skipped.
[[nodiscard]] std::vector<std::string>
baseline_parse_deployed_snapshot(const std::string& deployed_snapshot);

/// True iff the Baseline is deployed, has a non-empty snapshot that parses as a JSON array, and
/// its sorted live members differ from the sorted snapshot members. A draft, a never-deployed
/// Baseline and an unparsable snapshot are never drifted.
[[nodiscard]] bool baseline_members_drifted(const std::string& lifecycle,
                                            const std::string& deployed_snapshot,
                                            std::vector<std::string> live_members);

/// Split an assignment by disposition; ignores an entry whose disposition is neither.
[[nodiscard]] BaselineAssignment baseline_split_assignment(const std::vector<BaselineGroupRef>& refs);

[[nodiscard]] BaselineSummary build_baseline_summary(const BaselineRecord& rec,
                                                     std::size_t member_count, bool drifted,
                                                     const BaselineAssignment& assignment);

/// Tally samples by state. `rule_id` is ignored here.
[[nodiscard]] BaselineStatusCensus
baseline_tally_census(const std::vector<BaselineStatusSample>& samples);

/// Build the full detail. `live_members` are the Baseline's current member rule ids;
/// `rules` resolves a member to its catalogue row (a missing key = not resolved); `statuses` is
/// the census rows for those members (rows for any other rule are ignored).
[[nodiscard]] BaselineDetail
build_baseline_detail(const BaselineRecord& rec, std::vector<std::string> live_members,
                      const std::vector<BaselineGroupRef>& assignment,
                      const std::unordered_map<std::string, BaselineRuleInfo>& rules,
                      const std::vector<BaselineStatusSample>& statuses);

} // namespace yuzu::server
