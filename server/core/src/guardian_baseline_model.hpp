#pragma once

/// @file guardian_baseline_model.hpp
/// Pure, no-httplib READ model of a Guardian Baseline, shared by every surface that reads one
/// (the GuardianApi seam, the dashboard renderers, and the REST and MCP twins).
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
/// The deployed snapshot is read back from stored text, so it can be unreadable. `snapshot_state`
/// says which: "ok" (deployed, a parsed JSON array of rule ids), "none" (not deployed) or
/// "unreadable" (deployed, and the stored text is empty, not JSON, not an array, or has a
/// non-string element). An unreadable snapshot reports `drifted` true: the fleet cannot be
/// confirmed in sync. ONE predicate, `baseline_members_drifted`, decides this for the API and
/// every dashboard surface.
///
/// The status census here is RAW: it tallies the stored per-(agent, rule) verdicts of each live
/// member exactly as the census holds them. It does NOT fold an offline agent to "unknown" and it
/// does NOT add synthetic "not implemented" pairs for platforms Guardian cannot arm a guard type
/// on (the dashboard does both, from a live online-agent list this model never sees), so its
/// figures can differ from the dashboard percentages. `kBaselineCensusBasis` names that basis for
/// the surfaces that emit the census.

#include <nlohmann/json_fwd.hpp>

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

/// Which member set the census covers: the LIVE members of the Baseline (what an operator last
/// edited), not the deployed snapshot the fleet enforces. The two differ while a Baseline is
/// `drifted`.
inline constexpr std::string_view kBaselineCensusMemberSet = "live";

/// The three values of `BaselineSummary::snapshot_state`.
inline constexpr std::string_view kBaselineSnapshotOk = "ok";
inline constexpr std::string_view kBaselineSnapshotNone = "none";
inline constexpr std::string_view kBaselineSnapshotUnreadable = "unreadable";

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
    bool drifted{false};         // live members differ from the deployed snapshot, or the
                                 // snapshot is unreadable
    std::string snapshot_state;  // kBaselineSnapshotOk | None | Unreadable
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
    // The members recorded in the snapshot text, sorted. Empty when that text is empty or
    // unreadable (`summary.snapshot_state` "unreadable"); it is then NOT the set enforcement
    // uses, which keeps the string elements of a mixed array.
    std::vector<std::string> deployed_snapshot_members;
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
    std::string state; // "compliant" | "drifted" | "errored" (anything else counts as unknown)
    bool order_uncertain{false};
    bool projection_pending{false};
};

// ── Pure functions ─────────────────────────────────────────────────────────────────────────

/// The rule ids of a stored `deployed_snapshot`, sorted and de-duplicated (the store de-duplicates
/// a Baseline's members, so a duplicate in the snapshot must not read as drift). Empty when the
/// text is empty or unreadable (not valid JSON, not an array, or any non-string element); use
/// `baseline_snapshot_state` to tell an unreadable snapshot from a valid empty one.
[[nodiscard]] std::vector<std::string>
baseline_parse_deployed_snapshot(const std::string& deployed_snapshot);

/// "none" for a Baseline that is not deployed; "ok" for a deployed one whose snapshot is a JSON
/// array of strings (an empty array included); "unreadable" otherwise (a deployed Baseline with
/// empty snapshot text included: enforcement treats that as zero guards).
[[nodiscard]] std::string_view baseline_snapshot_state(const std::string& lifecycle,
                                                       const std::string& deployed_snapshot);

/// THE drift rule, shared by the API and every dashboard surface. True iff the Baseline is
/// deployed and either its snapshot is unreadable (`baseline_snapshot_state` is "unreadable") or
/// its sorted, de-duplicated live members differ from the snapshot members. A Baseline that is
/// not deployed is never drifted.
[[nodiscard]] bool baseline_members_drifted(const std::string& lifecycle,
                                            const std::string& deployed_snapshot,
                                            std::vector<std::string> live_members);

/// What a list read keeps of `total` Baselines under a hard `cap`: the first `kept` rows (the
/// list is ordered by name, so the cut drops the tail) and whether the cap cut anything. The cap
/// is a parameter so the boundary is testable; production passes `kGuardianBaselineListCap`.
struct BaselineCapResult {
    std::size_t kept{0};
    bool truncated{false};
};
[[nodiscard]] BaselineCapResult baseline_apply_list_cap(std::size_t total,
                                                        std::size_t cap) noexcept;

/// Split an assignment by disposition; ignores an entry whose disposition is neither.
[[nodiscard]] BaselineAssignment baseline_split_assignment(const std::vector<BaselineGroupRef>& refs);

/// `live_members` are the Baseline's current member rule ids. The summary computes `drifted`
/// from them through the shared `baseline_members_drifted` and derives `snapshot_state` from the
/// record, so the two cannot disagree. `member_count` is `live_members.size()`.
[[nodiscard]] BaselineSummary build_baseline_summary(const BaselineRecord& rec,
                                                     std::vector<std::string> live_members,
                                                     const BaselineAssignment& assignment);

/// Add one stored verdict to a census. This is the ONE tally implementation: the store-facing
/// caller tallies each member's rows into that member's census as it reads them and drops the
/// rows before reading the next member.
void baseline_tally_sample(BaselineStatusCensus& census, const BaselineStatusSample& sample);

/// Build the full detail. `live_members` are the Baseline's current member rule ids;
/// `rules` resolves a member to its catalogue row (a missing key = not resolved);
/// `census_by_rule` holds the already-tallied census of each member rule (an entry for a rule
/// that is not a live member is ignored; a member with no entry has an all-zero census).
[[nodiscard]] BaselineDetail
build_baseline_detail(const BaselineRecord& rec, std::vector<std::string> live_members,
                      const std::vector<BaselineGroupRef>& assignment,
                      const std::unordered_map<std::string, BaselineRuleInfo>& rules,
                      const std::unordered_map<std::string, BaselineStatusCensus>& census_by_rule);

// ── JSON projection (the ONE shape REST and MCP both emit) ─────────────────────────────────

/// The summary object, keys in this order: baseline_id, name, description, lifecycle,
/// deployed_by, created_by, updated_by, deployed_at, created_at, updated_at, member_count,
/// drifted, snapshot_state, include_group_count, exclude_group_count.
[[nodiscard]] nlohmann::ordered_json baseline_summary_json(const BaselineSummary& s);

/// The detail object: the summary keys flat, then members, deployed_snapshot_members, assignment,
/// census, census_basis and census_member_set. Operator-authored strings are carried as JSON
/// strings, so serialization escapes them.
[[nodiscard]] nlohmann::ordered_json baseline_detail_json(const BaselineDetail& d);

/// The list rows as a JSON array, each element `baseline_summary_json`, in the given order.
[[nodiscard]] nlohmann::ordered_json
baseline_summaries_json(const std::vector<BaselineSummary>& items);

/// Compact serialization of one of the projections above. A string that is not valid UTF-8 is
/// replaced rather than thrown on, so serializing can never fail a read.
[[nodiscard]] std::string baseline_json_text(const nlohmann::ordered_json& j);

} // namespace yuzu::server
