#pragma once

/// @file spark_registry_verify_fleet_tags.hpp
/// Reader side of the Registry mechanism's path-verification counters (#7658): a CLOSED set of
/// eight heartbeat tags (seven count rows, one MAX row) rolled up per normalised `os`, plus two
/// `{os}` meta gauges. The writer is agents/core/src/spark_heartbeat.hpp
/// (`emit_spark_registry_verify_tags`, bound to the agent's `SparkRegistryVerifyStats`); the two
/// sides are pinned by tests/unit/server/test_spark_fleet_tags.cpp. The keys are duplicated here
/// rather than included from the agent header ON PURPOSE: server production code must not gain an
/// upward server -> agent include edge, so only the TEST target carries the agent include path.
///
/// CLOSED SET: never add, remove, reorder or re-mean a row, value domains included. The wire row
/// order is the `SparkRegistryVerifyStats` field order. ROLLOUT ORDER if a ninth key is ever added
/// anyway: a server that reads nine keys sees an old agent's eight as a PARTIAL set (some tag
/// present, the set not complete), counts it in `_tag_rejected` and in no count, so the agents
/// must be rolled first (a server older than the agents ignores the unknown key). The eight
/// verification tags share the `yuzu.spark_registry_` prefix with four legacy keys
/// (`watch_rejected`, `quarantined`, `slow_op`, `unsupported`), so select them by name, never by
/// prefix.
///
/// WHAT THE ROWS ARE. Row 0 (`yuzu.spark_registry_verify_launched`) is the presence row and a
/// latched 0/1 witness: it is "1" once the agent has launched at least one PERIODIC path check
/// since the process started, never a per-beat counter (ADR-0073, still Proposed), and it says
/// nothing about now. Rows 1 to 6 are counts since process start, saturated by the agent at
/// 1000000000. Row 7 (`yuzu.spark_registry_verify_workers_active`) is the verification lane's
/// live outstanding-worker count, sent as a plain decimal and NOT saturated.
///
/// VALUE DOMAINS (the closed contract). Witness: exactly the one-byte token 0 or 1; published as a
/// count of agents whose token is 1. Count rows: digits only, at most 10 characters, at most
/// 1000000000, never clamped; published as a count of agents whose value is above 0. MAX row: digits
/// only, at most 2 characters, no leading zero, at most 16 (four times the production lane cap of
/// 4); above 16 is REJECTED, never clamped; published as the largest valid value among the
/// measured agents of the os, and absent where none was seen.
///
/// EMISSION AND MEASURED RULES. The agent writes the whole set, including 0, only when the Registry
/// path check is configured (interval above 0) AND the mechanism has committed at least one watch
/// since the process started, and writes the presence row LAST. An agent is MEASURED only if the
/// presence row is a valid witness AND all eight tags are present; see
/// spark_count_set_fleet_tags.hpp for the verdicts, the tally, the accumulate step and the ordered
/// publisher this table is read through.
///
/// PUBLISH CONTRACT. Per sweep, per `os` with at least one fresh agent: both meta gauges (0
/// included); the seven count gauges (0 included) only while `_reporting` is above 0; the MAX
/// gauge only while `_reporting` is above 0 AND a measured agent sent a valid value. When the last
/// fresh agent of an `os` ages out, every series for that `os` disappears at the next sweep.
/// NAME RULE (asserted by the pin test): a count gauge is "yuzu_fleet_agents_" + the tag with its
/// "yuzu." prefix stripped; the MAX gauge is "yuzu_fleet_" + that stripped tag + "_max".
///
/// HELP is 7-bit ASCII: enforced by scripts/ci/check-metrics-help-ascii.sh (this header is in its
/// `help_tables` list, so it is scanned WHOLE and must hold only tag names, gauge names, HELP text
/// and static_assert messages: add no other string literal here) and by the pin test.

#include <cstddef>
#include <iterator>

#include "spark_count_set_fleet_tags.hpp"

namespace yuzu::server::detail {

inline constexpr SparkCountRow kSparkRegistryVerifyRows[] = {
    {"yuzu.spark_registry_verify_launched",
     "yuzu_fleet_agents_spark_registry_verify_launched",
     "Agents that have launched at least one periodic Registry path check since the agent "
     "process started (heartbeat tag yuzu.spark_registry_verify_launched, exactly 0 or 1). A "
     "historical latch, not a health state: it shows that a check was launched once, not that "
     "one decided, not that every watch is checked, and nothing about now. An agent reads 0 "
     "here until its first periodic launch, which a healthy agent may not reach (for example "
     "the first interval has not elapsed, or every watch is on a hive root, which the "
     "periodic check never covers). 0 is not a fault. Chain "
     "event checks are not counted here. Counts only agents in "
     "yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that agent "
     "process started, not currently. Per core replica (sum across replicas): an agent with "
     "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
     "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_verify_admission_rejected",
     "yuzu_fleet_agents_spark_registry_verify_admission_rejected",
     "Agents that had a Registry verification launch refused at least once (heartbeat tag "
     "yuzu.spark_registry_verify_admission_rejected): the verification lane was at its cap, or "
     "a worker thread could not be started. Refusals are routine on a loaded agent with more "
     "than a few watches, so a value above 0 is not a fault and 0 is not a requirement. This "
     "is endpoint incidence only: this many reporting agents have had at least one refusal "
     "since their process started. It does not show how many refusals, whether any is "
     "happening now (current pressure is the lane gauge "
     "yuzu_fleet_spark_registry_verify_workers_active_max, and only as a fleet maximum), or "
     "which agent. It can only over-count: a launch that was never attempted after a failed "
     "pass is counted too. Counts only agents in "
     "yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that agent "
     "process started, not currently. Per core replica (sum across replicas): an agent with "
     "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
     "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_verify_lost",
     "yuzu_fleet_agents_spark_registry_verify_lost",
     "Agents that had a Registry verification (periodic or chain event) find a watched key's "
     "path lost at least once (heartbeat tag yuzu.spark_registry_verify_lost). Path level "
     "only: a watched key whose path now names only an ancestor key. A key that was renamed "
     "or re-pointed, or a hive that was unloaded, is judged by a name check whose lost "
     "verdict is not exported. Counts only "
     "agents in yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that "
     "agent process started, not currently. Per core replica (sum across replicas): an agent "
     "with no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, "
     "no alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_verify_undecided",
     "yuzu_fleet_agents_spark_registry_verify_undecided",
     "Agents that had a Registry verification (periodic or chain event) whose probe could not "
     "decide at least once (heartbeat tag yuzu.spark_registry_verify_undecided). A diagnostic "
     "that can precede a fault: a watch faults on its third strike in a row, and an "
     "undecided result is a strike (the exceptions are under the strike_faults gauge). "
     "Counts only agents in yuzu_fleet_agents_spark_registry_verify_reporting for the same "
     "os. Since that agent process started, not currently. Per core replica (sum across "
     "replicas): an agent with no heartbeat for more than 90 s leaves the count. Names no "
     "agent, agent-reported, no alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_verify_name_undecided",
     "yuzu_fleet_agents_spark_registry_verify_name_undecided",
     "Agents that had a Registry verification fail to reach or compare a name verdict at "
     "least once (a key-name read that could not be completed or was never made, a held "
     "key deleted, or an ancestor-mode probe that returned no result; heartbeat tag "
     "yuzu.spark_registry_verify_name_undecided). Counts only agents in "
     "yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that agent "
     "process started, not currently. Per core replica (sum across replicas): an agent with "
     "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
     "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_commit_name_missing",
     "yuzu_fleet_agents_spark_registry_commit_name_missing",
     "Agents that committed a non-root Registry watch that recorded no canonical key name at "
     "least once (heartbeat tag yuzu.spark_registry_commit_name_missing). Such a watch has no "
     "recorded name to compare a held name against. Counts only agents in "
     "yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that agent "
     "process started, not currently. Per core replica (sum across replicas): an agent with "
     "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
     "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_registry_verify_strike_faults",
     "yuzu_fleet_agents_spark_registry_verify_strike_faults",
     "Agents that had a Registry watch faulted by the strike threshold at least once "
     "(heartbeat tag yuzu.spark_registry_verify_strike_faults). The threshold is 3 strikes "
     "in a row. A strike is an undecided verification result, except that a deleted held key "
     "that is the only indecision is excused once per handle. A decided chain event result "
     "on a non-root watch with no recorded name also strikes, and the third such strike "
     "faults the watch even when decided results fall between them. Counts only agents in "
     "yuzu_fleet_agents_spark_registry_verify_reporting for the same os. Since that agent "
     "process started, not currently. Per core replica (sum across replicas): an agent with "
     "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
     "alert reads it. Diagnostic only, not control evidence."},
};

/// The MAX row: the verification lane's live outstanding-worker count. Gauge name rule:
/// "yuzu_fleet_" + tag minus "yuzu." + "_max". Ceiling 16 with a 2-digit gate (static_asserted
/// below): the production lane cap is 4, so an honest agent never reports above it.
inline constexpr SparkMaxRow kSparkRegistryVerifyMaxRows[] = {
    {"yuzu.spark_registry_verify_workers_active",
     "yuzu_fleet_spark_registry_verify_workers_active_max",
     "Largest number of Registry verification workers outstanding on one agent's verification "
     "lane (parked or running) at its latest heartbeat, over the agents of that os in "
     "yuzu_fleet_agents_spark_registry_verify_reporting (heartbeat tag "
     "yuzu.spark_registry_verify_workers_active). A live reading, not cumulative and not a "
     "sum: lane occupancies of different agents do not add, and the production lane cap is 4 "
     "per agent. Absent for an os where no measured agent sent a valid value. One agent "
     "sending a value from 4 to 16 owns this gauge, and a value above 16 is rejected, never "
     "clamped (it is counted in yuzu_fleet_agents_spark_registry_verify_tag_rejected). One "
     "alert reads this gauge: YuzuSparkRegistryVerifyLaneSaturated. Per core replica: an "
     "agent with no heartbeat for more than 90 s leaves the maximum. Names no agent, "
     "agent-reported. Diagnostic only, not control evidence.",
     16, 2},
};

inline constexpr std::size_t kNSparkRegistryVerifyRows = std::size(kSparkRegistryVerifyRows);
inline constexpr std::size_t kNSparkRegistryVerifyMaxRows = std::size(kSparkRegistryVerifyMaxRows);
static_assert(kNSparkRegistryVerifyRows == 7, "the Registry verification set has seven count rows");
static_assert(kNSparkRegistryVerifyMaxRows == 1, "the Registry verification set has one MAX row");
static_assert(kNSparkRegistryVerifyRows + kNSparkRegistryVerifyMaxRows == 8,
              "the Registry verification set is closed at eight rows");

/// Row 0 is the presence row (the latched witness the agent writes last).
inline constexpr std::size_t kSparkRegistryVerifyPresenceIndex = 0;
static_assert(kSparkRegistryVerifyPresenceIndex < kNSparkRegistryVerifyRows,
              "the presence row must be inside the table");

/// The lane domain: the ceiling is two digits wide (ceiling < 10^digits and >= 10^(digits-1)), so
/// the digit gate admits 17 to 99 and the ceiling then rejects them.
static_assert(kSparkRegistryVerifyMaxRows[0].ceiling == 16 &&
                  kSparkRegistryVerifyMaxRows[0].max_digits == 2,
              "the lane domain is frozen at ceiling 16, two digits");
static_assert(kSparkRegistryVerifyMaxRows[0].ceiling < 100 &&
                  kSparkRegistryVerifyMaxRows[0].ceiling >= 10,
              "the lane ceiling must be a two-digit value");

inline constexpr const char* kSparkRegistryVerifyReportingGauge =
    "yuzu_fleet_agents_spark_registry_verify_reporting";
inline constexpr const char* kSparkRegistryVerifyReportingHelp =
    "Agents of that os with a heartbeat in the last 90 s whose latest heartbeat carried a "
    "valid yuzu.spark_registry_verify_launched tag (0 or 1) AND the seven other "
    "verification tags (the other yuzu.spark_registry_verify_* tags and "
    "yuzu.spark_registry_commit_name_missing). These are agents with the Registry path check "
    "configured (interval above 0) that have committed at least one Registry watch since the "
    "agent process started, including agents whose Registry watches have since all been "
    "removed. An agent reporting 0 in the presence row is counted here. Not the agents "
    "watching now and not the agents being checked. An agent that never committed a Registry "
    "watch (every released agent today), one with the path check switched off, or one that "
    "predates the tags, is not counted. Published including 0 for each os with at least one "
    "agent heard from in the last 90 s, absent for an os with none. Agent-reported "
    "diagnostic only, not control evidence.";

inline constexpr const char* kSparkRegistryVerifyTagRejectedGauge =
    "yuzu_fleet_agents_spark_registry_verify_tag_rejected";
inline constexpr const char* kSparkRegistryVerifyTagRejectedHelp =
    "Agents of that os with a heartbeat in the last 90 s that sent at least one of the eight "
    "yuzu.spark_registry_verify_* / yuzu.spark_registry_commit_name_missing tags but not a "
    "valid complete set, or a value the server refused (the launched tag not exactly 0 or 1, "
    "a count tag non-numeric, empty, longer than 10 characters or above 1000000000, or the "
    "workers_active tag not a canonical decimal of at most 2 characters and at most 16). "
    "Invalid, incomplete or out-of-contract telemetry, not proof of forgery. An agent whose "
    "whole tag map was removed in transit (see the manual: heartbeat tag limit) is NOT "
    "counted here; it simply leaves yuzu_fleet_agents_spark_registry_verify_reporting. Zeros "
    "in the counts are a clean reading only where this is 0, and this being 0 does not show "
    "that every expected agent reported. Agent-reported diagnostic only, not control "
    "evidence.";

} // namespace yuzu::server::detail
