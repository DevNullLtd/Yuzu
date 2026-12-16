#pragma once

/// @file spark_file_verify_fleet_tags.hpp
/// Reader side of the File mechanism's directory-identity verification counters (#7658): a CLOSED
/// set of six heartbeat tags rolled up as a COUNT OF AGENTS per normalised `os`, plus two `{os}`
/// meta gauges. The writer is agents/core/src/spark_heartbeat.hpp (`emit_spark_file_verify_tags`,
/// bound to the agent's `SparkFileVerifyStats`); the two sides are pinned by
/// tests/unit/server/test_spark_fleet_tags.cpp, which emits through the agent's REAL emitter, and
/// by tests/test_spark_file_verify_lexical.py. The keys are duplicated here rather than included
/// from the agent header ON PURPOSE: server production code must not gain an upward server -> agent
/// include edge, so only the TEST target carries the agent include path.
///
/// WHAT THE ROWS ARE. Row 0 (`yuzu.spark_file_verify_launched`) is the presence row and a latched
/// 0/1 witness: it is "1" once the agent has launched at least one PERIODIC identity check since
/// the process started, never a per-beat counter (ADR-0073, still Proposed, calls a tag that
/// changes on every beat the worst kind of state tag), and it says nothing
/// about now. Rows 1 to 5 are counts since process start, saturated by the agent at 1000000000.
/// The wire row order is the `SparkFileVerifyStats` field order.
///
/// EMISSION AND MEASURED RULES. The agent writes the whole set, including 0, only once its File
/// mechanism has COMMITTED at least one watch registration (today's whole-tag-map-per-beat
/// transport rule), and writes the presence row LAST. An agent is MEASURED only if the presence row
/// is a valid witness AND all six tags are present; see spark_count_set_fleet_tags.hpp for the
/// verdicts, the tally and the publisher this table is read through.
///
/// PUBLISH CONTRACT. Per sweep, per `os` with at least one fresh agent: both meta gauges (0
/// included); the six count gauges (0 included) only while `_reporting` is above 0; when the last
/// fresh agent of an `os` ages out, every series for that `os` disappears at the next sweep.
/// CLOSED SET: never widen, never re-mean a row, value domains included. NAME RULE (asserted by the
/// pin test): gauge == "yuzu_fleet_agents_" + the tag with its "yuzu." prefix stripped. The family
/// carries `file` in its NAME, unlike the legacy per-mechanism family, which uses a `mechanism`
/// label. No SUM and no MAX; `kSparkMetricTokens` (the legacy three-by-four array) is not grown.
///
/// HELP is 7-bit ASCII: enforced by scripts/ci/check-metrics-help-ascii.sh (this header is in its
/// `help_tables` list, so it is scanned WHOLE and must hold only tag names, gauge names, HELP text
/// and static_assert messages: add no other string literal here), by the lexical gate and by the
/// pin test.

#include <cstddef>
#include <iterator>

#include "spark_count_set_fleet_tags.hpp"

namespace yuzu::server::detail {

inline constexpr SparkCountRow kSparkFileVerifyRows[] = {
    {"yuzu.spark_file_verify_launched",
     "yuzu_fleet_agents_spark_file_verify_launched",
        "Agents that have launched at least one periodic File directory-identity check since "
        "the agent process started (heartbeat tag yuzu.spark_file_verify_launched, exactly 0 or "
        "1). A historical latch, not a health state: it shows that a check was launched once, "
        "not that one decided, not that every watch is checked, and nothing about now. An agent "
        "reads 0 here until its first periodic launch, which a healthy agent may not reach (for "
        "example the periodic check is switched off, no watch is established yet, the first "
        "interval has not elapsed, or parent-directory-driven checks keep resetting the "
        "periodic timer). 0 is not a fault. Parent-directory-driven checks are not counted. "
        "Counts only agents in yuzu_fleet_agents_spark_file_verify_reporting for the same os. "
        "Since that agent process started, not currently. Per core replica (sum across "
        "replicas): an agent with no heartbeat for more than 90 s leaves the count. Names no "
        "agent, agent-reported, no alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_file_verify_unverifiable",
     "yuzu_fleet_agents_spark_file_verify_unverifiable",
        "Agents that had a periodic File directory-identity check fail to decide at least once "
        "(heartbeat tag yuzu.spark_file_verify_unverifiable): the open was refused, the "
        "identity was unavailable, or the worker threw. A diagnostic that can precede a fault: "
        "three undecided results in a row on one watch fault it, and parent-directory-driven "
        "undecided results share that streak without being counted here, so a watch can fault "
        "while this stays 0. Counts only agents in "
        "yuzu_fleet_agents_spark_file_verify_reporting for the same os. Since that agent "
        "process started, not currently. Per core replica (sum across replicas): an agent with "
        "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
        "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_file_verify_refused",
     "yuzu_fleet_agents_spark_file_verify_refused",
        "Agents that had a File verification launch (periodic or parent-directory-driven) "
        "refused by a full verification lane at least once (heartbeat tag "
        "yuzu.spark_file_verify_refused). Expected 0: the agent stages only into free slots. "
        "Counts only agents in yuzu_fleet_agents_spark_file_verify_reporting for the same os. "
        "Since that agent process started, not currently. Per core replica (sum across "
        "replicas): an agent with no heartbeat for more than 90 s leaves the count. Names no "
        "agent, agent-reported, no alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_file_verify_launch_failed",
     "yuzu_fleet_agents_spark_file_verify_launch_failed",
        "Agents that had a File verification launch (periodic or parent-directory-driven) fail "
        "to start a worker thread at least once (heartbeat tag "
        "yuzu.spark_file_verify_launch_failed). The launch is retried. Counts only agents in "
        "yuzu_fleet_agents_spark_file_verify_reporting for the same os. Since that agent "
        "process started, not currently. Per core replica (sum across replicas): an agent with "
        "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
        "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_file_path_lost_stuck",
     "yuzu_fleet_agents_spark_file_path_lost_stuck",
        "Agents that had a watched directory lost whose cancelled read had not drained after 30 "
        "s at least once (heartbeat tag yuzu.spark_file_path_lost_stuck). The read is then set "
        "aside and the watch retries; past one set-aside read per directory or 32 per agent "
        "the watch stays faulted until a read drains. Counts only agents in "
        "yuzu_fleet_agents_spark_file_verify_reporting for the same os. Since that agent "
        "process started, not currently. Per core replica (sum across replicas): an agent with "
        "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
        "alert reads it. Diagnostic only, not control evidence."},
    {"yuzu.spark_file_verify_starved",
     "yuzu_fleet_agents_spark_file_verify_starved",
        "Agents that had a due periodic File directory-identity check not launched for three "
        "intervals at least once (heartbeat tag yuzu.spark_file_verify_starved). A check that "
        "is running and hung is not counted here, and a parent-directory-driven check that is "
        "owed and not launched is not counted here. Counts only agents in "
        "yuzu_fleet_agents_spark_file_verify_reporting for the same os. Since that agent "
        "process started, not currently. Per core replica (sum across replicas): an agent with "
        "no heartbeat for more than 90 s leaves the count. Names no agent, agent-reported, no "
        "alert reads it. Diagnostic only, not control evidence."},
};

inline constexpr std::size_t kNSparkFileVerifyRows = std::size(kSparkFileVerifyRows);
static_assert(kNSparkFileVerifyRows == 6, "the File verification set is closed at six rows");

/// Row 0 is the presence row (the latched witness the agent writes last).
inline constexpr std::size_t kSparkFileVerifyPresenceIndex = 0;
static_assert(kSparkFileVerifyPresenceIndex < kNSparkFileVerifyRows,
              "the presence row must be inside the table");

inline constexpr const char* kSparkFileVerifyReportingGauge =
    "yuzu_fleet_agents_spark_file_verify_reporting";
inline constexpr const char* kSparkFileVerifyReportingHelp =
    "Agents of that os with a heartbeat in the last 90 s whose latest heartbeat carried a "
    "valid yuzu.spark_file_verify_launched tag (0 or 1) AND the five other "
    "yuzu.spark_file_* verification tags. These are agents whose File mechanism has "
    "accepted at least one watch registration since the agent process started, including "
    "agents whose File watches have since all been removed and agents whose registration "
    "was accepted and then failed later. Not the agents watching now and not the agents "
    "being checked. An agent that never registered a File watch (every released agent "
    "today), or one that predates the tags, is not counted. Published including 0 for each "
    "os with at least one agent heard from in the last 90 s, absent for an os with none. "
    "Agent-reported diagnostic only, not control evidence.";

inline constexpr const char* kSparkFileVerifyTagRejectedGauge =
    "yuzu_fleet_agents_spark_file_verify_tag_rejected";
inline constexpr const char* kSparkFileVerifyTagRejectedHelp =
    "Agents of that os with a heartbeat in the last 90 s that sent at least one of the six "
    "yuzu.spark_file_verify_* / yuzu.spark_file_path_lost_stuck tags but not a valid "
    "complete set, or a value the server refused (the launched tag not exactly 0 or 1, or "
    "another tag non-numeric, empty, longer than 10 characters or above 1000000000). "
    "Invalid, incomplete or out-of-contract telemetry, not proof of forgery. Zeros in the "
    "counts are a clean reading only where this is 0, and this being 0 does not show that "
    "every expected agent reported. Agent-reported diagnostic only, not control evidence.";

} // namespace yuzu::server::detail
