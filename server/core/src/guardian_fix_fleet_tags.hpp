#pragma once

/// @file guardian_fix_fleet_tags.hpp
/// The Spark fix path's two heartbeat tags, rolled up as a COUNT OF AGENTS per `os` with two
/// `{os}` meta gauges (#10159). The writer is emit_guardian_spark_fix_tags
/// (agents/core/src/guardian_health_heartbeat.hpp); the keys are duplicated here rather than
/// included, and tests/unit/server/test_guardian_health_fleet_tags.cpp binds the two sides.
///
/// Row 0 (`yuzu.guardian_fix_disabled`) is the presence row, exactly 0 or 1: 1 means the agent
/// runs with --spark-fix-disable. Row 1 is a should-stay-0 fault counter. A CLOSED set: an agent
/// is measured only when both tags are present, so widening it is wire-breaking.

#include "spark_count_set_fleet_tags.hpp"

#include <cstddef>
#include <iterator>

namespace yuzu::server::detail {

inline constexpr SparkCountRow kGuardianSparkFixRows[] = {
    {"yuzu.guardian_fix_disabled", "yuzu_fleet_agents_guardian_fix_disabled",
     "Agents on the Spark path whose fixing is switched off by --spark-fix-disable (heartbeat tag "
     "yuzu.guardian_fix_disabled, exactly 0 or 1): their enforce rules report drift and are not "
     "fixed. 0 means the switch is not set, not that the platform can fix. Counts only agents in "
     "yuzu_fleet_agents_guardian_fix_reporting for the same os. Per core replica (sum across "
     "replicas). No per-agent axis. Absent while prefer_spark is off. No alert reads it"},
    {"yuzu.guardian_fix_reports_dropped", "yuzu_fleet_agents_guardian_fix_reports_dropped",
     "Agents that lost at least one Spark fix or drift report since that agent's last restart "
     "(heartbeat tag yuzu.guardian_fix_reports_dropped > 0): the report backlog was full or a "
     "report could not be stored, so the server may hold no record of a drift or of a write. "
     "Reports unsent when the agent stops are logged on the agent and not counted. Counts only "
     "agents in yuzu_fleet_agents_guardian_fix_reporting for the same os. Per core replica (sum "
     "across replicas). No per-agent axis. Absent while prefer_spark is off. No alert reads it"},
};

inline constexpr std::size_t kNGuardianSparkFixRows = std::size(kGuardianSparkFixRows);
static_assert(kNGuardianSparkFixRows == 2, "the fix path set is closed at two rows");
inline constexpr std::size_t kGuardianSparkFixPresenceIndex = 0;

inline constexpr const char* kGuardianSparkFixReportingGauge =
    "yuzu_fleet_agents_guardian_fix_reporting";
inline constexpr const char* kGuardianSparkFixReportingHelp =
    "Agents whose latest heartbeat carried both Spark fix path tags with a valid "
    "yuzu.guardian_fix_disabled: the denominator of the two fix path counts, per os. Published "
    "every sweep INCLUDING 0 for each os seen. 0 means not measured, never clean";
inline constexpr const char* kGuardianSparkFixTagRejectedGauge =
    "yuzu_fleet_agents_guardian_fix_tag_rejected";
inline constexpr const char* kGuardianSparkFixTagRejectedHelp =
    "Agents whose Spark fix path tags were incomplete or out of contract this sweep, per os. "
    "Published every sweep INCLUDING 0 for each os seen. The two fix path counts read as clean "
    "only where this is 0";

} // namespace yuzu::server::detail
