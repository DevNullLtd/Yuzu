#pragma once

/// @file guardian_io_ceiling_heartbeat.hpp
/// Writer side of the rung 9c PR-3 (Decision 3, Option B) physical-orphan-ceiling
/// observability signal - R5.1's own flagged gap: "The physical-orphan ceiling
/// (R5.1) similarly has no named observability today ... should be independently
/// alert-worthy, not folded silently into the same signal as ordinary contention."
/// ~/.claude/plans/spark-rung9c-pr3-telemetry-KICKOFF-v2.md Decision 3: Dave ruled
/// a plain counter now (this file), with the "currently under repeated pressure"
/// windowed detector explicitly DEFERRED to PR-6 once real measurement exists.
///
/// Deliberately NOT a general GuardianIoExecutor::Counters egress - #3415
/// (docs/spark-legacy-delta-registry.md row D10) is the broader, still-open gap
/// this file does not close; that is scoped to a separate follow-up ("PR-3a").
/// This is one narrow, separately-motivated signal (R5.1's own ask), not the start
/// of #3415's general counter wiring. #10874 adds the six per-class arm/disarm
/// capacity-refusal tags to this emitter.
///
/// Ordinary sparse-counter shape (0 omits the tag), like
/// guardian_journal_heartbeat.hpp's 33-row counter family - NOT the age-gauge
/// pattern arm_pending/arm_failed use. This signal needs no prefer_spark_ dormancy
/// gate the way GuardianArmStats does: a plain cumulative count of zero is equally
/// truthful whether spark is dormant or simply has never hit the physical ceiling -
/// unlike GuardianArmAckLedger's re-statable application state, there is no
/// "current application always exists, even when dormant" trap here to gate
/// around.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace yuzu::agent {

/// Populate `tags` with the arm/disarm executor's cumulative physical-ceiling
/// refusal count (see GuardianEngine::io_ceiling_rejections()). Sparse: 0 omits
/// the tag entirely, matching every other monitor-only counter in this namespace.
/// MONITOR-ONLY (docs/observability-conventions.md): neither `increase()` nor a
/// bare `> 0` is a sound alert over an unlabelled fleet sum of per-agent cumulative
/// counters - this tag NAMES the fault class (R5.1's own ask), it does not by
/// itself answer "is this endpoint currently wedged" (that detector is PR-6's job).
///
/// #10874: also the capacity refusals by I/O class (File, Registry, Service) and
/// direction, from GuardianSparkRuntime::arm_capacity_refusals() and its disarm twin.
/// They count REFUSALS (attempts), not distinct disarms or claims. Sparse, cumulative,
/// MONITOR-ONLY like the ceiling count.
template <typename TagMap>
void emit_guardian_io_ceiling_heartbeat_tags(TagMap& tags, std::uint64_t rejected_ceiling,
                                             const std::array<std::uint64_t, 3>& arm_capacity,
                                             const std::array<std::uint64_t, 3>& disarm_capacity) {
    if (rejected_ceiling != 0)
        tags["yuzu.guardian_io_arm_disarm_rejected_ceiling"] = std::to_string(rejected_ceiling);
    static constexpr std::array<const char*, 3> kArm{
        "yuzu.guardian_io_file_arm_rejected_capacity",
        "yuzu.guardian_io_registry_arm_rejected_capacity",
        "yuzu.guardian_io_service_arm_rejected_capacity"};
    static constexpr std::array<const char*, 3> kDisarm{
        "yuzu.guardian_io_file_disarm_rejected_capacity",
        "yuzu.guardian_io_registry_disarm_rejected_capacity",
        "yuzu.guardian_io_service_disarm_rejected_capacity"};
    for (std::size_t i = 0; i < 3; ++i) {
        if (arm_capacity[i] != 0)
            tags[kArm[i]] = std::to_string(arm_capacity[i]);
        if (disarm_capacity[i] != 0)
            tags[kDisarm[i]] = std::to_string(disarm_capacity[i]);
    }
}

} // namespace yuzu::agent
