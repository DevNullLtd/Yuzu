#pragma once

/// @file guardian_health_heartbeat.hpp
/// Writer side of the Guardian health-stream fleet telemetry (M1). Extracted from the agent
/// heartbeat lambda so the exact emitted key + the sparse-emit rule are unit-testable without a
/// heartbeat thread, and so the key is PINNED to the (future #2298) server-side rollup reader by
/// a unit test - a one-character drift would otherwise silently produce a zero fleet gauge with
/// nothing to catch it. Mirrors guardian_journal_heartbeat.hpp.
///
/// SPARSE: the counter is 0 on a healthy / inert (prefer_spark=false) agent, so the tag is
/// emitted ONLY when non-zero, keeping the "absent == nothing to report" reading honest.
/// The exceptions are the #5403 pending-Disarm age and the #4472 outstanding-compensation age
/// (the two fields of GuardianHealthAgeStats, emitted by emit_guardian_health_age_tags), which
/// are ages, not counters: each is absent while nothing is pending.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace yuzu::agent {

/// Heartbeat status_tag key for the edge-suppressed guard.unhealthy count (M1): the number of
/// convergence re-evals of a still-errored rule whose repeat guard.unhealthy was NOT re-emitted
/// (the flood guard). Shared by the emitter below and the pinning test; the #2298 Prometheus
/// rollup reader MUST key on this exact string.
inline constexpr char kGuardianUnhealthySuppressedTag[] = "yuzu.guardian_unhealthy_suppressed";

/// M1 item (a): guard.unhealthy re-emissions for a rule still stuck Unknown, sent at
/// errored_refresh_ms cadence so a lost/coalesced edge cannot leave the server's errored
/// view stale forever. Sibling to kGuardianUnhealthySuppressedTag above - together they
/// partition every committed repeat-Unknown into "put on the wire" vs "not this tick".
inline constexpr char kGuardianUnhealthyRefreshedTag[] = "yuzu.guardian_unhealthy_refreshed";

/// M1 item (b): rule_ids demoted off the 5s convergence priority lane to their normal
/// type-lane cadence (pending_demote_sweeps / pending_demote_ms) - the read-flood guard.
inline constexpr char kGuardianPriorityDemotedTag[] = "yuzu.guardian_priority_demoted";

/// #2993: GuardianSparkRuntime::outbox_backpressure_drops() - compliance/health entries
/// rejected at the MAIN outbox's capacity (distinct from the lifecycle log's own
/// backpressure counter, already surfaced via guardian_journal_heartbeat.hpp) - had zero
/// production consumer before this tag: an on-call operator had no fleet-visible signal
/// for a chronic main-outbox jam at all. Sparse: 0 omits the tag.
inline constexpr char kGuardianOutboxBackpressureDropsTag[] =
    "yuzu.guardian_outbox_backpressure_drops";

/// #4783 commit 4: cumulative count of legacy-sink events GuardianEngine could not
/// deliver (see GuardianLegacySinkExecutor's own loss-table doc comment). Sparse:
/// 0 omits the tag - a healthy fleet (or one running entirely via Spark once that
/// flip lands) reports nothing here.
inline constexpr char kGuardianLegacySinkEventsLostTag[] =
    "yuzu.guardian_legacy_sink_events_lost";

/// #4783 commit 4: CURRENT count of rules with an open sticky legacy-sink
/// integrity gap (GuardianEngine::legacy_sink_kick() repairs these on the
/// heartbeat). Sparse: 0 omits the tag.
inline constexpr char kGuardianLegacySinkGapRulesTag[] = "yuzu.guardian_legacy_sink_gap_rules";

/// #4783 governance follow-up: cumulative count of emit_guard_event() calls that
/// bailed because no sink was wired yet (GuardianEngine::legacy_sink_dropped_unwired()
/// - the pre-network-arm drop, a routine window on every agent boot). Previously
/// counted in-process (legacy_sink_dropped_unwired_) with no accessor, no heartbeat
/// tag, and no fleet visibility - unlike its two siblings above. Sparse: 0 omits the
/// tag.
inline constexpr char kGuardianLegacySinkDroppedUnwiredTag[] =
    "yuzu.guardian_legacy_sink_dropped_unwired";

/// #5403: cumulative count of Spark Disarm claims observed pending longer than
/// kDisarmPendingObserveThreshold (GuardianSparkRuntime::disarm_deadline_elapsed(), once per
/// claim). Observation only: nothing is released. Sparse: 0 omits the tag. Same plain
/// cumulative-counter shape as its siblings above, so the server rolls it up as a fleet SUM.
inline constexpr char kGuardianDisarmDeadlineElapsedTag[] = "yuzu.guardian_disarm_deadline_elapsed";

/// #4472: cumulative count of compensating teardowns observed outstanding longer than the
/// claim's own compensation deadline (GuardianSparkRuntime::compensation_deadline_elapsed(),
/// once per claim). The Arm-claim counterpart of the Disarm count above, which cannot see it.
/// Observation only: nothing is released. Sparse: 0 omits the tag; rolled up as a fleet SUM.
inline constexpr char kGuardianCompensationDeadlineElapsedTag[] =
    "yuzu.guardian_compensation_deadline_elapsed";

/// #5404 (gate rows P1/P2): the Spark claim-lifecycle counters. Every one is sparse (0 omits the
/// tag), steady-state 0, and rolled up by the server as a plain fleet SUM like its siblings
/// above; none is gated on prefer_spark (a zero is equally truthful dormant). Nonzero values
/// mean "inspect", not "an outage": the server HELP text in guardian_health_fleet_tags.hpp is
/// the operator-facing statement of what each one says and does not say.
///
/// GuardianSparkRuntime::orphan_disarms_started(): a ->0 index edge was dropped without a
/// Disarm and the reaper's orphan pass queued one.
inline constexpr char kGuardianOrphanDisarmsStartedTag[] = "yuzu.guardian_orphan_disarms_started";
/// GuardianSparkRuntime::dead_watchers_erased_on_lost(): on_subscription_lost erased a dead
/// watcher for a key with no rules.
inline constexpr char kGuardianDeadWatchersErasedOnLostTag[] =
    "yuzu.guardian_dead_watchers_erased_on_lost";
/// GuardianSparkRuntime::tombstones_released_by_reaper(): a release that failed earlier and was
/// recovered by the expiry reaper.
inline constexpr char kGuardianTombstonesReleasedByReaperTag[] =
    "yuzu.guardian_tombstones_released_by_reaper";
/// GuardianSparkRuntime::claim_index_release_failures(): index releases that threw and were
/// contained (counts release ATTEMPTS, not claims).
inline constexpr char kGuardianClaimIndexReleaseFailuresTag[] =
    "yuzu.guardian_claim_index_release_failures";
/// GuardianSparkRuntime::claim_drain_failures(): completion-drain / parked-arm bookkeeping
/// steps that threw and were contained.
inline constexpr char kGuardianClaimDrainFailuresTag[] = "yuzu.guardian_claim_drain_failures";
/// GuardianSparkRuntime::retained_tombstones(): a CURRENT count (not cumulative) of dead Queued
/// Arm claims still holding a genuine index mapping. O(claims) under registry_mu_: read at
/// heartbeat cadence only.
inline constexpr char kGuardianRetainedTombstonesTag[] = "yuzu.guardian_retained_tombstones";
/// GuardianSparkRuntime::disarm_retained(): a CURRENT count (not cumulative) of Disarm claims
/// refused or failed and not yet completed, including one being redriven (#10874).
inline constexpr char kGuardianDisarmsRetainedTag[] = "yuzu.guardian_disarms_retained";
/// GuardianEngine::arm_retries(): re-arm attempts the agent made for rules whose arm expired
/// behind congestion, cumulative (#10874).
inline constexpr char kGuardianArmRetriesTag[] = "yuzu.guardian_arm_retries";
/// GuardianSparkRuntime::arms_expired_behind_retained_disarm(): cumulative (#10874).
inline constexpr char kGuardianArmsExpiredBehindRetainedDisarmTag[] =
    "yuzu.guardian_arms_expired_behind_retained_disarm";
/// GuardianSparkRuntime::detach_sweep_left_residue(): the last-on-key detach sweep left the
/// key's fifo non-empty and took the synchronous residue fallback.
inline constexpr char kGuardianDetachSweepLeftResidueTag[] =
    "yuzu.guardian_detach_sweep_left_residue";
/// GuardianSparkRuntime::detach_claim_failures(): detach could not hand the subscription to a
/// Disarm claim and took the counted rollback or last resort.
inline constexpr char kGuardianDetachClaimFailuresTag[] = "yuzu.guardian_detach_claim_failures";
/// GuardianSparkRuntime::detach_post_commit_failures(): a post-mutation detach step threw and
/// was contained, including a swallowed inline-type backend disarm throw.
inline constexpr char kGuardianDetachPostCommitFailuresTag[] =
    "yuzu.guardian_detach_post_commit_failures";
/// GuardianSparkRuntime::claims_dropped_at_stop(): claims dropped by shutdown only.
inline constexpr char kGuardianClaimsDroppedAtStopTag[] = "yuzu.guardian_claims_dropped_at_stop";
/// #7658: GuardianEngine::rules_skipped(): rules the Spark runtime skipped re-arming (confirmed
/// skips only; a pending skip is not counted). A routine volume counter, sparse (0 omits the tag),
/// cumulative since process start. Structurally absent while prefer_spark_ is false (the skip
/// decision exists only on the Spark path).
inline constexpr char kGuardianRulesSkippedTag[] = "yuzu.guardian_rules_skipped";
/// #7658: GuardianEngine::rules_rebuilt_unhealthy(): rules rebuilt because the existing arm was
/// unhealthy or unproven (is_unhealthy_reason() on the effective rebuild reason). Sparse,
/// cumulative since process start, structurally absent while prefer_spark_ is false.
inline constexpr char kGuardianRulesRebuiltUnhealthyTag[] = "yuzu.guardian_rules_rebuilt_unhealthy";
/// #10475: GuardianEngine::valve_forced_reapplies(): pushes the retry-suppression valve
/// (kWedgeSuppressMaxDecisions / kWedgeSuppressMaxAge) turned into a full Reapply, by count or by
/// age. A routine volume counter on a held device (about one per 302 s while a wedge is retained),
/// sparse (0 omits the tag), cumulative since process start, structurally absent while
/// prefer_spark_ is false (decide_retry runs only on the Spark path).
inline constexpr char kGuardianValveForcedReappliesTag[] = "yuzu.guardian_valve_forced_reapplies";
/// GuardianEngine::ack_maint_exceptions(): throws caught by the engine's ack-bookkeeping
/// maintenance firewall (the heartbeat-thread ack drain and apply_rules' ack preamble).
inline constexpr char kGuardianAckMaintExceptionsTag[] = "yuzu.guardian_ack_maint_exceptions";

/// #4472: age in whole seconds (floored) of the oldest compensating teardown still outstanding
/// (GuardianSparkRuntime::oldest_outstanding_compensation_age()), measured from the instant the
/// compensation became owed, not from the original arm. NOT a counter: a re-statable age, so
/// the server rolls it up as the fleet MAX. Emitted by emit_guardian_health_age_tags
/// below; ABSENT while none is outstanding. "Teardown pending too long" is what this measures,
/// not proof of a hang.
inline constexpr char kGuardianCompensationPendingAgeTag[] =
    "yuzu.guardian_compensation_pending_age_seconds";

/// #5403: age in whole seconds (floored) of the oldest Spark Disarm claim still pending
/// (GuardianSparkRuntime::oldest_pending_disarm_age()). NOT a counter: a re-statable age, so
/// the server rolls it up as the fleet MAX (a sum of ages is meaningless), never as a sum.
/// Emitted by emit_guardian_health_age_tags below; ABSENT while no Disarm is pending.
/// "Pending too long" is what this measures, not proof of a hang.
inline constexpr char kGuardianDisarmPendingAgeTag[] = "yuzu.guardian_disarm_pending_age_seconds";

/// GuardianFixCoordinator::stalled_writes(): Spark fix writes not finished past their
/// deadline, a CURRENT count. Sparse (0 omits); structurally absent while prefer_spark_ is false.
inline constexpr char kGuardianFixWritesStalledTag[] = "yuzu.guardian_fix_writes_stalled";

/// #11101, the agent's copy of sent reports (guardian_resend_tail.hpp), all sparse and rolled up as
/// a fleet SUM. evicted_current: cumulative reports the copy lost to its size cap or its 7 day age,
/// or too large to keep. replay_stuck: cumulative reports dropped after eight resends while acks were arriving.
/// unacked: the CURRENT number of reports held. The two loss counts move only once an ack has been
/// received on the connection, except that an age drop counts once any ack has been received since
/// the process started.
inline constexpr char kGuardianEvictedCurrentTag[] = "yuzu.guardian_evicted_current";
inline constexpr char kGuardianReplayStuckTag[] = "yuzu.guardian_replay_stuck";
inline constexpr char kGuardianUnackedTag[] = "yuzu.guardian_unacked";

/// M1 health-stream telemetry (F5: widened from a single scalar to a stats struct, mirroring
/// GuardianJournalStats in guardian_journal_heartbeat.hpp, now that there are three sibling
/// counters instead of one; #4783 commit 4 added the legacy-sink loss-visibility pair; a
/// governance follow-up added the third legacy-sink counter below).
struct GuardianHealthStats {
    std::uint64_t unhealthy_suppressed{0};
    std::uint64_t unhealthy_refreshed{0};
    std::uint64_t priority_demoted{0};
    std::uint64_t outbox_backpressure_drops{0};   ///< #2993
    std::uint64_t legacy_sink_events_lost{0};     ///< #4783
    std::uint64_t legacy_sink_gap_rules{0};       ///< #4783
    std::uint64_t legacy_sink_dropped_unwired{0}; ///< #4783 governance follow-up
    std::uint64_t disarm_deadline_elapsed{0};     ///< #5403
    std::uint64_t compensation_deadline_elapsed{0}; ///< #4472
    std::uint64_t orphan_disarms_started{0};          ///< #5404 P1
    std::uint64_t dead_watchers_erased_on_lost{0};    ///< #5404 P1
    std::uint64_t tombstones_released_by_reaper{0};   ///< #5404 P1
    std::uint64_t claim_index_release_failures{0};    ///< #5404 P1
    std::uint64_t claim_drain_failures{0};            ///< #5404 P1
    std::uint64_t retained_tombstones{0};             ///< #5404 P1 (a current count, not cumulative)
    std::uint64_t disarms_retained{0};                ///< #10874 (a current count, not cumulative)
    std::uint64_t arms_expired_behind_retained_disarm{0}; ///< #10874
    std::uint64_t detach_sweep_left_residue{0};       ///< #5404 P1
    std::uint64_t detach_claim_failures{0};           ///< #5404 P1
    std::uint64_t detach_post_commit_failures{0};     ///< #5404 P1
    std::uint64_t claims_dropped_at_stop{0};          ///< #5404 P1
    std::uint64_t ack_maint_exceptions{0};            ///< #5404 P2
    std::uint64_t fix_writes_stalled{0};              ///< engine-owned, a current count
    std::uint64_t evicted_current{0};                 ///< #11101: agent-owned (the report copy)
    std::uint64_t replay_stuck{0};                    ///< #11101: agent-owned (the report copy)
    std::uint64_t unacked{0};                         ///< #11101: agent-owned, a current count
    std::uint64_t rules_skipped{0};                   ///< #7658: engine-owned, filled by the engine
    std::uint64_t rules_rebuilt_unhealthy{0};         ///< #7658: engine-owned, filled by the engine
    std::uint64_t valve_forced_reapplies{0};          ///< #10475: engine-owned, filled by the engine
    std::uint64_t arm_retries{0};                     ///< #10874: engine-owned, filled by the engine
};

/// Populate `tags` with the (sparse) Guardian health telemetry. `TagMap` is any map with a
/// string `operator[]` - the protobuf status_tags map in production, std::map in tests.
template <typename TagMap>
void emit_guardian_health_heartbeat_tags(TagMap& tags, const GuardianHealthStats& s) {
    if (s.unhealthy_suppressed != 0)
        tags[kGuardianUnhealthySuppressedTag] = std::to_string(s.unhealthy_suppressed);
    if (s.unhealthy_refreshed != 0)
        tags[kGuardianUnhealthyRefreshedTag] = std::to_string(s.unhealthy_refreshed);
    if (s.priority_demoted != 0)
        tags[kGuardianPriorityDemotedTag] = std::to_string(s.priority_demoted);
    if (s.outbox_backpressure_drops != 0)
        tags[kGuardianOutboxBackpressureDropsTag] = std::to_string(s.outbox_backpressure_drops);
    if (s.legacy_sink_events_lost != 0)
        tags[kGuardianLegacySinkEventsLostTag] = std::to_string(s.legacy_sink_events_lost);
    if (s.legacy_sink_gap_rules != 0)
        tags[kGuardianLegacySinkGapRulesTag] = std::to_string(s.legacy_sink_gap_rules);
    if (s.legacy_sink_dropped_unwired != 0)
        tags[kGuardianLegacySinkDroppedUnwiredTag] =
            std::to_string(s.legacy_sink_dropped_unwired);
    if (s.disarm_deadline_elapsed != 0)
        tags[kGuardianDisarmDeadlineElapsedTag] = std::to_string(s.disarm_deadline_elapsed);
    if (s.compensation_deadline_elapsed != 0)
        tags[kGuardianCompensationDeadlineElapsedTag] =
            std::to_string(s.compensation_deadline_elapsed);
    if (s.orphan_disarms_started != 0)
        tags[kGuardianOrphanDisarmsStartedTag] = std::to_string(s.orphan_disarms_started);
    if (s.dead_watchers_erased_on_lost != 0)
        tags[kGuardianDeadWatchersErasedOnLostTag] =
            std::to_string(s.dead_watchers_erased_on_lost);
    if (s.tombstones_released_by_reaper != 0)
        tags[kGuardianTombstonesReleasedByReaperTag] =
            std::to_string(s.tombstones_released_by_reaper);
    if (s.claim_index_release_failures != 0)
        tags[kGuardianClaimIndexReleaseFailuresTag] =
            std::to_string(s.claim_index_release_failures);
    if (s.claim_drain_failures != 0)
        tags[kGuardianClaimDrainFailuresTag] = std::to_string(s.claim_drain_failures);
    if (s.retained_tombstones != 0)
        tags[kGuardianRetainedTombstonesTag] = std::to_string(s.retained_tombstones);
    if (s.disarms_retained != 0)
        tags[kGuardianDisarmsRetainedTag] = std::to_string(s.disarms_retained);
    if (s.arms_expired_behind_retained_disarm != 0)
        tags[kGuardianArmsExpiredBehindRetainedDisarmTag] =
            std::to_string(s.arms_expired_behind_retained_disarm);
    if (s.detach_sweep_left_residue != 0)
        tags[kGuardianDetachSweepLeftResidueTag] = std::to_string(s.detach_sweep_left_residue);
    if (s.detach_claim_failures != 0)
        tags[kGuardianDetachClaimFailuresTag] = std::to_string(s.detach_claim_failures);
    if (s.detach_post_commit_failures != 0)
        tags[kGuardianDetachPostCommitFailuresTag] =
            std::to_string(s.detach_post_commit_failures);
    if (s.claims_dropped_at_stop != 0)
        tags[kGuardianClaimsDroppedAtStopTag] = std::to_string(s.claims_dropped_at_stop);
    if (s.ack_maint_exceptions != 0)
        tags[kGuardianAckMaintExceptionsTag] = std::to_string(s.ack_maint_exceptions);
    if (s.fix_writes_stalled != 0)
        tags[kGuardianFixWritesStalledTag] = std::to_string(s.fix_writes_stalled);
    if (s.evicted_current != 0)
        tags[kGuardianEvictedCurrentTag] = std::to_string(s.evicted_current);
    if (s.replay_stuck != 0)
        tags[kGuardianReplayStuckTag] = std::to_string(s.replay_stuck);
    if (s.unacked != 0)
        tags[kGuardianUnackedTag] = std::to_string(s.unacked);
    if (s.rules_skipped != 0)
        tags[kGuardianRulesSkippedTag] = std::to_string(s.rules_skipped);
    if (s.rules_rebuilt_unhealthy != 0)
        tags[kGuardianRulesRebuiltUnhealthyTag] = std::to_string(s.rules_rebuilt_unhealthy);
    if (s.valve_forced_reapplies != 0)
        tags[kGuardianValveForcedReappliesTag] = std::to_string(s.valve_forced_reapplies);
    if (s.arm_retries != 0)
        tags[kGuardianArmRetriesTag] = std::to_string(s.arm_retries);
}

/// #5404 (P1), #4472 and #5403: read the twelve GuardianSparkRuntime claim-lifecycle values into
/// a GuardianHealthStats (every other field stays 0, so emitting it adds only these tags to the
/// sparse emitter above; ack_maint_exceptions is engine-owned and filled by the engine).
/// A template over the runtime type so this header stays free of the runtime's includes (the
/// server-side pin test includes it); the ONE place the runtime accessor -> health field
/// mapping lives, so a swapped pair is caught by a test of this function. The #5403
/// disarm_deadline_elapsed count is folded in here (it used to be mapped inline at the agent.cpp
/// call site, outside the one place).
/// `retained_tombstones()` is an O(claims) scan under the runtime's registry lock: call at
/// heartbeat cadence only, never per event.
template <typename Runtime>
[[nodiscard]] GuardianHealthStats guardian_spark_claim_health_stats(const Runtime& rt) {
    GuardianHealthStats s;
    s.disarm_deadline_elapsed = rt.disarm_deadline_elapsed();             // #5403
    s.compensation_deadline_elapsed = rt.compensation_deadline_elapsed(); // #4472
    s.orphan_disarms_started = rt.orphan_disarms_started();
    s.dead_watchers_erased_on_lost = rt.dead_watchers_erased_on_lost();
    s.tombstones_released_by_reaper = rt.tombstones_released_by_reaper();
    s.claim_index_release_failures = rt.claim_index_release_failures();
    s.claim_drain_failures = rt.claim_drain_failures();
    s.retained_tombstones = static_cast<std::uint64_t>(rt.retained_tombstones());
    s.disarms_retained = rt.disarm_retained();
    s.arms_expired_behind_retained_disarm = rt.arms_expired_behind_retained_disarm();
    s.detach_sweep_left_residue = rt.detach_sweep_left_residue();
    s.detach_claim_failures = rt.detach_claim_failures();
    s.detach_post_commit_failures = rt.detach_post_commit_failures();
    s.claims_dropped_at_stop = rt.claims_dropped_at_stop();
    return s;
}

/// #7658: heartbeat keys for the three Spark runtime catch counters (GuardianSparkRuntime's
/// health_probe_failures / sweep_snapshot_failures / sweep_health_query_failures). Each counts a
/// swallowed exception that was visible nowhere before this export (the throw itself is still not
/// logged). The fleet reader MUST key on these exact strings.
inline constexpr char kGuardianHealthProbeFailuresTag[] = "yuzu.guardian_health_probe_failures";
inline constexpr char kGuardianSweepSnapshotFailuresTag[] = "yuzu.guardian_sweep_snapshot_failures";
inline constexpr char kGuardianSweepHealthQueryFailuresTag[] =
    "yuzu.guardian_sweep_health_query_failures";

/// #7658: the three Spark runtime catch counters. A SEPARATE struct from GuardianHealthStats on
/// purpose: GuardianHealthStats is pinned 1:1 to the server's SUM table and is sparse (0 omits),
/// whereas these three are "should stay 0" fault counters the fleet reads as a COUNT OF AGENTS,
/// so a measured 0 must be distinguishable from "not measured". The tag set is therefore
/// presence-gated, not sparse: GuardianEngine::spark_fault_stats() returns nullopt while
/// prefer_spark_ is false (or no runtime is wired), which emits NOTHING, and an engaged optional
/// emits all three INCLUDING 0. The denominator is the full trio with a valid presence tag.
struct GuardianSparkFaultStats {
    std::uint64_t health_probe_failures{0};
    std::uint64_t sweep_snapshot_failures{0};
    std::uint64_t sweep_health_query_failures{0};
};

/// Populate `tags` with the three Spark runtime catch counters (the ONE emitter for
/// GuardianSparkFaultStats): nothing for nullopt, all three (zero included) when engaged.
///
/// WRITE ORDER IS LOAD-BEARING (#7658, the companion-before-marker discipline of
/// tests/test_guardian_heartbeat_wiring_lexical.py invariant (e)). The fleet reader counts an
/// agent on the PRESENCE tag (kGuardianHealthProbeFailuresTag, row 0 of the server's table) and
/// requires both siblings beside it. So all three value strings are built FIRST (any exception
/// there happens before the map is touched, and the trio drops cleanly), the two siblings are
/// inserted next, and the presence tag is inserted LAST: a failure during the writes can leave
/// siblings without the presence tag, but never the presence tag without its siblings (which
/// would read as a clean 0 for counters never sent). A failure AFTER the first insert therefore
/// leaves a PARTIAL set, which the server counts once in
/// yuzu_fleet_agents_guardian_spark_fault_tag_rejected for that beat (it is not counted as
/// reporting, in any count); only a failure before any insert drops the trio cleanly.
template <typename TagMap>
void emit_guardian_spark_fault_tags(TagMap& tags, const std::optional<GuardianSparkFaultStats>& s) {
    if (!s)
        return;
    std::string probe = std::to_string(s->health_probe_failures);
    std::string snapshot = std::to_string(s->sweep_snapshot_failures);
    std::string health_query = std::to_string(s->sweep_health_query_failures);
    tags[kGuardianSweepSnapshotFailuresTag] = std::move(snapshot);
    tags[kGuardianSweepHealthQueryFailuresTag] = std::move(health_query);
    tags[kGuardianHealthProbeFailuresTag] = std::move(probe); // presence tag LAST
}

/// #10159: the Spark fix path's state. Presence-gated like GuardianSparkFaultStats: nullopt while
/// prefer_spark_ is false or no runtime is wired.
struct GuardianSparkFixStats {
    bool fix_disabled{false};         ///< --spark-fix-disable
    std::uint64_t reports_dropped{0}; ///< fix or drift reports lost since the process started
};

inline constexpr char kGuardianFixDisabledTag[] = "yuzu.guardian_fix_disabled";
inline constexpr char kGuardianFixReportsDroppedTag[] = "yuzu.guardian_fix_reports_dropped";
/// The server refuses a larger count, so the agent saturates here.
inline constexpr std::uint64_t kGuardianFixReportsDroppedCeiling = 1'000'000'000;

/// The ONE emitter for GuardianSparkFixStats: nothing for nullopt, both tags otherwise. The
/// presence tag (kGuardianFixDisabledTag) is inserted LAST, so a throw cannot leave it without
/// the count beside it.
template <typename TagMap>
void emit_guardian_spark_fix_tags(TagMap& tags, const std::optional<GuardianSparkFixStats>& s) {
    if (!s)
        return;
    std::string dropped =
        std::to_string(std::min(s->reports_dropped, kGuardianFixReportsDroppedCeiling));
    std::string disabled = s->fix_disabled ? "1" : "0";
    tags[kGuardianFixReportsDroppedTag] = std::move(dropped);
    tags[kGuardianFixDisabledTag] = std::move(disabled); // presence tag LAST
}

/// #7658: read the three GuardianSparkRuntime catch counters into a GuardianSparkFaultStats: the
/// ONE place the runtime accessor -> field mapping lives, so a swapped pair is caught by a test of
/// this function (the sibling of guardian_spark_claim_health_stats). Each read is a relaxed atomic
/// load. A template over the runtime type so this header stays free of the runtime's includes.
template <typename Runtime>
[[nodiscard]] GuardianSparkFaultStats guardian_spark_fault_stats(const Runtime& rt) {
    GuardianSparkFaultStats s;
    s.health_probe_failures = rt.health_probe_failures();
    s.sweep_snapshot_failures = rt.sweep_snapshot_failures();
    s.sweep_health_query_failures = rt.sweep_health_query_failures();
    return s;
}

/// #5403 / #4472: the Spark claim AGE gauges - a SEPARATE struct from GuardianHealthStats on
/// purpose, for the reason GuardianJournalAgeStats is separate from GuardianJournalStats: an
/// age is not a counter, GuardianHealthStats is pinned 1:1 to the server's SUM table, and the
/// fleet rollup op for these is MAX (a sum of ages is meaningless). Pinned 1:1 to the server's
/// kGuardianHealthAgeMetrics by a sizeof static_assert in
/// tests/unit/server/test_guardian_health_fleet_tags.cpp, so an age added here without its fleet
/// row is a compile error. Each field is an OPTIONAL, not a zero: dormancy is nullopt (nothing
/// pending), which emits NOTHING, so a quiet agent can never read as "pending, age 0". An
/// engaged optional emits its value including 0 (pending for under one second). Whole seconds,
/// floored. "Pending too long" is what these measure, not proof of a hang.
struct GuardianHealthAgeStats {
    /// #5403: age of the oldest pending Spark Disarm claim.
    std::optional<std::uint64_t> disarm_pending_age_seconds;
    /// #4472: age of the oldest outstanding compensating teardown, from the instant it became
    /// owed (the Arm-claim case the Disarm age cannot see).
    std::optional<std::uint64_t> compensation_pending_age_seconds;
};

/// Populate `tags` with the Spark claim AGE gauges (the ONE emitter for GuardianHealthAgeStats;
/// each field is emitted only when engaged, see the struct).
template <typename TagMap>
void emit_guardian_health_age_tags(TagMap& tags, const GuardianHealthAgeStats& s) {
    if (s.disarm_pending_age_seconds)
        tags[kGuardianDisarmPendingAgeTag] = std::to_string(*s.disarm_pending_age_seconds);
    if (s.compensation_pending_age_seconds)
        tags[kGuardianCompensationPendingAgeTag] =
            std::to_string(*s.compensation_pending_age_seconds);
}

/// The ONE place the heartbeat assembles the Guardian Spark claim-lifecycle tags (#5404, #5403,
/// #4472): the sparse counters (including the engine-owned ack_maint_exceptions, filled by
/// `eng.spark_claim_health_stats()`) and the two age gauges. agent.cpp's heartbeat and the unit
/// tests both call it, so a call dropped or swapped INSIDE this helper is a red test rather than
/// a silently-dead gauge. The single call SITE in agent.cpp has no unit test (the heartbeat loop is
/// not unit-drivable); it is pinned lexically by check (h) of
/// tests/test_guardian_heartbeat_wiring_lexical.py. A template over the engine type so this header stays free of the engine's includes;
/// the real engine is GuardianEngine. `now` is the reading both ages are measured against
/// (steady_clock::now() in production; a test passes a later one to age a claim without
/// sleeping). Each engine call takes the engine's own locks; heartbeat cadence only.
template <typename TagMap, typename Engine>
void collect_guardian_spark_health_tags(const Engine& eng, TagMap& tags,
                                        std::chrono::steady_clock::time_point now) {
    emit_guardian_health_heartbeat_tags(tags, eng.spark_claim_health_stats());
    emit_guardian_health_age_tags(
        tags, GuardianHealthAgeStats{
                  .disarm_pending_age_seconds = eng.oldest_pending_disarm_age_seconds(now),
                  .compensation_pending_age_seconds =
                      eng.oldest_outstanding_compensation_age_seconds(now)});
}

/// #5513: heartbeat status_tag key for the boot re-arm companion. "1" while the engine's boot
/// re-arm is unresolved (GuardianEngine::boot_rearm_unresolved()), ABSENT otherwise - sparse by
/// design, since a 0 here carries no information and dormancy is absence. It explains a reported
/// yuzu.guardian_generation of 0 (an unresolved boot re-arm, not "never had a push
/// acknowledged"); during the engine's report back-off after a failed catch-up the generation
/// is the real persisted value while this tag stays "1". A per-heartbeat wire diagnostic: the
/// health store overwrites status_tags on every heartbeat and no server reader consumes this key
/// today.
inline constexpr char kGuardianBootRearmUnresolvedTag[] = "yuzu.guardian_boot_rearm_unresolved";

/// #5513: the ONE emitter for the generation pair, fed from a single
/// GuardianEngine::generation_report() snapshot so the value and its companion cannot be torn
/// across an apply_rules clear. The companion is inserted FIRST: if an insert throws (allocation
/// failure), the generation tag is then the one dropped, the server skips this tick's reconcile
/// and the next tick retries - failure stays on the safe side, whereas the reverse order could
/// ship (0, companion absent), which reads as "never had a push acknowledged".
/// `yuzu.guardian_generation` is ALWAYS emitted (decimal string), including 0.
template <typename TagMap>
void emit_guardian_generation_heartbeat_tags(TagMap& tags, std::uint64_t reported,
                                             bool boot_rearm_unresolved) {
    if (boot_rearm_unresolved)
        tags[kGuardianBootRearmUnresolvedTag] = "1";
    tags["yuzu.guardian_generation"] = std::to_string(reported);
}

} // namespace yuzu::agent
