#pragma once

/// @file guardian_arm_heartbeat.hpp
/// Writer side of the rung 9c PR-3 arm/disarm ack-ledger fleet telemetry
/// (docs/spark-stage2-guardian-consumer-design.md §R5.2's "Telemetry-tag semantics,
/// flagged not specified" paragraph; ~/.claude/plans/spark-rung9c-pr3-telemetry-
/// KICKOFF-v2.md Decision 1). Mirrors guardian_journal_heartbeat.hpp's AGE-gauge
/// pattern (emit_guardian_journal_age_tags), NOT its sparse-counter pattern: these
/// are RE-STATABLE GAUGES, not monotonic per-sweep counters rolled up into a fleet
/// sum. A nearby row in docs/spark-legacy-delta-registry.md (the counter-rollup
/// families) uses the opposite shape - copying that by analogy would silently break
/// the safety argument the whole mechanism rests on, since a cleared
/// wedge (PR-5) would never be reflected by a monotonic counter.
///
/// GuardianArmStats is assembled by GuardianEngine::arm_stats() from
/// GuardianArmAckLedger::arm_stats() (agents/core/src/guardian_arm_ack.hpp) - the
/// CURRENT application's still-pending accepted-arm count and resolved-failure
/// count. Both fields describe the SAME application snapshot, sampled together
/// under GuardianEngine::mtx_, so the pair is internally consistent within one
/// sample (unlike the generation tag read separately elsewhere on the heartbeat -
/// see GuardianEngine::arm_stats()'s own doc comment).

#include <cstdint>
#include <optional>
#include <string>

namespace yuzu::agent {

/// A snapshot of the ack ledger's CURRENT application - yuzu.guardian_arm_pending /
/// yuzu.guardian_arm_failed. Both fields are aggregate-of-uint64_t only (no padding)
/// so a structural size pin against the server-side 2-row table
/// (server/core/src/guardian_arm_fleet_tags.hpp) is meaningful; keep it that way if a
/// field is ever added.
struct GuardianArmStats {
    /// Accepted receipts still pending in the current application's ledger after the
    /// latest maintenance drain (GuardianArmAckLedger::drain_locked()). A completed
    /// receipt beyond that drain's per-tick resolution cap can remain counted here
    /// until a subsequent tick - a SAMPLED ledger observation, not an instantaneous
    /// truth.
    std::uint64_t pending{0};
    /// Current application receipts drained to a non-Committed terminal outcome,
    /// still unresolved for acknowledgment purposes
    /// (GuardianArmAckLedger::Application::resolved_failed). Decrements in place
    /// within one application in TWO cases. The first (rung 9c PR-5d, concern 2,
    /// arm-recovery): a Wedged receipt whose exact (rule_id, generation)
    /// incarnation is later ADOPTED by the runtime (PR-5d's own concern 1 - a late
    /// success on a still-desired wedged claim) is detected by drain_locked()'s
    /// own recovery scan (GuardianSparkRuntime::receipt_recovery_status(), rung
    /// 9c PR-5e's atomic combination of receipt_recovered() with the outstanding-wedge
    /// probe - see that accessor's own doc comment) and its
    /// contribution here is cleared - every OTHER non-Committed status (Failed,
    /// Withdrawn, Stopped) still only ever increments this
    /// field within one application, exactly as before. CongestionExpired also decrements in place,
    /// when the agent's own retry of the rule commits (#10874). It ALSO resets to 0 whenever
    /// decide_retry() returns Reapply on a generation that previously failed and the push
    /// that follows is a FULL sync (or names every rule that failed): that begins a FRESH
    /// application via begin_full_application(), which carries no per-rule outcome, and the
    /// Reapply path is driven by the existing ~25s full_sync retry cadence. #5547: a DELTA
    /// push (begin_delta_application()) no longer resets it for a rule the delta does not
    /// name. Those rules' unresolved outcomes are carried into the new application: a retained
    /// wedge and a drained failure keep counting in this field across omitting deltas until a
    /// full sync (or a push naming the rule) ends the entry, or, for a CongestionExpired
    /// failure, the agent's own retry commits (#10874). A carried pending receipt counts in
    /// `pending` instead, not here.
    /// That includes an entry that no longer reflects the rule's true state, for example a
    /// wedge that was adopted or settled before the agent had retained it (the flip gate's
    /// AC-15 shape): it is counted as a failure and carried until a full sync or a push
    /// naming the rule removes it, so the gauge can read a sustained 1 for a rule that has
    /// since armed. Synchronous failures (sync_failed_ids) and the application-wide latch
    /// are NOT counted here, as before. A HELD WEDGE is also stable within one application
    /// (#5459): while a wedge is outstanding decide_retry() Suppresses the identical retry,
    /// so the application is NOT replaced and this field holds steady while the wedge is
    /// held. The safety valve (kWedgeSuppressMaxDecisions, kWedgeSuppressMaxAge) forces
    /// a Reapply that may dip it
    /// within one application, but the dip is normally not visible at the heartbeat cadence
    /// (the drain runs before the sample); it falls when the claim pops or the recovery scan
    /// clears the wedge, or when the hold ends by a full push that omits or re-keys the
    /// wedged rule, or by a delta push that names and re-keys it (a named rule is not
    /// carried), and the new application has no other failure.
    /// Recovery is scoped to THIS application's
    /// own bookkeeping only (see Application::failed_receipts' own doc comment) - a durable,
    /// cross-application "last known outcome for every currently-desired rule"
    /// gauge is a separate, stronger semantic 5e's own scope owns, not delivered
    /// here. Zero failed does not itself mean compliant or enforced - latched_
    /// failure and Service-watcher readiness are separate signals.
    std::uint64_t failed{0};
};

/// Populate `tags` with the arm-ledger snapshot. Dormancy is the OPTIONAL, not a
/// zero - matching emit_guardian_journal_age_tags's own posture. `s` is nullopt
/// while GuardianEngine::arm_stats() considers the signal dormant: `prefer_spark_`
/// false, the engine stopped, Spark itself unavailable (Unwired/SparkFailed/
/// SparkDisabled), or the ledger has no current application yet. THIS explicit
/// four-way gate is load-
/// bearing (Check A, KICKOFF-v2): GuardianEngine::apply_rules() calls
/// GuardianArmAckLedger::begin_full_application()/begin_delta_application()
/// UNCONDITIONALLY, regardless of
/// prefer_spark_, so "is there a current application" alone cannot distinguish
/// "spark dormant" from "spark live, currently clean" - a legacy (non-spark) agent
/// has a live, empty Application on every push. Gating on `current_ != nullptr`
/// alone would read as false-present-healthy ("arm_pending=0, arm_failed=0") on
/// every non-spark agent in the fleet. See GuardianEngine::arm_stats()'s own doc
/// comment for where that gate actually lives.
///
/// A live snapshot emits BOTH keys, including a genuine zero: a rule genuinely at
/// zero pending/failed must read as "checked, healthy", not "dormant" - an omitted
/// tag reads as dormant to a fleet-level consumer, exactly the distinction the
/// age-tag pattern this mirrors was built to make.
template <typename TagMap>
void emit_guardian_arm_heartbeat_tags(TagMap& tags, const std::optional<GuardianArmStats>& s) {
    if (!s)
        return;
    tags["yuzu.guardian_arm_pending"] = std::to_string(s->pending);
    tags["yuzu.guardian_arm_failed"] = std::to_string(s->failed);
}

} // namespace yuzu::agent
